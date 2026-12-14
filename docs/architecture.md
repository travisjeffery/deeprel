# deeprel Architecture Specification

`deeprel` is a standalone, zero-dependency Go reliability discovery, deterministic fault verification, shrinking, replay, and opt-in hardening harness.

Its central design invariant is strict separation between **probabilistic search** and **deterministic proof**:

- Models and static analyzers may propose where a system might fail (Stage 1) and propose patches to harden it (Stage 3).
- Models **never** render verdicts, decide whether a failure reproduced, or decide whether a fix is kept. Every confirmation, refutation, shrink step, and patch keep/revert decision is made by a pure deterministic binary oracle over real sandboxed subprocess execution (Stage 2).

---

## 1. Three-Stage Architecture

```text
+-------------------------------------------------------------------------+
| Stage 1: Agentic Reliability Discovery  (`deeprel scan`)                |
|   Static Go/repo mapper + pluggable LLM Scanner (mock | openai | cli)   |
|   -> deterministic cluster/dedupe -> Reliability Candidate v1 JSON      |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
| Stage 2: Deterministic Sandboxed Fault Verification & Shrinking         |
|          (`deeprel init-target` | `verify` | `shrink` | `replay`)       |
|   Declarative target adapters (`cli`|`http`|`go-test`|`rust-test`|`cluster`)
|   Isolated subprocess sandbox (temp dir, env scrub, process-group kill) |
|   Built-in loopback L4 TCP chaos proxy (active-socket severing)         |
|   Real fault primitives: SIGKILL/restart, failpoints, retry/duplicate/  |
|   reorder, partial-write/truncate/overwrite/bitflip/EPIPE/stale-socket/ |
|   stale-lock/readonly-dir, L4 isolate/block/drop/delay/heal, Go service |
|   faults (`faulttest`: HTTP/SQL/context), controlled timeout            |
|   Pure deterministic binary oracle (ZERO LLM-as-verdict)                |
|   Delta minimizer (ddmin) -> Cassette v1 JSON (Schema 1 interoperable)  |
|   Go & Rust regression test generator (`--emit-test`) -> Verdict v1     |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
| Stage 3: Opt-In Bounded Hardening Loop  (`deeprel fix`)                 |
|   Isolated workspace copy + per-iteration file snapshot                 |
|   Pluggable Fixer (mock | openai | cli) proposes bounded patches        |
|   Deterministic keep/revert gate: target test suite + confirmed         |
|   cassettes MUST all pass (`refuted`, exit 0); failed/regressing        |
|   patches revert automatically -> Fix Report v1 JSON                    |
+-------------------------------------------------------------------------+
```

### 1.1 Stage 1 — Agentic Reliability Discovery

Stage 1 maps a repository and identifies candidate reliability hazards across six failure classes:

| Class | Hazard Pattern |
|---|---|
| `crash-after-side-effect` | External side effect emitted before durable local commit/receipt without staged intent or receiver reconciliation. |
| `non-idempotent-retry` | Mutating handler or retry path applies state updates without idempotency-key deduplication. |
| `lease-fence-regression` | Lease/lock ownership checks or writes do not enforce monotonic generation/epoch fencing tokens. |
| `stale-restore-reopen` | Snapshot restore or state reload resets durable generation/epoch without a monotonic witness fence. |
| `partial-write-io-timeout` | Durable files written directly in-place without temp-file + `fsync` + atomic rename, unchecked write/sync/close errors, or unbounded I/O. |
| `state-machine-race` | Unsynchronized shared state mutation or non-atomic read-modify-write state transitions. |

Discovery combines:

1. **Static Polyglot Repository Mapper**: inspects Go ASTs (`go/parser`, `go/ast`), Rust source files (`.rs`, skipping `#[cfg(test)]` and test-only modules), JavaScript/TypeScript (`.js`, `.mjs`, `.ts`), systemd unit files (`.service`, `.timer`, `.socket`), and configuration files (`.toml`, `.yaml`, `.yml`, `.json`, `.conf`, `.ini`) within configurable file/byte bounds (`--max-files`, default `4096`, with explicit truncation metadata `truncated`, `files_total`, `files_skipped_cap`, and `warnings` whenever the cap is hit). Skips test files, generated Go files (`// Code generated ... DO NOT EDIT.` and `*_gen.go`, opt-in via `--include-generated`), VCS/vendor/build directories, and Rust `target/` build directories while supporting repeatable `--include` path/glob filters and deterministically budgeted `FileSummary` payloads for LLM/CLI providers.
2. **Pluggable Scanner Provider** (optional): augments static hits via a uniform `Scanner` interface (`mock`, OpenAI-compatible HTTP, or external CLI via `--scanner-cmd`).
3. **Deterministic Clustering & Deduplication**: merges findings by `(class, file, symbol/line-cluster)`, assigns stable SHA-256 candidate IDs, sorts canonically, and emits **Reliability Candidate v1 JSON** (`schema: 1`, `kind: "reliability-scan"`).

### 1.2 Stage 2 — Deterministic Sandboxed Fault Verification & Shrinking

Stage 2 executes real target subprocesses inside isolated temporary sandboxes and evaluates invariants deterministically with zero LLM involvement.

#### Fault Primitives

- **Subprocess `SIGKILL` / Crash + Restart**: targets integrate with a deterministic failpoint notify/ack FIFO handshake. When the target reaches an armed failpoint, it notifies the harness and blocks; the harness immediately delivers a real OS `SIGKILL` to the target process group (`-pgid`), confirms signal termination, preserves the sandbox `state/` directory, and spawns a fresh subprocess for subsequent `restart`/recovery steps.
- **Deterministic Failpoints**: named trigger points supporting `sigkill`, injected `error`, `partial_write`, `closed_pipe`, and `timeout` actions.
- **Retry / Duplicate / Reorder Schedules**: explicit ordered step replay, deterministic step duplication (`duplicate`, `count`), and out-of-order/stale-generation delivery (`reorder`).
- **I/O, Disk, Socket, Lock, and Pipe Faults**:
  - `partial_write`: mid-write process kill, on-disk byte-prefix truncation, or torn trailing byte append to expose non-atomic persistence and torn-record recovery hazards.
  - `truncate`: OS `os.Truncate` on a validated sandbox-relative state file.
  - `overwrite`: in-place binary byte overwrite at `offset` with `hex` or `base64` payload on a validated sandbox-relative regular file (bounds-checked without extending the file).
  - `bitflip`: in-place single-byte XOR bitflip at `offset` with non-zero byte `mask` (`1..255` or `0x01..0xff`) on a validated sandbox-relative regular file.
  - `closed_pipe`: real broken OS pipe (`os.Pipe()` with closed read end) attached to subprocess stdout or `DEEPREL_BROKEN_PIPE_FD` inducing `EPIPE`.
  - `stale_socket`: real dead Unix domain socket inode (`S_IFSOCK`, `SetUnlinkOnClose(false)` + close, yielding `ECONNREFUSED`) inside `state/`.
  - `stale_lock`: stale lockfile/PID file containing a verified non-existent PID (`ESRCH`) or explicit marker inside `state/`.
  - `readonly_dir` / `writable_dir`: `chmod 0555` / `0755` on a validated sandbox directory (always restored to `0755` on teardown).
- **Controlled Timeouts**: strict `context.WithTimeout` deadline with process-group `SIGKILL` reaping and post-wait process-group verification.
- **Multi-Node Cluster & L4 TCP Chaos Proxy Primitives** (`cluster` adapter, 100% loopback stdlib `net` listeners with per-pair directed routing):
  - `start_cluster` / `stop_cluster` / `start_node` / `stop_node` / `restart_node`: declarative multi-node daemon lifecycle with per-node persistent `DEEPREL_NODE_STATE_DIR`, TCP connect (or optional HTTP) readiness probing, and strict process-group reaping on teardown.
  - `sigkill_node`: delivers real OS `SIGKILL` to a specific node's process group (`-pgid`) and reaps grandchildren cleanly.
  - `isolate_node`: partitions a node from all peers (both inbound and outbound) and **immediately severs all active proxied TCP sockets** (`SetLinger(0)` + close).
  - `block_pair`: blocks directed (or optional `bidirectional: "true"`) peer traffic `from -> to` and immediately severs matching active TCP sockets.
  - `drop_next_conn`: arms a bounded N-shot connection reset on a link or target node, marking the fault triggered only when a connection is actually dropped.
  - `delay`: injects bounded artificial TCP latency (`timeout_ms`) on new connections and forwarded stream chunks, waking immediately on `heal_all`, socket severing, or proxy close.
  - `heal_all`: clears all active partitions, pending drops, and delays (recovery control step; never satisfies `require_fault_triggered: true` by itself).
- **Go Service-Level Fault Helpers (`github.com/travisjeffery/deeprel/faulttest`)**:
  - Stdlib-only reusable helpers wired into the `go-test` adapter via `DEEPREL_FAULT_*` and `DEEPREL_FAULT_EVENTS_FILE` for HTTP (`http_timeout`, `http_redirect` cross-host 302 with local `RedirectSink` header-leak capture, `http_body_drop` real hijacked mid-body TCP reset), SQL/lock (`sql_error`, `sql_lock_timeout`, `sql_stale_tx` via `database/sql/driver` wrapper and offline `MemoryDB` session-lock tracker), and context faults (`ctx_cancel`, `ctx_deadline`, deterministic `CancelGate`).

#### Low-Friction Generic Target Onboarding (`deeprel init-target` & Target Manifest v1)

In addition to direct Go/binary fixtures implementing the `--op` protocol, Stage 2 supports declarative **Target Manifest v1** JSON (`schema: 1`, `kind: "deeprel-target"`, `deeprel-target.json`) via `internal/target/`:

- **`cli` adapter**: runs arbitrary user binaries or scripts per step inside the isolated sandbox with scrubbed environment, `DEEPREL_STEP_*` variables, stdout-attached `closed_pipe`, stdout-triggered or failpoint `sigkill`, `duplicate`, `partial_write`/`truncate`, `stale_socket`/`stale_lock`, and controlled `timeout`.
- **`http` adapter**: manages a loopback TCP (`127.0.0.1:${PORT}`) or sandbox Unix-socket (`http+unix://`) HTTP service process group with health polling, live `sigkill` + `restart` recovery, idempotency-header duplicate replay, torn-state recovery, stale-socket/lockfile recovery, controlled request timeouts, and strict loopback-only no-redirect transport.
- **`go-test` adapter**: compiles a Go package test binary once offline (`go test -c`) and drives deterministic `-test.run` executions across injected disk/process and service-level (`faulttest`) faults, importing triggered service fault records from `DEEPREL_FAULT_EVENTS_FILE` and separating clean `--- FAIL:` assertions (confirmed, exit `1`) from pre-fault panics/crashes/flag errors (error, exit `2`) and unmatched/skipped tests (inconclusive, exit `3`).
- **`rust-test` adapter**: compiles a Cargo test binary once offline (`cargo test --offline --no-run --message-format=json`, preserving `CARGO_HOME`, `RUSTUP_HOME`, `CARGO_TARGET_DIR`, `RUSTFLAGS`, and `pass_env`) and drives deterministic libtest executions across injected faults, separating `test ... FAILED` assertions and post-fault recovery crashes (confirmed, exit `1`) from pre-fault crashes/usage errors (error, exit `2`) and `running 0 tests` (inconclusive, exit `3`).
- **`cluster` adapter**: manages a multi-node daemon cluster (1..16 nodes) wired through a built-in loopback L4 TCP chaos proxy mesh (`internal/tcpproxy`) with per-pair directed listeners (`from -> to`), TCP (or optional HTTP) readiness probing, `start_cluster`/`sigkill_node`/`restart_node`/`isolate_node`/`block_pair`/`drop_next_conn`/`delay`/`heal_all`, workload `step_cmd`, and strict zero-leak process-group + socket teardown (`leaked_processes == 0`, `proxy_leaked_conns == 0`).
- **`deeprel init-target`**: inspects a repository offline (`go/parser` AST, `Cargo.toml` package/workspace detection, and executable detection) and scaffolds `deeprel-target.json`, starter Cassette v1 files (including `--kind cluster` and `--kind go-test --service-faults` Go test templates), and quickstart commands. See [docs/onboarding.md](onboarding.md).
- **`target_contract` invariant**: deterministic built-in oracle invariant inspecting declared durable `state_files` (`json`, `jsonl`, `non_empty`, `exists`, `unique_key_field`, `balance_field`), post-fault recovery (including post-fault panics/aborts during recovery so `shrink` can minimize crash-on-recovery bugs while keeping pre-fault crashes and CLI usage errors fail-closed as exit `2`), HTTP 5xx/status contracts, Go/Rust test results, process-group and proxy socket cleanup (`leaked_processes == 0`, `proxy_leaked_conns == 0`), and any custom assertions. Direct on-disk faults and un-severed cluster partition setups require at least one subsequent execution step before marking a run exercised so shrinking never produces false positives. External and cluster harnesses can also report triggered faults via `observation.facts.faults_triggered` (positive number, boolean `true`, or non-empty triggered list), satisfying `require_fault_triggered: true` natively during `verify` and `shrink`.

#### Deterministic Binary Oracle (Zero LLM-as-Verdict)

Every verification run executes an explicit post-run `observe` step (with no failpoints armed) that emits a strict `deeprel-observation` JSON document (`schema: 1`) to a harness-owned path (`DEEPREL_OBSERVATION_FILE`).

Verdict classification is strict and fail-closed:

- **`confirmed` (exit `1`)**: ONLY when execution reaches the observation step cleanly, the observation JSON parses strictly (`schema: 1`, valid UTF-8, unique keys), `exercised == true`, any required fault precondition (`require_fault_triggered`) is satisfied, and at least one deterministic invariant rule evaluates to violated with structured expected-vs-actual evidence (including target panics/aborts occurring *after* fault injection during recovery under declarative target adapters).
- **`refuted` (exit `0`)**: execution reaches observation cleanly, observation parses strictly, `exercised == true`, any required fault precondition was satisfied, and all applicable invariant rules hold.
- **`inconclusive` (exit `3`)**: execution reaches observation cleanly and observation parses strictly, but `exercised == false`, `require_fault_triggered == true` with no triggered fault in either `FaultsApplied` or `observation.facts.faults_triggered` (enforced strictly before `confirmed` so delta shrinking can never drop a required fault into a vacuous failure), or required observation fields are absent. Never promoted to `confirmed` or `refuted`.
- **`error` (exit `2`)**: ANY pre-fault crash/panic/traceback (`panic:`, `panicked at`, `RUST_BACKTRACE`, `stack backtrace:`, `fatal error:`, `Traceback`, `SIGSEGV`, `SIGABRT`), CLI/driver usage error (Go `flag`, Rust `clap`, POSIX getopt, `unknown op:`, exit 2 + `Usage:`, both pre-fault and post-fault), unexpected non-zero exit before any fault, timeout during an un-faulted step, missing/malformed observation JSON, invalid cassette, sandbox failure, or stdout/file write failure. **Pre-fault crashes, usage errors, and malformed output NEVER count as `confirmed`.**

#### Delta Shrinking, Cassette v1, and fault-cassette Schema 1 Interoperability

When a schedule confirms a failure, `deeprel shrink` runs bounded deterministic delta debugging (`ddmin`):

1. Partition-based chunk elimination (`n = 2 .. len(steps)`).
2. Single-step elimination guaranteeing 1-minimality (within budget).
3. Step-argument simplification (reducing duplicate counts, truncation lengths, timeouts, and unused args) while requiring `StatusConfirmed` on every candidate reduction.

Cassettes use **Cassette v1 JSON**, which is a strict superset of **`fault-cassette` Schema 1** (`{"schema":1,"steps":[...]}`):

- Minimal `fault-cassette` Schema 1 files containing only `{"schema":1,"steps":[...]}` (with either structured step objects or compact string step tokens) parse directly into `deeprel` for `verify`, `shrink`, and `replay`.
- `ExportSchema1()` (and CLI `--export-schema1`) exports any Cassette v1 into minimal `{"schema":1,"steps":[...]}` JSON for bidirectional interoperability.
- `deeprel replay --emit-test <file>` generates a standalone, zero-external-dependency Go (`*_test.go`, `gofmt`-formatted) or Rust (`*.rs`, `#[test]` or `#[tokio::test]` via `--test-lang auto|go|rust|rust-tokio`) regression test embedding the confirmed cassette that fails against buggy targets and passes against fixed targets.

Verdicts are emitted as **Reliability Verdict v1 JSON** (`schema: 1`, `kind: "reliability-verdict"`).

### 1.3 Stage 3 — Opt-In Hardening Loop (`deeprel fix`)

Stage 3 is explicitly opt-in and never alters a repository unless requested without `--dry-run`:

1. Copies the target workspace into an isolated temporary directory.
2. Iterates up to `--max-iters` (bounded):
   - Captures a complete pre-iteration file snapshot.
   - Invokes the pluggable `Fixer` provider with the failing verdict, cassette, relevant source excerpts, and prior attempt history.
   - Applies validated relative-path edits strictly inside the isolated workspace copy.
   - Runs the **deterministic keep/revert gate**:
     1. Target test suite (`go test ./...` or explicit `--test-cmd`) must exit `0`.
     2. Rebuilt target must pass every confirmed cassette with verdict `refuted` (exit `0`).
   - Any compile failure, test failure, `confirmed`, `inconclusive`, or `error` verdict triggers automatic byte-for-byte snapshot reversion.
   - When the gate passes, the patch is kept (and copied back to the target workspace only when `--dry-run` is false).

---

## 2. Full CLI Contract

```text
deeprel scan        [--target DIR|FILE] [--include PATTERN ...] [--max-files N]
                    [--include-generated] [--provider none|mock|openai|cli]
                    [--openai-url URL] [--openai-model MODEL] [--openai-key-env ENV]
                    [--scanner-cmd CMD | --cli-cmd CMD] [--timeout DURATION]
                    [--provider-env VAR ...] [--max-summary-bytes N]
                    [--out FILE] [--json]

deeprel init-target [--repo DIR] [--kind auto|cli|http|go-test|rust-test|cluster] [--name NAME]
                    [--out DIR] [--cmd CMD] [--build-cmd CMD] [--step-cmd CMD]
                    [--nodes N] [--client-ports] [--service-faults] [--pkg PKG]
                    [--health-url URL] [--http-path PATH] [--http-method METHOD]
                    [--idempotency-header HEADER] [--state-files SPEC ...]
                    [--unique-key-field FIELD] [--balance-field FIELD]
                    [--socket-path PATH] [--lock-path PATH]
                    [--test-pattern REGEX] [--mode-flag FLAG] [--force] [--json]

deeprel verify      --cassette FILE [--target DIR|BIN|MANIFEST] [--mode buggy|fixed]
                    [--timeout DURATION] [--out FILE] [--json]
                    (also accepts --scan FILE [--candidate ID] to verify a Stage 1 candidate)

deeprel shrink      --cassette FILE [--target DIR|BIN|MANIFEST] [--mode buggy|fixed]
                    [--max-iters N] [--timeout DURATION]
                    [--out FILE] [--export-schema1 FILE] [--json]

deeprel replay      --cassette FILE [--target DIR|BIN|MANIFEST] [--mode buggy|fixed]
                    [--timeout DURATION] [--emit-test FILE] [--test-lang auto|go|rust|rust-tokio]
                    [--test-pkg PKG] [--test-name NAME] [--export-schema1 FILE] [--json]

deeprel fix         --target DIR --cassette FILE [--cassette FILE ...]
                    [--provider mock|openai|cli] [--openai-url URL] [--openai-model MODEL]
                    [--openai-key-env ENV] [--cli-cmd CMD] [--test-cmd CMD]
                    [--max-iters N] [--dry-run] [--out FILE] [--json]

deeprel report      [--scan FILE] [--verdict FILE ...] [--fix FILE] [--out FILE] [--json]
```

### Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Pass / refuted / clean (no confirmed failure; `fix` succeeded or dry-run verified clean) |
| `1` | Confirmed reliability failure (deterministic oracle proved invariant violation; or `fix` exhausted budget with failure still confirmed) |
| `2` | Usage error, invalid/malformed input, path safety violation, harness/sandbox failure, pre-oracle crash/panic/traceback, malformed observation, or output I/O error (`/dev/full`, closed pipe) |
| `3` | Inconclusive (clean run with well-formed observation, but invariant/fault not exercised or insufficient evidence) |

All output writes (`stdout` and `--out`) are explicitly checked and flushed. Any write failure (including `/dev/full` or `EPIPE` on a closed pipe) writes a diagnostic to `stderr` and exits `2`.

---

## 3. Sandbox Trust Boundary & Fail-Closed Input Rules

1. **No Live Host Fault Injection**: faults target only child processes spawned inside per-run temporary directories (`os.MkdirTemp`) and relative paths verified to remain inside `state/` after lexical cleaning and symlink resolution.
2. **No Network Egress in Verification**: `verify`, `replay`, `shrink`, and all unit/integration tests execute 100% offline with zero external network calls. Target builds use `GOPROXY=off`. Subprocess environments are scrubbed to a strict allowlist and set `DEEPREL_NO_NETWORK=1`.
3. **Bounded Budgets & Timeouts**: every subprocess step has a hard timeout with process-group `SIGKILL` cleanup (`Setpgid: true`). Shrink iterations, fix iterations, scanned files, and JSON input sizes (`<= 1 MiB`, `<= 1024` steps, nesting depth `<= 16`) are strictly bounded.
4. **Fail-Closed Input Parsing**:
   - Rejects invalid UTF-8 bytes before decoding.
   - Rejects duplicate JSON object keys (exact case-sensitive tracking).
   - Rejects unknown or wrong-case JSON fields (no case-insensitive struct fallback).
   - Rejects trailing non-whitespace tokens after top-level JSON objects.
   - Rejects unknown schema versions (only `schema == 1` integer accepted).
   - Rejects path traversal (`..`), NUL bytes, control characters, and absolute paths in sandbox-relative fields and patch targets.

---

## 4. Pluggable Provider Interfaces

Both Stage 1 (`scan.Scanner`) and Stage 3 (`fix.Fixer`) define small stdlib-only Go interfaces with three built-in implementations:

- **Offline Mock (`mock`)**: deterministic local implementation for offline testing, demos, and CI without credentials or network access.
- **OpenAI-Compatible HTTP (`openai`)**: uses `net/http` (`POST <baseURL>/v1/chat/completions`) with bounded timeout and response size limits; verified offline exclusively against local `httptest.NewServer` test doubles.
- **External CLI (`cli`)**: invokes an explicit argv command (no shell evaluation) with JSON request on stdin, JSON response on stdout, scrubbed environment, and bounded timeout.

---

## 5. Naming Flexibility Note

An existing academic research project, `ise-uiuc/DeepREL`, operates in the deep-learning library fuzzing domain. In this repository, the module path (`github.com/travisjeffery/deeprel`) and CLI binary name (`deeprel`) are cleanly isolated to `go.mod`, `cmd/deeprel`, and documentation so the project can be renamed cleanly prior to public release if desired.

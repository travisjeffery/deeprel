# Stage 2 Target Onboarding Guide

`deeprel` supports low-friction Stage 2 fault verification for arbitrary CLI binaries, HTTP services, Go test packages, and Cargo/Rust crates without writing custom harness glue.

Use `deeprel init-target` to inspect a repository offline and scaffold a declarative Target Manifest (`deeprel-target.json`) plus starter Cassette v1 schedules ready for `deeprel verify`, `deeprel shrink`, and `deeprel replay`.

---

## 1. Quickstart (`deeprel init-target`)

Point `deeprel init-target` at a target repository:

```bash
# Auto-detect adapter kind (Go HTTP/CLI/test, Cargo binary or rust-test crate, or executable script)
deeprel init-target \
  --repo /path/to/your-repo \
  --out /path/to/your-repo/.deeprel \
  --state-files events.jsonl:jsonl:id \
  --json
```

This scaffolds:

- `.deeprel/deeprel-target.json` — declarative Target Manifest (`schema: 1`, `kind: "deeprel-target"`)
- `.deeprel/cassettes/*.json` — ready-to-run starter Cassette v1 schedules tailored to the adapter and declared state/lock/socket artifacts
- `.deeprel/README.md` — copy-paste `verify`, `shrink`, and `replay --emit-test` commands

Pass the manifest file (or the directory containing `deeprel-target.json`) directly as `--target`:

```bash
# Verify a starter cassette deterministically (exit 0: refuted, exit 1: confirmed, exit 2: error, exit 3: inconclusive)
deeprel verify --target .deeprel/deeprel-target.json --cassette .deeprel/cassettes/duplicate-retry.json --json

# Shrink a confirmed failure to a 1-minimal cassette and export fault-cassette Schema 1
deeprel shrink --target .deeprel/deeprel-target.json --cassette .deeprel/cassettes/partial-write.json \
  --out .deeprel/shrunk.json --export-schema1 .deeprel/shrunk.schema1.json --json

# Replay the minimal Schema 1 artifact or emit a standalone Go or Rust regression test
deeprel replay --target .deeprel/deeprel-target.json --cassette .deeprel/shrunk.schema1.json --json
deeprel replay --target .deeprel/deeprel-target.json --cassette .deeprel/shrunk.json \
  --emit-test ./deeprel_regression_test.go --json
deeprel replay --target .deeprel/deeprel-target.json --cassette .deeprel/shrunk.json \
  --emit-test ./tests/deeprel_regression.rs --test-lang rust --json
deeprel replay --target .deeprel/deeprel-target.json --cassette .deeprel/shrunk.json \
  --emit-test ./tests/deeprel_async_regression.rs --test-lang rust-tokio --json
```

---

## 2. Adapter Modes (`cli` | `http` | `go-test` | `rust-test`)

### CLI Adapter (`--kind cli`)

Runs a compiled binary or script inside a fresh isolated sandbox per cassette run (`DEEPREL_STATE_DIR`, scrubbed `HOME`/`TMPDIR`, `DEEPREL_NO_NETWORK=1`, and step env vars `DEEPREL_STEP_OP`, `DEEPREL_STEP_KEY`, `DEEPREL_STEP_VALUE`).

```bash
deeprel init-target \
  --repo ./my-cli \
  --kind cli \
  --state-files events.jsonl:jsonl:id,summary.json:json:balance=balance \
  --lock-path worker.lock
```

For non-Go scripts or binaries, pass `--cmd`:

```bash
deeprel init-target \
  --repo ./my-tool \
  --kind cli \
  --cmd "./bin/worker --config default" \
  --state-files state.json:json
```

### HTTP Service Adapter (`--kind http`)

Manages a long-running HTTP server process group inside the isolated sandbox, allocates an ephemeral loopback port (`127.0.0.1:${PORT}`) or sandbox Unix domain socket (`http+unix://unix/healthz` with `--socket-path`), waits for health readiness, injects live `SIGKILL`/restart/torn-state/duplicate/stale-socket/timeout faults, and guarantees process-group reaping on teardown.

```bash
# Loopback TCP HTTP service
deeprel init-target \
  --repo ./my-http-service \
  --kind http \
  --health-url 'http://127.0.0.1:${PORT}/healthz' \
  --http-path /apply \
  --state-files events.jsonl:jsonl:id \
  --lock-path service.lock

# Unix-socket HTTP service with stale-socket recovery testing
deeprel init-target \
  --repo ./my-daemon \
  --kind http \
  --socket-path daemon.sock \
  --state-files events.jsonl:jsonl:id
```

HTTP URLs are strictly restricted to loopback (`http://127.0.0.1`, `http://localhost`, `http://[::1]`) or sandbox Unix sockets (`http+unix://`); non-loopback hosts and HTTP redirects are rejected fail-closed (exit `2`). HTTP/request cassette steps (`http`, `request`, `get`, `post`, `put`, `patch`, `delete`, `health`) accept leading-`/` URL paths directly in `step.path` (or `step.url_path` on any non-fault op), while filesystem/fault `path` fields remain strictly relative inside `DEEPREL_STATE_DIR`.

### Go Test Binary Adapter (`--kind go-test`)

Compiles a Go package's test binary once offline (`GOPROXY=off GOSUMDB=off go test -c`) and executes test patterns inside the sandbox across fault-injected runs (preserving `DEEPREL_STATE_DIR` across steps within a run).

```bash
deeprel init-target \
  --repo ./my-go-pkg \
  --kind go-test \
  --pkg ./store \
  --test-pattern '^TestDurable' \
  --state-files store.json:json
```

Exit classification is strict and fail-closed:

- Clean `--- PASS:` with valid state -> `refuted` (exit `0`)
- Clean `--- FAIL:` assertion, corrupted state, or post-fault recovery panic -> `confirmed` (exit `1`)
- Pre-fault `panic:`, `fatal error:`, `SIGSEGV`, bad flags, or compile errors -> `error` (exit `2`)
- `testing: warning: no tests to run` or all tests skipped -> `inconclusive` (exit `3`)

### Rust / Cargo Binary & Test Adapter (`--kind cli` / `--kind rust-test`)

`deeprel init-target --kind auto` recognizes single-crate `Cargo.toml` packages and Cargo workspaces (`[workspace]`), skipping Cargo `target/` build directories automatically:

- Cargo binary crates (`src/main.rs`, `[[bin]]`, `src/bin/*`) scaffold `adapter: "cli"` with an offline `cargo build --offline --bin <name>` step, `build.binary: "target/debug/<name>"` (automatically resolving `${BIN}` and honoring `CARGO_TARGET_DIR`), and `CARGO_HOME`/`RUSTUP_HOME`/`CARGO_TARGET_DIR`/`RUSTFLAGS` + manifest `pass_env` preserved during `Prepare`.
- Cargo library/test crates (or explicit `--kind rust-test`) scaffold `adapter: "rust-test"`, compiling once offline via `cargo test --offline --no-run --message-format=json` and executing the compiled libtest binary inside isolated sandboxes with `--test-threads=1`.

```bash
# Auto-detect a Cargo workspace or binary crate
deeprel init-target --repo ./my-rust-crate --kind auto --state-files wal.bin:non_empty --json

# Explicitly target Cargo tests in a workspace crate
deeprel init-target --repo ./my-rust-workspace --kind rust-test --pkg storage-core --test-pattern recovery --json
```

Exit classification for `rust-test`:

- Clean `test ... ok` with valid state -> `refuted` (exit `0`)
- Deterministic `test ... FAILED`, corrupted state, or post-fault panic/abort -> `confirmed` (exit `1`)
- Pre-fault panic/crash outside libtest, CLI/option usage errors (`error: unexpected argument`, `unknown op:`, exit 2 + `Usage:`), or compile errors -> `error` (exit `2`)
- `running 0 tests` -> `inconclusive` (exit `3`)

---

## 3. Declarative Manifest (`deeprel-target.json`)

Example manifest:

```json
{
  "schema": 1,
  "kind": "deeprel-target",
  "name": "ledger-service",
  "adapter": "http",
  "workdir": ".",
  "build": {
    "cmd": ["go", "build", "-buildvcs=false", "-o", "${BIN}", "./cmd/ledger"]
  },
  "command": ["${BIN}"],
  "modes": {
    "buggy": { "args": ["--mode", "buggy"], "env": { "DEEPREL_MODE": "buggy" } },
    "fixed": { "args": ["--mode", "fixed"], "env": { "DEEPREL_MODE": "fixed" } }
  },
  "http": {
    "health_url": "http://127.0.0.1:${PORT}/healthz",
    "ready_timeout_ms": 5000,
    "shutdown_timeout_ms": 1500,
    "default_method": "POST",
    "default_path": "/apply",
    "idempotency_header": "Idempotency-Key"
  },
  "state_files": [
    { "path": "events.jsonl", "format": "jsonl", "unique_key_field": "id" },
    { "path": "summary.json", "format": "json", "balance_field": "balance" }
  ],
  "lock_path": "ledger.lock",
  "oracle": {
    "invariant": "target_contract",
    "require_fault_triggered": true
  }
}
```

### Supported Placeholders

Substituted per argv token / env value without shell evaluation:

- `${BIN}` — compiled binary path produced by `build.cmd` (or `build.binary` / inferred Cargo output binary) or `go test -c` / `cargo test --no-run`
- `${STATE_DIR}`, `${RUN_DIR}`, `${HOME}`, `${TMPDIR}`, `${WORKDIR}` — isolated sandbox and target paths
- `${PORT}`, `${ADDR}`, `${BASE_URL}`, `${HEALTH_URL}` — allocated loopback HTTP endpoints
- `${SOCKET_PATH}`, `${LOCK_PATH}` — validated full paths inside `${STATE_DIR}`
- `${MODE}` — active mode override (`--mode`)
- `${OP}`, `${KEY}`, `${VALUE}`, `${KEY_JSON}`, `${VALUE_JSON}`, `${PATH}`, `${URL_PATH}`, `${GENERATION}` — current step fields

---

## 4. Fault Primitives & Deterministic `target_contract` Oracle

Generic targets support all Stage 2 fault primitives:

| Fault Kind | Behavior |
|---|---|
| `sigkill` | Delivers `SIGKILL` to the live HTTP server process group, failpoint (`at`), or CLI process on stdout output (`bytes`) / timer (`timeout_ms`). |
| `closed_pipe` | Connects subprocess stdout to a real closed OS pipe (`EPIPE` / `SIGPIPE`) or arms `DEEPREL_BROKEN_PIPE_FD` via failpoint `at`. |
| `partial_write` | Appends torn raw bytes (`value`) or truncates (`bytes`) a validated state file in `DEEPREL_STATE_DIR`, or fires mid-write failpoint (`at`). |
| `truncate` | Truncates a validated sandbox-relative state file to `bytes`. |
| `overwrite` | Overwrites bytes in place at `offset` using `hex` or `base64` payload on a validated sandbox-relative regular file (rejects traversal, symlinks escaping state dir, invalid encoding, and out-of-bounds ranges). |
| `bitflip` | XORs the byte at `offset` with non-zero `mask` (`1..255` or `0x01..0xff`) on a validated sandbox-relative regular file. |
| `duplicate` | Replays the previous workload step `count` extra times (preserving idempotency keys/headers). |
| `reorder` | Swaps the next two adjacent workload steps. |
| `stale_socket` | Creates a real dead Unix domain socket inode (`S_IFSOCK`, `ECONNREFUSED`) at `path` (or `socket_path`). |
| `stale_lock` | Creates a stale lockfile containing a verified dead PID (or `value`) at `path` (or `lock_path`). |
| `readonly_dir` / `writable_dir` | Toggles `0555` / `0755` permissions on a validated sandbox directory (always restored on teardown). |
| `timeout` | Enforces a bounded `timeout_ms` deadline and reaps the entire subprocess group (`-pgid`) with `SIGKILL`. |

When evaluating `invariant: "target_contract"`, the deterministic binary oracle checks:

- State-file integrity (`json` / `jsonl` / `non_empty` / `required`) -> `state_corrupted == false`, `corrupted_state_files == 0`, `missing_required_state_files == 0`
- Duplicate delivery / idempotency (`unique_key_field`, `balance_field`) -> `duplicate_applies == 0`, `actual_total == expected_unique_total`
- Post-fault startup/execution recovery -> `recovery_failed == false`, `post_fault_failures == 0` (including target panics/aborts occurring *after* fault injection, while keeping pre-fault crashes and driver/CLI usage errors fail-closed at exit `2`)
- HTTP health & status contracts -> `http_5xx_count == 0`, `http_status_mismatches == 0`
- Go / Rust test assertions -> `tests_failed == 0`
- Strict teardown -> `leaked_processes == 0`
- Any additional explicit `oracle.assertions` (e.g., `epipe_silent_zero_exits == 0`)

On-disk faults (`truncate`, `partial_write`, `overwrite`, `bitflip`, `stale_socket`, `stale_lock`) require at least one subsequent target execution step before marking a run exercised, and `require_fault_triggered: true` is enforced strictly before `confirmed`; otherwise the oracle reports `inconclusive` (exit `3`). When authoring custom drivers or `observe_cmd` probes for `deeprel shrink`, ensure post-fault verification steps check their own setup preconditions (or keep `require_fault_triggered: true`) so delta shrinking always converges to a genuine fault-preserving 1-minimal reproducer.

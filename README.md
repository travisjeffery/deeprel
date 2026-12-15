# deeprel

`deeprel` is a standalone, zero-dependency Go harness for **agentic reliability discovery**, **deterministic sandboxed fault verification**, **automatic schedule shrinking**, **replayable cassettes**, and **opt-in bounded hardening**.

Probabilistic analyzers may propose where a system might fail and propose patches to fix it, but **never render verdicts**. Every confirmation, refutation, shrink step, and patch keep/revert decision is proved by a pure deterministic binary oracle over real isolated subprocess execution.

See [docs/architecture.md](docs/architecture.md) for the full design specification.

## Architecture Overview

1. **Stage 1 — Reliability Discovery (`deeprel scan`)**
   Polyglot static repository hazard scanner (`.go` AST with generated-file filtering, `.rs` Rust, `.js`/`.mjs`/`.ts`, systemd `.service`/`.timer`/`.socket`, and `.toml`/`.yaml`/`.yml`/`.json`/`.conf`/`.ini` config files, default `--max-files 4096` with explicit truncation metadata and repeatable `--include` filtering) + pluggable `Scanner` interface (`mock`, OpenAI-compatible HTTP, or external CLI via `--scanner-cmd`) targeting six failure classes (`crash-after-side-effect`, `non-idempotent-retry`, `lease-fence-regression`, `stale-restore-reopen`, `partial-write-io-timeout`, `state-machine-race`), clustered and deduplicated into **Reliability Candidate v1 JSON**.
2. **Stage 2 — Low-Friction Target Onboarding, Deterministic Fault Verification, Shrinking & Replay (`deeprel init-target | verify | shrink | replay`)**
   Inspects repositories offline with `deeprel init-target` to scaffold declarative Target Manifests (`deeprel-target.json`) and starter cassettes for `cli`, `http`, `go-test`, `rust-test`, and multi-node `cluster` targets (in addition to direct Stage 2 Go/binary targets). Runs isolated per-run temporary sandboxes with scrubbed environments, bounded timeouts, process-group reaping, and real fault primitives (`SIGKILL` + restart, retry/duplicate/reorder schedules, partial writes/torn appends, file truncation, binary `overwrite`/`bitflip`, broken pipes / `EPIPE`, stale Unix sockets and lockfiles, read-only directories, loopback L4 TCP chaos proxy `isolate_node`/`block_pair`/`drop_next_conn`/`delay`/`sigkill_node`/`heal_all`, Go service-level `faulttest` HTTP/SQL/context helpers, and controlled timeouts). Evaluated by a strict deterministic binary oracle (**zero LLM-as-verdict**) into **Reliability Verdict v1 JSON** and delta-shrunk into minimal **Cassette v1 JSON** (bidirectionally interoperable with `fault-cassette` Schema 1: `{"schema":1,"steps":[...]}`) plus generated Go or Rust regression tests (`--emit-test`). See [docs/onboarding.md](docs/onboarding.md).
3. **Stage 3 — Opt-In Hardening Loop (`deeprel fix`)**
   Bounded iterative repair (`--max-iters`, `--dry-run`) running on an isolated workspace copy with per-iteration snapshots. A pluggable `Fixer` proposes patches; the target test suite plus every confirmed cassette act as the sole deterministic keep/revert gate.

## Requirements

- Linux or macOS (`amd64` / `arm64`, POSIX subprocess environment)
- Go 1.24+ (standard library only — zero external dependencies, 100% offline buildable) for `go install`, building from source, or running Go targets/tests

## Install

### Prebuilt Binaries (Linux & macOS)

Download the `.tar.gz` archive for your OS and architecture (`linux` or `darwin`, `amd64` or `arm64`) along with `checksums.txt` from [GitHub Releases](https://github.com/travisjeffery/deeprel/releases/latest):

```bash
# Replace VERSION, OS (linux|darwin), and ARCH (amd64|arm64) as needed
VERSION=0.1.0 OS=linux ARCH=amd64
ARCHIVE="deeprel_${VERSION}_${OS}_${ARCH}.tar.gz"
curl -fsSLO "https://github.com/travisjeffery/deeprel/releases/download/v${VERSION}/${ARCHIVE}"
curl -fsSLO "https://github.com/travisjeffery/deeprel/releases/download/v${VERSION}/checksums.txt"
grep " ${ARCHIVE}\$" checksums.txt | sha256sum -c -   # macOS: shasum -a 256 -c -
tar -xzf "${ARCHIVE}" deeprel
./deeprel version
```

Move `deeprel` onto your `PATH` (for example `/usr/local/bin/deeprel`) if you want to invoke it globally.

### Go Install

```bash
go install github.com/travisjeffery/deeprel/cmd/deeprel@latest
deeprel version
```

### Build from Source

```bash
git clone https://github.com/travisjeffery/deeprel.git
cd deeprel
go build -o deeprel ./cmd/deeprel
go test -race -count=1 ./...
```

## Quickstart

From a checkout of this repository (building `./deeprel` as above, or using a `deeprel` binary on your `PATH`), run an end-to-end offline workflow against the bundled `fixtures/outbox-crash` target:

```bash
# 1. Stage 1: discover reliability candidates (supports --include path/glob filters and polyglot targets)
./deeprel scan --target fixtures/outbox-crash --provider mock --out /tmp/scan.json --json

# 2. Stage 2: verify a discovered candidate against buggy (exit 1: confirmed) vs fixed (exit 0: refuted)
./deeprel verify --scan /tmp/scan.json --target fixtures/outbox-crash --mode buggy --out /tmp/verdict-buggy.json --json
./deeprel verify --scan /tmp/scan.json --target fixtures/outbox-crash --mode fixed --json

# 3. Stage 2: shrink a failing cassette, export fault-cassette Schema 1, and emit a Go regression test
cat <<'EOF' > /tmp/outbox-bloated.json
{
  "schema": 1,
  "id": "outbox-demo",
  "fixture": "outbox-crash",
  "oracle": { "invariant": "at_most_once_delivery", "require_fault_triggered": true },
  "steps": [
    { "op": "noop" },
    { "op": "enqueue", "key": "msg-1", "value": "order-100" },
    { "op": "fault", "kind": "sigkill", "at": "after_deliver_before_commit" },
    { "op": "deliver" },
    { "op": "noop" },
    { "op": "restart" },
    { "op": "deliver" }
  ]
}
EOF

./deeprel shrink --cassette /tmp/outbox-bloated.json --target fixtures/outbox-crash --mode buggy \
  --out /tmp/outbox-shrunk.json --export-schema1 /tmp/outbox-schema1.json --json

./deeprel replay --cassette /tmp/outbox-shrunk.json --target fixtures/outbox-crash --mode buggy \
  --emit-test /tmp/outbox_regression_test.go --json

# 4. Stage 3: opt-in hardening dry-run (leaves workspace untouched)
./deeprel fix --target fixtures/outbox-crash --cassette /tmp/outbox-shrunk.json \
  --provider mock --max-iters 3 --dry-run --out /tmp/fix.json --json

# 5. Aggregate report across stages
./deeprel report --scan /tmp/scan.json --verdict /tmp/verdict-buggy.json --fix /tmp/fix.json --json
```

### Onboarding a New Repository (CLI / HTTP / Go-Test / Rust-Test / Cluster Targets)

Scaffold a declarative `deeprel-target.json` manifest and starter fault cassettes in one command:

```bash
# Inspect repo offline and scaffold .deeprel/deeprel-target.json + starter cassettes
./deeprel init-target --repo /path/to/repo --kind auto --state-files events.jsonl:jsonl:id --json

# Verify, shrink to 1-minimal Schema 1, and emit a Go or Rust regression test
./deeprel verify --target /path/to/repo/.deeprel/deeprel-target.json \
  --cassette /path/to/repo/.deeprel/cassettes/duplicate-retry.json --json
./deeprel shrink --target /path/to/repo/.deeprel/deeprel-target.json \
  --cassette /path/to/repo/.deeprel/cassettes/partial-write.json \
  --out /tmp/shrunk.json --export-schema1 /tmp/shrunk.schema1.json --json
```

See [docs/onboarding.md](docs/onboarding.md) for `cli`, `http` (loopback TCP and Unix sockets), `go-test` (including stdlib `faulttest` HTTP/SQL/context helpers), `rust-test`, and multi-node `cluster` (L4 TCP chaos proxy) options.

## CLI Contract & Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Pass / refuted / clean |
| `1` | Confirmed reliability failure (deterministic oracle proved an invariant violation) |
| `2` | Usage error, malformed/unsafe input, sandbox error, pre-oracle crash/panic/traceback, malformed observation, or stdout/file I/O error |
| `3` | Inconclusive (clean run with well-formed observation, but invariant/fault not exercised or insufficient evidence) |

A pre-oracle crash, panic, stderr traceback, or malformed observation **never** counts as `confirmed` (exit `1`); it always fails closed as exit `2`.

## Bundled Fixtures

Each fixture is a real executable Go subprocess operating on real durable files in `DEEPREL_STATE_DIR` with `--mode buggy` and `--mode fixed` implementations:

- `fixtures/outbox-crash`: crash (`SIGKILL`) between external delivery and durable local commit; fixed with staged intent + receiver-side `effect_id` receipt reconciliation.
- `fixtures/retry-store`: non-idempotent duplicate retries and torn in-place state writes on crash; fixed with an idempotency key ledger and atomic temp-file + `fsync` + `rename` persistence.
- `fixtures/restore-fence`: stale snapshot restore regressing active generation and reopening old leases; fixed with a durable monotonic generation/epoch witness fence.

## Cassette v1 & `fault-cassette` Schema 1 Interoperability

Cassette v1 JSON is a strict superset of `fault-cassette` Schema 1 (`{"schema":1,"steps":[...]}`):

- Minimal Schema 1 files (`{"schema":1,"steps":[...]}` with structured step objects or compact string tokens) replay directly in `deeprel verify`, `deeprel shrink`, and `deeprel replay`.
- `--export-schema1` exports any Cassette v1 into minimal `{"schema":1,"steps":[...]}` JSON.
- Input parsing fails closed on invalid UTF-8, duplicate case-sensitive JSON keys, wrong-case or unknown fields, unknown schema versions, oversized payloads (`> 1 MiB`), excessive step counts (`> 1024`), deep nesting (`> 16`), and path traversal (`..`, absolute sandbox-relative paths, or symlink escapes).

## Case Studies

Real-world reliability and chaos audits powered by `deeprel` (**87 confirmed bugs** and **86 shrunk Schema 1 cassettes** across three production/OSS systems — including **41 newly confirmed Phase 4 bugs**, **50 verified 1-minimal Schema 1 cassettes**, and **150/150 consecutive offline replays**):

| Case Study | Round 1 | Phase 4 (PR #5 & PR #6 Chaos / Disk / `faulttest`) | Cumulative Total |
|---|---|---|---|
| **[`jocko` (Rust Kafka / Raft Broker)](docs/case-studies/jocko.md)** | 21 bugs fixed & 32 cassettes refuted ([jocko#206](https://github.com/travisjeffery/jocko/pull/206), [jocko#207](https://github.com/travisjeffery/jocko/pull/207)) | **11 new bugs** (5 P0, 6 P1), **12** 1-minimal cassettes (**36/36** replays) | **32 bugs**, **44 cassettes** |
| **[Production IaC / Kubernetes / DR Control Plane (Anonymized)](docs/case-studies/iac-control-plane.md)** | 25 bugs (4 P0, 12 P1, 9 P2), 4 cassettes; all 4 P0s subsequently fixed & both Round-1 P0 cassettes refuted (`exit 1` -> `exit 0`) | **16 new bugs** (11 P1, 5 P2), **24** 1-minimal cassettes (**72/72** replays + **23/23** `-race` clean, `-67.9%` OpenAPI scan noise) | **41 bugs**, **28 cassettes** |
| **[Production Go JIT Access-Control Service (Anonymized)](docs/case-studies/jit-access-service.md)** | — | **14 bugs** (1 P0, 8 P1, 5 P2), **14** 1-minimal cassettes (**42/42** replays, real PG + L4 TCP chaos) | **14 bugs**, **14 cassettes** |

- **[`jocko` (Rust Distributed Kafka / Raft Broker)](docs/case-studies/jocko.md)** — Two-round audit of [`travisjeffery/jocko`](https://github.com/travisjeffery/jocko): Round 1 fixed **21 confirmed bugs** and verified **32 shrunk Schema 1 cassettes** (`confirmed` -> `refuted`) across [jocko#206](https://github.com/travisjeffery/jocko/pull/206) and [jocko#207](https://github.com/travisjeffery/jocko/pull/207); Phase 4 exercised native Rust scanning (`0 -> 39` `.rs` files), `rust-test`, binary disk `bitflip`/`overwrite`, Rust `--emit-test`, and 3-broker `cluster` L4 TCP chaos (`block_pair`, `isolate_node`, `drop_next_conn`, `delay`, `sigkill_node`, `start_node`, `heal_all`) to expose **11 new P0/P1 bugs** backed by **12 1-minimal cassettes (36/36 replays)**.
- **[Production IaC / Kubernetes / DR Control Plane (Anonymized)](docs/case-studies/iac-control-plane.md)** — Offline, zero-egress two-round audit: Round 1 proved **25 bugs** (4 P0, 12 P1, 9 P2; 31 `-race` reproducers across 12 packages; 4 1-minimal Schema 1 cassettes), with all **4 P0s subsequently fixed** and both Round-1 P0 cassettes flipping `exit 1` -> `exit 0`; Phase 4 scanned 1,403/1,404 files unsharded (cutting OpenAPI noise **-67.9%**, `137 -> 44`) and used Go `faulttest` + a 2-node L4 TCP chaos proxy to confirm **16 new bugs** (11 P1, 5 P2 — including 5 newly proved Round-1 suspects) across **24 1-minimal cassettes (72/72 replays + 23/23 `-race` clean)**.
- **[Production Go JIT Access-Control Service (Anonymized)](docs/case-studies/jit-access-service.md)** — Offline Phase 4 audit across all 45 Go files and SQL migrations using Go `faulttest` (`http_redirect`, `http_body_drop`, `sql_lock_timeout`, `sql_error`, `ctx_cancel` + real PostgreSQL) and the `cluster` L4 TCP chaos proxy (`delay`, `drop_next_conn`): **14 confirmed bugs** (1 P0 emergency-revoke contract mismatch, 8 P1 zombie access / empty-directory wipe / L4 stall / missing `CheckRedirect` across 4 privileged clients / unconfirmed grant recovery deadlock, 5 P2) backed by **14 1-minimal Schema 1 cassettes (42/42 replays)**.

## Optional Integrations

- **Pi Extension & Skill ([integrations/pi/README.md](integrations/pi/README.md))**: Optional thin, zero-dependency TypeScript Pi extension and skill wrapping the standalone `deeprel` CLI for bounded reliability hardening campaigns (`scan` -> `init-target`/`verify` -> `shrink` -> edit -> `replay` -> keep/revert) with live TUI status, iteration/timeout budgets, git cleanliness & revert guardrails, and SHA-256 frozen cassette/manifest immutability. The Go core remains 100% standalone and decoupled.

## License

MIT — see [LICENSE](LICENSE).

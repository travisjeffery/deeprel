# Stage 2 Target Onboarding Guide

`deeprel` supports low-friction Stage 2 fault verification for arbitrary CLI binaries, HTTP services, Go test packages, Cargo/Rust crates, and multi-node TCP/daemon clusters without writing custom harness glue.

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

- `.deeprel/deeprel-target.json` — declarative Target Manifest (`schema: 1`, `kind: "deeprel-target"`). When `--name` is omitted, `init-target` derives the target name from the root `Cargo.toml` `[package].name` (Cargo targets) or `go.mod` module basename (Go targets, stripping major-version suffixes such as `/v2`), falling back to the repository directory name.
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

## 2. Adapter Modes (`cli` | `http` | `go-test` | `rust-test` | `cluster`)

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

Exit classification uses structured `go test -json` / `-test.v=test2json` output and is strict and fail-closed:

- Clean `--- PASS:` with valid state -> `refuted` (exit `0`)
- Clean `--- FAIL:` assertion (including tests that `recover()` a panic and report it via `t.Fatalf`/`t.Errorf`), corrupted state, or post-fault unrecovered crash -> `confirmed` (exit `1`), with bounded failing assertion and `--- FAIL:` lines captured in `observation.facts.failed_test_output`
- Pre-fault unrecovered `panic:` / `fatal error:` / `SIGSEGV`, bad flags, or compile errors -> `error` (exit `2`)
- `testing: warning: no tests to run` or all tests skipped -> `inconclusive` (exit `3`)

By default, Go builds run offline with `CGO_ENABLED=0`. Set top-level `"cgo": true` in `deeprel-target.json` to opt in to `CGO_ENABLED=1` (for example to compile and run `go test -race -c` or CGO-backed packages).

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

### Multi-Node Cluster & L4 TCP Chaos Proxy Adapter (`--kind cluster`)

Manages a multi-node daemon cluster (1..16 nodes) inside a single isolated sandbox with distinct loopback TCP ports per node, a persistent per-node data directory (`DEEPREL_NODE_STATE_DIR`), TCP connect (or optional HTTP) readiness probing, strict process-group reaping on teardown, and a built-in zero-root stdlib **L4 TCP chaos proxy mesh**.

For every ordered peer pair `(from -> to)`, the proxy opens a dedicated loopback TCP listener so peer identity is known strictly at L4 without protocol parsing or root privileges. Every node receives its proxied peer endpoints in `DEEPREL_PEERS` and `DEEPREL_PEER_ADDR_<PEER_ID>`, while workload drivers and `observe_cmd` receive real node/client endpoints and `DEEPREL_CLUSTER_TOPOLOGY_FILE`.

```bash
deeprel init-target \
  --repo ./my-distributed-broker \
  --kind cluster \
  --nodes 3 \
  --client-ports \
  --step-cmd '${BIN} client' \
  --json
```

Example cluster manifest (`deeprel-target.json`):

```json
{
  "schema": 1,
  "kind": "deeprel-target",
  "name": "raft-kv-cluster",
  "adapter": "cluster",
  "workdir": ".",
  "build": {
    "cmd": ["go", "build", "-buildvcs=false", "-o", "${BIN}", "./cmd/kvnode"]
  },
  "command": ["${BIN}", "daemon"],
  "modes": {
    "buggy": { "args": ["--mode", "buggy"] },
    "fixed": { "args": ["--mode", "fixed"] }
  },
  "cluster": {
    "node_count": 3,
    "ready_timeout_ms": 5000,
    "shutdown_timeout_ms": 1500,
    "client_ports": true,
    "ready_mode": "tcp",
    "step_cmd": ["${BIN}", "client"]
  },
  "observe_cmd": ["${BIN}", "observe"],
  "oracle": {
    "invariant": "target_contract",
    "require_fault_triggered": true,
    "assertions": [
      { "name": "no_stale_leader_writes", "metric": "stale_writes", "op": "eq", "value": 0 }
    ]
  }
}
```

Cluster lifecycle and L4 TCP chaos steps (accepted both as top-level `op` and as `{"op":"fault","kind":"..."}`):

| Operation / Fault | Parameters | Behavior |
|---|---|---|
| `start_cluster` / `stop_cluster` | — | Starts all nodes (probing TCP or HTTP readiness) or gracefully stops all nodes. |
| `start_node` / `stop_node` / `restart_node` | `key` or `args.node` | Manages a single node while preserving `${NODE_STATE_DIR}` and ports. |
| `sigkill_node` | `key` or `args.node` | Delivers real OS `SIGKILL` to the node's process group (`-pgid`) and reaps children. |
| `isolate_node` | `key` or `args.node` | Blocks all inbound and outbound peer links for the node and **immediately severs all active TCP sockets** (`SetLinger(0)` + close). |
| `block_pair` | `key` (`from`), `value` (`to`), optional `args.bidirectional: "true"` | Blocks peer traffic `from -> to` (or both directions) and immediately severs matching active TCP sockets. |
| `drop_next_conn` | `key`/`value` (or `args.from`/`args.to`), optional `count` (default 1) | Immediately resets the next `count` newly accepted TCP connections on the matching link; marked triggered only once a connection is actually dropped. |
| `delay` | `key` (target node or `from`), optional `value` (`to`), `timeout_ms` | Injects artificial latency on new connections and forwarded TCP chunks; marked triggered once traffic hits the delayed link. |
| `heal_all` | — | Clears all isolations, blocked pairs, pending drops, and delays (does not by itself satisfy `require_fault_triggered: true`). |

Cluster placeholders and environment variables:

- `${NODE_ID}` / `DEEPREL_NODE_ID` (defaults to 1-based `node1`, `node2`, ... unless custom `cluster.nodes[].id` entries are configured), `${NODE_INDEX}` / `DEEPREL_NODE_INDEX` (always 0-based: `0`, `1`, `2`, ...), `${NODE_STATE_DIR}` / `DEEPREL_NODE_STATE_DIR`
- `${NODE_PORT}` / `${NODE_ADDR}` / `DEEPREL_NODE_PORT` / `DEEPREL_NODE_ADDR` (real peer listen address)
- `${CLIENT_PORT}` / `${CLIENT_ADDR}` / `DEEPREL_CLIENT_PORT` / `DEEPREL_CLIENT_ADDR` (distinct port when `client_ports: true`; individual entries in `cluster.nodes[]` may set `"client_port": false` to opt out for auxiliary/mock nodes that do not expose a client listener)
- `${PEERS}` / `DEEPREL_PEERS` (`peer=127.0.0.1:proxyPort,...`) and `${PEER_ADDR_<UPPER_ID>}` / `DEEPREL_PEER_ADDR_<UPPER_ID>` (routed through the per-pair L4 chaos proxy; `<UPPER_ID>` is the uppercased node ID with non-alphanumeric characters normalized to `_`, e.g., `node1` -> `DEEPREL_PEER_ADDR_NODE1`, `broker-a` -> `DEEPREL_PEER_ADDR_BROKER_A`)
- `${INBOUND_PROXY_ADDR}` / `DEEPREL_INBOUND_PROXY_ADDR`, `${INBOUND_PROXY_PORT}` / `DEEPREL_INBOUND_PROXY_PORT`, `${INBOUND_PROXY_ADDR_<UPPER_ID>}` / `DEEPREL_INBOUND_PROXY_ADDR_<UPPER_ID>`, and `${ALL_INBOUND_PROXIES}` / `DEEPREL_ALL_INBOUND_PROXIES` (when `cluster.inbound_proxy: true`; also written as `inbound_proxy_addr` in `cluster-topology.json`)
- `${ALL_NODES}` / `DEEPREL_ALL_NODES`, `${ALL_CLIENT_NODES}` / `DEEPREL_ALL_CLIENT_NODES`, `${NODE_ADDR_<UPPER_ID>}`, `${CLIENT_ADDR_<UPPER_ID>}`, `${CLUSTER_TOPOLOGY_FILE}` / `DEEPREL_CLUSTER_TOPOLOGY_FILE`

Readiness timeouts explicitly report whether `peer_addr` or `client_addr` failed to become ready (along with the last connection error or HTTP status code for `ready_mode: "http"`).

#### Single-Advertised-Address Protocols (`cluster.inbound_proxy: true`)

Some broker and consensus protocols advertise a single peer address to the whole cluster instead of taking a separate per-source peer map. Set `"inbound_proxy": true` under `"cluster"` to open one shared loopback inbound proxy listener per node:

- Each node binds its real socket on `${NODE_ADDR}` and advertises `${INBOUND_PROXY_ADDR}` (and peers/clients dial `${INBOUND_PROXY_ADDR_<UPPER_ID>}` or `inbound_proxy_addr` from `DEEPREL_CLUSTER_TOPOLOGY_FILE`).
- `isolate_node`, `drop_next_conn` (targeted by destination node or wildcard), `delay` (targeted by destination node or wildcard), and `heal_all` intercept and sever traffic on inbound proxies automatically.
- Per-pair `block_pair` (`from -> to`) requires source identity and continues to operate on the per-pair `DEEPREL_PEER_ADDR_<UPPER_ID>` listeners.

#### External & Cluster Fault Accounting (`observation.facts.faults_triggered`)

Custom cluster harnesses or `observe_cmd` probes that inject faults outside `deeprel`'s built-in `op: "fault"` steps can report triggered faults in `observation.facts.faults_triggered` as a positive integer (`2`), boolean (`true`), or non-empty triggered list (`["isolate_node:node1"]`):

```json
{
  "schema": 1,
  "kind": "deeprel-observation",
  "exercised": true,
  "metrics": { "stale_writes": 1 },
  "facts": { "faults_triggered": 1 }
}
```

When `require_fault_triggered: true`, the deterministic oracle honors `observation.facts.faults_triggered` (rejecting `0`, `false`, or `[]` as `inconclusive`, exit `3`), so external and cluster chaos campaigns work natively with `deeprel verify` and `deeprel shrink`.

---

## 3. Go Service-Level Fault-Injection Helpers (`faulttest`)

Package `github.com/travisjeffery/deeprel/faulttest` provides stdlib-only, zero-external-dependency fault helpers for Go services that run both standalone in plain `go test` and declaratively under `deeprel`'s `go-test` adapter.

Scaffold a ready-to-adapt template and starter service-fault cassettes in one command:

```bash
deeprel init-target \
  --repo ./my-go-service \
  --kind go-test \
  --service-faults \
  --json
```

When a cassette step arms a service fault (`http_timeout`, `http_redirect`, `http_body_drop`, `sql_error`, `sql_lock_timeout`, `sql_stale_tx`, `ctx_cancel`, `ctx_deadline`), `deeprel` passes `DEEPREL_FAULT_*` and `DEEPREL_FAULT_EVENTS_FILE` to the compiled Go test binary. Calling `faulttest.FromEnv()` reads the armed fault (or returns a clean no-op controller when no fault step is present) and automatically records every real activation back to `deeprel`'s oracle.

### HTTP Faults (Timeout, Cross-Host 302 Redirect, Mid-Body TCP Drop)

```go
func TestUpstreamClientFaults(t *testing.T) {
	ctrl := faulttest.FromEnv()
	srv := faulttest.NewHTTPServer(ctrl, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`+"\n")
	}))
	defer srv.Close()

	body, err := myClient.Fetch(context.Background(), srv.URL()+"/upstream", "Bearer secret")
	if ctrl.TriggeredCount() == 0 {
		return // shrinker precondition guard (no fault armed)
	}
	if srv.RedirectSink().HeaderLeaked("Authorization") {
		t.Fatalf("cross-host 302 redirect leaked Authorization to %s", srv.RedirectURL())
	}
	if err == nil && len(body) > 0 && ctrl.Events()[0].Kind == faulttest.KindHTTPBodyDrop {
		t.Fatalf("client ignored mid-body TCP drop/truncation")
	}
}
```

Use `faulttest.WrapTransport(baseRT, ctrl)` when injecting HTTP timeout, cross-host redirect, or mid-body `io.ErrUnexpectedEOF` faults directly at the `http.RoundTripper` layer without binding sockets.

To restrict an HTTP fault (`http_redirect`, `http_body_drop`, or `http_timeout`) to a specific HTTP verb in either `HTTPServer` or `WrapTransport`, pass an optional case-insensitive `args.method` filter (for example `{"op":"fault","kind":"http_redirect","at":"/items","args":{"method":"DELETE"}}`). Requests with other methods pass through cleanly without decrementing the fault's `count` budget.

For HTTPS targets (for example testing HTTPS-to-HTTP downgrade redirects, pinned CA handling, or mid-body TLS resets), use `faulttest.NewTLSHTTPServer(ctrl, fallback, opts...)`:

```go
srv := faulttest.NewTLSHTTPServer(ctrl, handler)
defer srv.Close()

client := srv.Client() // cloned http.Client + Transport trusting srv.CertPool()
// srv.Certificate() and srv.CertPool() are also available for custom TLS configs.
// srv.RedirectSink() captures cross-host/downgrade redirects just like NewHTTPServer.
```

### SQL & Lock Error Injection (`database/sql/driver` Wrapper + `MemoryDB`)

Wrap any existing `database/sql/driver.Connector` (or `driver.Driver` via `ConnectorFromDriver`) with `faulttest.NewSQLInjector(ctrl)` — or use `faulttest.OpenMemoryDB(ctrl)` for zero-dependency offline pool/session-lock tests:

```go
func TestAdvisoryUnlockAndTransactions(t *testing.T) {
	ctrl := faulttest.FromEnv()
	db, mem := faulttest.OpenMemoryDB(ctrl) // or faulttest.NewSQLInjector(ctrl).OpenDB(realConnector)
	defer db.Close()

	_ = runWithAdvisoryLock(context.Background(), db, "job-lock")
	if ctrl.TriggeredCount() == 0 {
		return // shrinker precondition guard
	}
	if leaked := mem.LeakedLocks(); len(leaked) > 0 {
		t.Fatalf("session advisory lock leaked in sql.DB pool after unlock error: %v", leaked)
	}
}
```

Supported SQL cassette faults:

- `{"op":"fault","kind":"sql_lock_timeout","at":"UPDATE leases","timeout_ms":25}` -> injects `faulttest.ErrLockTimeout`
- `{"op":"fault","kind":"sql_stale_tx","at":"COMMIT"}` -> poisons the transaction and returns `faulttest.ErrStaleTransaction`
- `{"op":"fault","kind":"sql_error","at":"pg_advisory_unlock","value":"bad_conn"}` -> injects `driver.ErrBadConn` (or `deadlock`, `lock_timeout`, `stale_tx`, or custom error text)

### Context Cancel & Deadline Faults

```go
func TestCleanupOnCallerCancel(t *testing.T) {
	ctrl := faulttest.FromEnv()
	ctx, cancel := faulttest.ContextFromController(context.Background(), ctrl, "cleanup")
	defer cancel()

	store := &CleanupStore{}
	_ = putWithCleanup(ctx, store)
	if ctrl.TriggeredCount() == 0 {
		return // shrinker precondition guard
	}
	if !store.Cleaned {
		t.Fatal("cleanup skipped because canceled/expired caller context was reused")
	}
}
```

For zero-sleep deterministic cancellation at an exact call boundary (for example singleflight coalescing or lock-wait handoff), use `gate := faulttest.NewCancelGate(parent, ctrl, "flight", 2)` and call `gate.Tick()` synchronously.

---

## 4. Declarative Manifest (`deeprel-target.json`)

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

## 5. Fault Primitives & Deterministic `target_contract` Oracle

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
| `sigkill_node` | (`cluster`) Sends `SIGKILL` to a specific cluster node process group (`-pgid`) and reaps children cleanly. |
| `isolate_node` | (`cluster`) Partitions a node from all peers in the L4 TCP chaos proxy and immediately severs active sockets. |
| `block_pair` | (`cluster`) Blocks directed (or bidirectional) peer traffic `from -> to` and immediately severs matching active sockets. |
| `drop_next_conn` | (`cluster`) Drops the next `count` accepted TCP connections on the matching peer link (triggered only when a drop occurs). |
| `delay` | (`cluster`) Injects artificial TCP latency (`timeout_ms`) on new connections and forwarded stream data. |
| `heal_all` | (`cluster`) Clears all active network partitions, pending drops, and delays (never satisfies `require_fault_triggered: true` alone). |
| `http_timeout` / `http_redirect` / `http_body_drop` | (`go-test` / `faulttest`) Arms HTTP timeout/stall, cross-host 302 redirect, or real hijacked mid-body TCP drop/reset. |
| `sql_error` / `sql_lock_timeout` / `sql_stale_tx` | (`go-test` / `faulttest`) Arms `database/sql/driver` SQL error, lock timeout, or stale-transaction faults. |
| `ctx_cancel` / `ctx_deadline` | (`go-test` / `faulttest`) Arms deterministic context cancellation or deadline expiration. |

When evaluating `invariant: "target_contract"`, the deterministic binary oracle checks:

- State-file integrity (`json` / `jsonl` / `non_empty` / `required`) -> `state_corrupted == false`, `corrupted_state_files == 0`, `missing_required_state_files == 0`
- Duplicate delivery / idempotency (`unique_key_field`, `balance_field`) -> `duplicate_applies == 0`, `actual_total == expected_unique_total`
- Post-fault startup/execution recovery -> `recovery_failed == false`, `post_fault_failures == 0` (including target panics/aborts occurring *after* fault injection, while keeping pre-fault crashes and driver/CLI usage errors fail-closed at exit `2`)
- HTTP health & status contracts -> `http_5xx_count == 0`, `http_status_mismatches == 0`
- Go / Rust test assertions -> `tests_failed == 0`
- Strict teardown -> `leaked_processes == 0`, `proxy_leaked_conns == 0`
- Any additional explicit `oracle.assertions` (e.g., `epipe_silent_zero_exits == 0`)

Manifest and cassette `oracle` blocks merge at the field level: a cassette that sets only `oracle.invariant` or `oracle.require_fault_triggered` inherits unset fields (including `oracle.assertions` and `oracle.require_fault_triggered`) from `deeprel-target.json`. To explicitly override manifest defaults in a cassette, set `"require_fault_triggered": false` or `"assertions": []` directly in the cassette's `oracle` block.

On-disk faults (`truncate`, `partial_write`, `overwrite`, `bitflip`, `stale_socket`, `stale_lock`) and un-severed cluster network faults require at least one subsequent execution step before marking a run exercised, and `require_fault_triggered: true` is enforced strictly before `confirmed`; otherwise the oracle reports `inconclusive` (exit `3`).

---

## 6. Shrinker Soundness & Precondition Guard Pattern

Delta shrinking (`deeprel shrink`) repeatedly deletes setup and fault steps to find a 1-minimal failing schedule. By default (`--pin-rules=true`), `deeprel shrink` pins the initial baseline's failing violation rule set (`Violations[].Rule`) and only accepts candidate subsets that reproduce every baseline rule. This prevents delta debugging from deleting a setup step and trading the real target violation for an unrelated downstream error (pass `--pin-rules=false` to opt out).

Even with rule pinning and `require_fault_triggered: true`, if a post-fault assertion or probe **assumes** earlier setup steps ran (for example asserting a new leader took over without checking that a different leader was actually elected, or failing trivially when a Go test runs with no fault armed), shrinking can retain unrelated steps or trip an unintended failure mode.

Follow two rules when writing custom probes, cluster checks, and `faulttest` Go tests:

1. **Keep `require_fault_triggered: true`** (and report `observation.facts.faults_triggered` for external/cluster harnesses) so deleting the sole fault step always classifies as `inconclusive` (exit `3`), never `confirmed` (exit `1`).
2. **Guard post-fault assertions on their setup/fault preconditions** so the probe is a clean no-op when setup or fault injection did not occur:

```go
// Bad: assumes isolate_node happened and fails even if no new leader was elected.
if probeStaleLeaderAccepted() {
	recordViolation("stale_leader_write")
}

// Good: explicitly checks the precondition (new leader elected / fault triggered)
// before reporting an invariant violation.
if newLeader != "" && newLeader != origLeader && probeStaleLeaderAccepted(origLeader) {
	recordViolation("stale_leader_write")
}
```

In Go `faulttest` suites, check `if ctrl.TriggeredCount() == 0 { return }` before asserting fault-conditioned invariants. When `deeprel shrink` removes the fault step, `faulttest.FromEnv()` arms no fault, the healthy test passes (`refuted`), and delta debugging converges deterministically to the minimal fault-preserving reproducer.

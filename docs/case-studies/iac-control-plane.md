# Case Study: Auditing a Production IaC / Kubernetes / DR Control Plane (Anonymized)

> **Anonymization note:** This case study summarizes a two-round `deeprel` Stage 1 + Stage 2 reliability and chaos audit conducted against a production Go control plane responsible for multi-region Infrastructure-as-Code (Pulumi), Kubernetes/Helm delivery, cloud secrets management, and disaster-recovery orchestration. Organization, repository, internal service, vendor-specific client, module, region, environment, and identifier names have been generalized to abstract names; all bug counts, failure mechanisms, shrink ratios, and deterministic verification results are verbatim from the offline audits.

---

## 1. Executive Summary

Across **Round 1** (`deeprel` at `cc669842afbb`) and **Round 2 / Phase 4** (re-audited post-P0-fix with `deeprel` at `462d56be3935`, exercising PR #5 generated-code filtering + PR #6 Go `faulttest` and L4 TCP chaos proxy), offline deterministic fault injection uncovered **41 distinct confirmed bugs** backed by **28 verified 1-minimal Schema 1 cassettes**:

| Dimension | Round 1 (`deeprel` `cc669842`) | Round 2 / Phase 4 (`deeprel` `462d56be`, post-P0-fix) | Combined Total |
|---|---|---|---|
| **Target System** | Production multi-region IaC / Kubernetes / DR control plane (Go, PostgreSQL, Pulumi, Helm/OCI, AWS Secrets Manager, HTTP/MCP APIs) | Same control plane after fixing and refuting all 4 Round-1 P0s | — |
| **Audit Scope** | Offline discovery & deterministic proof — **zero** live cloud, Kubernetes, DB, or state mutations and **zero** network egress | Same offline, env-scrubbed (`GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off`), zero-egress boundaries | 100% offline |
| **Stage 1 Coverage** | All **723 non-test Go files** via manual `--include` shards (working around old `MaxScanFiles = 512` cap) | **1,403 / 1,404 files** in a single unsharded pass (`max_files=4096`, zero truncation; `701` Go, `9` JS/TS, `693` config; `22` generated Go files skipped -> **44 candidates** vs. **137** with `--include-generated`, **-67.9% noise**) | Full coverage, zero truncation |
| **Confirmed Bugs** | **25 bugs** (**4 P0**, **12 P1**, **9 P2**); all **4 P0s subsequently fixed** and verified clean | **16 NEW bugs** (**11 P1**, **5 P2**): 11 brand-new Phase 4 discoveries + 5 previously unconfirmed Round-1 suspects newly proved | **41 confirmed bugs** (4 P0, 23 P1, 14 P2) |
| **Deterministic Proof** | **31 failing `-race` reproducers (36 test/subtest cases)** across 12 packages + **4 1-minimal Schema 1 cassettes** (both Round-1 P0 cassettes later flipped `exit 1` -> `exit 0`) | **24 verified 1-minimal Schema 1 cassettes** (**72/72** consecutive offline replays `confirmed`, exit `1`) + **23/23 `go-test` reproducers** verified under `go test -race -count=1` (0 data races) + **1 real 2-node L4 TCP chaos cluster cassette** | **28 1-minimal Schema 1 cassettes** |
| **Unconfirmed / Ruled Out** | 8 unconfirmed static suspects + ~105 triaged false positives | 5 of 8 Round-1 suspects proved; 1 static-only (`ENOSPC`), 1 ruled out as live bug, 1 build-hygiene open; 1 additional static-only inline client note + 4 verified-safe ruled-out paths | Strictly separated from confirmed bugs |

Every confirmed bug was reproduced hermetically in an isolated offline environment with zero external credentials or network calls. No candidate was promoted to confirmed status on static inspection alone.

---

## 2. Stage 1 Discovery: Sharded Workaround (Round 1) -> Zero-Truncation Noise Cut (Phase 4)

### Round 1 Baseline (`MaxScanFiles = 512`)

Running an unfiltered `deeprel scan` against the control-plane directory in Round 1 hit `deeprel`'s original `MaxScanFiles = 512` limit alphabetically mid-tree, omitting the HTTP server, PostgreSQL store, and entrypoint packages on the first pass (`files_scanned = 512`, `candidates = 127`).

Splitting discovery into path-scoped `--include` shards covered **100% of the 723 non-test Go files**:

- **High-signal Stage 1 hits:** Static heuristics directly surfaced real defects such as an unchecked `bufio.Scanner.Err()` in the preview allowlist parser (P2-6) alongside concurrency, error-handling, and state-transition hotspots that guided deep package audits.
- **Triage discipline (~105 false positives filtered):**
  - ~90 candidates came from generated OpenAPI request/response wrappers (`non-idempotent-retry` / `unbounded-read`) whose idempotency is enforced in the server/store layer and whose bodies are bounded at the transport layer.
  - Several flagged database approval transitions were verified to hold `FOR UPDATE` row locks, `pg_advisory_xact_lock`, and guarded state transitions.
  - Flagged non-atomic file writes were verified to target fresh per-run `os.MkdirTemp` directories prior to read; flagged buffered flushes were checked immediately via `writer.Error()` on the next line.
  - Core disaster-recovery state machine and ambiguity-fencing packages held up cleanly under inspection, isolating the actual DR-impacting bugs to session lock cleanup (`store/dr`), dotted-key parsing (`config/dots`), and shutdown tracking.

### Round 2 / Phase 4 Comparison (PR #5 Default Generated-Code Filtering & `max_files=4096`)

Re-running `deeprel scan` on the same repository after PR #5 raised the default scan cap to `4096` and skipped generated Go files (`// Code generated ... DO NOT EDIT.`, `*_gen.go`) by default quantified the exact signal-to-noise gain:

| Scan Mode (`deeprel` `462d56be`) | Files Scanned | Go Files Parsed | Generated Go Skipped | Truncated? | Clustered Candidates |
|---|---:|---:|---:|---|---:|
| Default (`--max-files 4096`, skip generated) | `1,403 / 1,404` (`701` Go, `9` JS/TS, `693` config) | 701 | 22 | No | **44** |
| `--include-generated` comparison | `1,425 / 1,426` | 723 | 0 | No | 137 |

PR #5 eliminated **93 noisy OpenAPI candidates (-67.9%)** while scanning the entire repository in one unsharded pass with zero silent truncation.

---

## 3. Round 1 Confirmed Bugs (25 Proven; All 4 P0s Subsequently Fixed & Refuted)

All 25 Round-1 bugs below failed deterministically under offline `go test -race -p 1 -count=1`; four representative packages (`store/plans`, `secrets/replication`, `helm/oci`, `preview/guard`) were additionally onboarded through `deeprel init-target --kind go-test` and verified via `deeprel verify` -> `deeprel shrink --export-schema1` -> `deeprel replay` (`status: "confirmed"`, exit `1`).

### Critical / P0 (4 Bugs — All 4 Fixed & Refuted Post-Round 1)

> **Post-Round 1 Fix & Refutation Outcome:** All four P0 bugs (`P0-1` .. `P0-4`) were subsequently fixed on the target control plane's main branch, verified with offline env-scrubbed `go test -race -p 1 -count=1` regression suites across all four packages (zero data races), and both Round-1 P0 Stage 2 Schema 1 cassettes (`store/plans` and `secrets/replication`) flipped from `confirmed` (`exit 1`) to `refuted` (`exit 0`, `tests_passed: 1`, `tests_failed: 0`) under deterministic `deeprel replay`. All four fixes were verified intact prior to starting Round 2.

#### P0-1 — Direct Saved-Plan Apply Silently Bypasses Pre-Execution Expiry Enforcement (and Omits Advisory Lock)
- **Abstract modules:** `store/plans`, `server/apply`, `server/http`
- **Root cause:** The plan-claim transaction read `expires_at` from the saved-plans table and validated it at claim time, but neither the existing-row `UPDATE` nor the new-row `INSERT` into the provisions table wrote or returned `plan_expires_at`. Downstream, the direct-apply request omitted `ExpiresAt` / `Now` / pre-start hooks, and the execution harness gated pre-start expiry enforcement on `PlanExpiresAt.Valid` — which was unconditionally `false`. As a result, execution always fell through to the non-expiring start path, leaving the expiry-refusal handler completely unreachable. In the same transaction, conflict detection ran without `pg_advisory_xact_lock` (unlike the approval-gated apply path), allowing concurrent direct applies under PostgreSQL `READ COMMITTED` to pass conflict checks simultaneously.
- **Proof & Refutation:** 2 deterministic `-race` reproducers (the store-layer reproducer and its 1-minimal `deeprel` Schema 1 cassette proved the omitted `plan_expires_at` and missing advisory lock, while the server-layer `-race` reproducer proved end-to-end execution of an expired saved plan). After landing the fix (persisting/scanning `plan_expires_at`, acquiring `pg_advisory_xact_lock`, and wiring pre-start expiry checks), `-race` regression tests passed and the `store/plans` Schema 1 cassette flipped `confirmed` (exit `1`) -> `refuted` (exit `0`).
- **Blast radius:** Any saved IaC plan admitted before expiry that queued behind exclusivity or stack locks past its deadline executed stale infrastructure mutations without refusal.

#### P0-2 — Lease Wait Timeout and Caller Cancellation Trigger Break-Glass Bypass of Active Exclusive Release Locks
- **Abstract module:** `server/lease` (client for an external lease/delivery coordinator)
- **Root cause:** The shared-lease HTTP client wrapped transport errors with `fmt.Errorf("%w: %v", ErrLeaseCoordinatorUnavailable, err)`. Using `%v` destroyed `context.Canceled` and `context.DeadlineExceeded` from the error chain and misclassified client-side timeouts/cancellations as coordinator unavailability. When polling a **healthy** lease/delivery coordinator holding an active exclusive (`X`-mode) control-plane release lock (`409 Conflict`, `acquired: false`), wait-deadline expiry or caller cancellation returned `ErrLeaseCoordinatorUnavailable`. With the break-glass lease-bypass flag enabled, the caller matched `errors.Is(err, ErrLeaseCoordinatorUnavailable)`, wrote a bypass audit record via `context.WithoutCancel(ctx)`, and proceeded without a lease.
- **Proof & Refutation:** 3 deterministic `-race` subtests proving wait-timeout bypass during an active exclusive release lock, broken `context.Canceled` error-chain wrapping, and break-glass admission on an already-canceled caller context. Fixed by preserving `%w` error wrapping and failing closed on `waitCtx.Err()` / `context.Canceled` before evaluating break-glass bypass; verified passing under `-race`.
- **Blast radius:** With break-glass bypass enabled, provisions waiting behind an active control-plane upgrade silently bypassed mutual exclusion on timeout — and canceled requests bypassed admission rather than aborting.

#### P0-3 — Cloud Secrets Replication Validator Fails Open on Completely Missing DR Replica Regions
- **Abstract module:** `secrets/replication`
- **Root cause:** The replication validator called `_, err := client.MissingReplicaRegions(ctx, secret, regions...)` and returned `err`, discarding the returned `missingRegions` slice. When a required DR replica region existed in a failed state, an error was returned; when the required replica region did not exist on the secret at all, `MissingReplicaRegions` returned `([]string{"region-b"}, nil)` and validation returned `nil` (healthy).
- **Proof & Refutation:** Deterministic `-race` reproducer and a 1-minimal `deeprel` Schema 1 cassette confirming `ValidateReplication` returned `nil` while a required secondary region was completely absent. After returning a replica-state error whenever `len(missingRegions) != 0`, `-race` tests passed and the `secrets/replication` Schema 1 cassette flipped `confirmed` (exit `1`) -> `refuted` (exit `0`).
- **Blast radius:** Secondary-region secret validation reported DR readiness as healthy when required replicas were missing, deferring failure until failover.

#### P0-4 — Trailing Backslash in Dotted Config Key Terminates the Entire Control-Plane Process via `zap.L().Fatal`
- **Abstract modules:** `config/dots`, `server/http` (two duplicated implementations)
- **Root cause:** Both dotted-key parsers read the next rune after encountering `'\\'` and called `zap.L().Fatal(...)` on any read error — including `io.EOF` for any key ending in `\` (e.g., `"foo\"`). `zap.L().Fatal` invokes `os.Exit(1)` immediately, bypassing `net/http` panic recovery, provisioning recovery hooks, graceful HTTP shutdown, and PostgreSQL pool teardown.
- **Proof & Refutation:** 2 subprocess `-race` reproducers proving both copies killed the host process with exit code `1`. Fixed by rewriting the parser over runes to preserve trailing backslashes literally and deduplicating the server copy; verified passing under `-race`.
- **Blast radius:** Any stored or operator-supplied config key with a trailing backslash immediately terminated the entire control-plane server and every in-flight provision or DR check.

---

### Round 1 High / P1 (12 Bugs)

| ID | Abstract Module | Confirmed Failure Mode | Blast Radius |
|---|---|---|---|
| **P1-1** | `server/http`, `cmd/server` | Graceful shutdown drain timeout returned `"timeout waiting for ..."` (without wrapping `context.DeadlineExceeded`), missing `main`'s `errors.Is(..., DeadlineExceeded) \|\| strings.Contains(..., "timed out")` check and triggering `zap.L().Panic` before DB pool close. Calling `Shutdown` twice also panicked (`close of closed channel`, missing `sync.Once`). | Rollouts/SIGTERM with slow provisions crashed pods via panic and skipped DB cleanup. |
| **P1-2** | `store/dr` | DR operation lock acquired a PostgreSQL session advisory lock (`pg_try_advisory_lock`) on a checked-out `*sql.Conn` and discarded errors from `pg_advisory_unlock` in `defer` before returning the connection to `sql.DB` (without poisoning via `driver.ErrBadConn`). | A single unlock error left a pooled connection holding the lock indefinitely, blocking DR retries fleet-wide until pool eviction or restart. |
| **P1-3** | `secrets/replication` | Multi-region `ReplicateSecretToRegions` passed all target regions in one batch call and ignored `ResourceExistsException` (`return nil`). Because AWS rejects the whole batch if *any* region already exists, new DR regions in the batch were never replicated. | Adding a new DR region to an already-replicated secret silently dropped replication while reporting success. |
| **P1-4** | `secrets/replication` | Managed secret rollback returned early on replica-removal error before reverting `AWSCURRENT` to the previous version or cleaning up `AWSPENDING` / new secrets. Separately, replica removal unconditionally used the base-region client and stripped the base region, turning rollback of a base-region replica on a non-base-region primary secret into a silent no-op. | Failed secret rotations left broken versions live as `AWSCURRENT` and leaked replicas across regions. |
| **P1-5** | `secrets/replication` | When `CreateSecret` succeeded and `PutSecretValue` failed due to caller cancellation/timeout, cleanup called `DeleteSecret` with the same already-canceled `ctx`. | Timed-out secret writes leaked empty shell secrets that caused `ResourceExistsException` on subsequent retries. |
| **P1-6** | `helm/oci` | OCI chart pull fetched `/v2/<repo>/blobs/<digest>` using the manifest layer digest without verifying `sha256(body) == layer.Digest` (also verified via `deeprel` 1-minimal Schema 1 cassette). | Truncated, corrupted, or tampered OCI chart blobs were silently unpacked into deployments. |
| **P1-7** | `helm/oci` | Validation chart pulls used a separate cache/singleflight key (`validation:<ref>`) from normal pulls (`<ref>`), yet extracted into the **same** on-disk cache directory, renaming and deleting the active chart directory mid-read. | Concurrent previews and provisions sharing a chart hit spurious `ENOENT` failures during chart loads. |
| **P1-8** | `helm/oci` | `singleflight.Group` closed over Caller 1's `ctx` for lock/slot acquisition during chart fetches; when Caller 2 coalesced onto the flight and Caller 1 canceled, Caller 2 failed with `context.Canceled`. | Canceled preview/UI requests aborted unrelated concurrent provisions sharing the same chart pull. |
| **P1-9** | `helm/recovery` | Failed-release recovery promoted the prior known-good revision to `deployed` *before* verifying and patching the stuck `pending-upgrade` revision to `superseded`. If the in-flight upgrade finished concurrently, recovery left **two** revisions simultaneously `deployed`. Passing a `nil` progress writer also panicked on `fmt.Fprintf`. | Corrupted Kubernetes Helm release history with dual `deployed` revisions during concurrent upgrades. |
| **P1-10** | `mcp/proxy`, `mcp/guard` | Upstream `net/http.Client` instances omitted `CheckRedirect`, following cross-host HTTP `302` redirects automatically. In `mcp/proxy`, the identity `RoundTripper` executed on every redirected hop and injected trusted internal OAuth-proxy identity headers (`X-Auth-Request-Email`, `X-Auth-Request-User`, and the internal proxy-trust header) onto the external host. | Misconfigured redirects or SSRF paths leaked trusted actor identity headers to unintended hosts. |
| **P1-11** | `config/merge` | Submitting a config patch that cleared an ancestor while setting a child (`{"a": nil, "a.b": "new"}`) placed `"a.b"` in `sets` *and* expanded `"a"` into `deletes` including `"a.b"`. Because callers applied `sets` then `deletes`, the explicitly set child key was silently deleted. | Silent configuration loss on reset-and-set config merges. |
| **P1-12** | `provision/run` | Sequential multi-stack execution (`Parallelism <= 1`) returned `nil` for stack results whenever stack `N` failed after stacks `1..N-1` succeeded, whereas parallel mode returned the partial `combined` results. | Failed sequential multi-stack runs dropped diffs, change counts, and permalinks for stacks that already mutated live infrastructure. |

### Round 1 Medium / P2 (9 Bugs)

| ID | Abstract Module | Confirmed Failure Mode |
|---|---|---|
| **P2-1** | `provision/gate` | Concurrency gate held its mutex across blocking `sem.Acquire(ctx, 1)`, blocking a second goroutine on mutex acquisition past its own short context deadline. |
| **P2-2** | `provision/lock`, `server/exclusivity` | Stack locker used an unprioritized `select` between `<-ctx.Done()` and a ready semaphore channel (admitting already-canceled contexts in 38/64 trials), while the exclusivity queue granted uncontended locks synchronously before checking `ctx.Err()` (admitting 100% of already-canceled callers). |
| **P2-3** | `helm/oci` | Repository index fetch returned unconditionally from an in-memory cache before reaching its `If-None-Match` / `304 Not Modified` revalidation block, hiding newly published chart versions until process restart. |
| **P2-4** | `helm/oci` | Context-aware HTTP client helper clamped expired deadlines (`time.Until(deadline) <= 0`) to `client.Timeout = 0`, disabling Go `net/http.Client` timeouts entirely (infinite wait) instead of failing immediately. |
| **P2-5** | `helm/recovery` | Custom `RoundTripper` replaced `req.Context()` with a long-lived context, discarding shorter per-request deadlines attached by Kubernetes client calls. |
| **P2-6** | `preview/guard` | Allowlist parser looped over `bufio.Scanner.Scan()` without inspecting `scanner.Err()`, silently truncating allowlists on lines exceeding `bufio.MaxScanTokenSize` (64 KiB) or reader errors (Stage 1 hit + `deeprel` 1-minimal Schema 1 cassette). |
| **P2-7** | `iac/config` | Custom YAML line scanner tracked quote delimiters without handling YAML block scalars (`\|`/`>`), breaking edits whenever a literal block scalar contained an apostrophe or quote. |
| **P2-8** | `mcp/proxy` | In-flight read-coalescing goroutine lacked `defer` cleanup (`close(done)`, map delete, `cancel()`) and `recover()`, wedging coalesced callers on abnormal exit (`runtime.Goexit()`) or crashing the server on panic. |
| **P2-9** | `mcp/guard` | Request-body reader mapped *any* read error (disconnect, reset, timeout) to HTTP `413 Request Entity Too Large` instead of matching `errors.As(err, &maxBytesErr)`. |

---

## 4. Round 2 (Phase 4, Post-P0-Fix): 16 Newly Confirmed Bugs via `faulttest` & L4 TCP Chaos

With all 4 Round-1 P0 fixes confirmed present on the target's main branch, Round 2 re-audited the control plane using `deeprel` PR #5 and PR #6 (`462d56be3935`): stdlib Go `faulttest` helpers (`http_redirect` 302/307, `http_timeout`, `sql_error`, `ctx_cancel`, `ctx_deadline`, `OpenMemoryDB`, `NewCancelGate`) plus the loopback L4 TCP chaos proxy (`adapter: "cluster"`, `block_pair` + `heal_all`).

Round 2 proved **16 strictly NEW bugs** beyond Round 1's 25 (**11 P1**, **5 P2**: 11 brand-new Phase 4 discoveries + 5 previously unconfirmed Round-1 suspects newly proved), backed by **24 verified 1-minimal Schema 1 cassettes** (**72/72** consecutive offline replays `confirmed`, exit `1`) and **23/23 `go-test` reproducers** verified clean under `go test -race -count=1` (exact assertion failure, **0 data races**).

### Round 2 High / P1 (11 New Bugs — 18 Cassettes)

| ID | Abstract Module | Fault Primitive & Cassettes | Confirmed Failure Mode & Blast Radius |
|---|---|---|---|
| **R2-P1-1** | `store/locks` | `faulttest.OpenMemoryDB` + `sql_error` (2 cassettes, `4->2` each, 3/3) | Secret-mutation and managed-secret-creation lock helper acquires two PostgreSQL session advisory locks (`dr-promotion` + `secret-mutations`) on a pinned `*sql.Conn` and ignores errors on all three unlock paths before calling `conn.Close()` without poisoning via `driver.ErrBadConn` — leaking active session locks back into `sql.DB` and wedging DR promotions and secret mutations until eviction or restart. |
| **R2-P1-2** | `server/lease` | `faulttest.NewHTTPServer` + `http_redirect` 302 & 307 (2 cassettes, `4->2` each, 3/3) | External lease HTTP client omits `CheckRedirect`. On `302`, `POST` lease release/heartbeat/rebind downgrades to `GET` and silently returns `nil` on any `200 OK` interstitial while the shared lease remains held; on `307`, replays the JSON body containing bearer `lease_token` cross-host. |
| **R2-P1-3** | `flags/segments` | `faulttest.NewHTTPServer` + `http_redirect` 302 & 307 (2 cassettes, `4->2` each, 3/3) | Feature-flag segment sync client omits `CheckRedirect`. On `302`, `PATCH` downgrades to `GET` and returns `nil` without parsing a body, caching the sync digest and suppressing re-sync for the full 1-hour interval; on `307`, leaks tenant environment-ID targeting clauses cross-host. |
| **R2-P1-4** | `iac/access` | `faulttest.NewHTTPServer` + `http_redirect` 302 (1 cassette, `4->2`, 3/3) | Direct IaC stack-collaborator revocation client omits `CheckRedirect`. On `302`, `DELETE` downgrades to `GET` and falsely returns `(revoked=true, err=nil)` while the user's direct stack grant remains active. |
| **R2-P1-5** | `cmd/cli` | **Real 2-node `cluster` L4 TCP chaos proxy (`block_pair` + `heal_all`, `9->5`, 3/3)** + `faulttest` `http_timeout` 504 (`4->2`, 3/3) | Control-plane CLI wraps its generated OpenAPI client in `retryablehttp.NewClient()` (`DefaultRetryPolicy`, `RetryMax=4`) with **no `Idempotency-Key` header**. Severing the active TCP socket right after the server commits `POST /internal/provisions` (`proxy_sockets_severed=1`) — or returning an ambiguous `504` — triggers automatic transparent replay, committing a duplicate provision (`committed_provisions=2`, `duplicate_provisions=1`). |
| **R2-P1-6** | `server/deployments` | `faulttest.NewCancelGate` (`ctx_cancel`) + `OpenMemoryDB` (`sql_error`) (2 cassettes, `4->2` each, 3/3) | Two multi-target deployment staging flows pass raw caller `ctx` (instead of `context.WithoutCancel(ctx)`) into compensating rollback, skipping all rollback writes on caller cancellation and leaving target 1 permanently mutated in Postgres; separately, the reverse-order rollback loop returns early on the first target DB error instead of attempting best-effort rollback of earlier staged targets. |
| **R2-P1-7** | `server/secrets` | `faulttest.NewCancelGate` (`ctx_cancel`) + `ContextFromController` (`ctx_deadline`) (2 cassettes, `4->2` each, 3/3) | Managed secret creation and rotation pass raw caller `ctx` into both cloud-provider rollback and post-commit ambiguity verification (`GetManagedSecret`), guaranteeing `context.Canceled` / `context.DeadlineExceeded` on cancellation near Postgres commit — leaking orphaned cloud secrets and defeating post-commit reconciliation with false `Inconclusive` 5xx outcomes. |
| **R2-P1-8** | `config/dots`, `dr/readiness`, `server/ingress` | `go-test` deterministic inputs (2 cassettes, `3->1` each, 3/3) | Unguarded `UnflattenWithDots` panics on reachable stored mixed-state dotted keys (`{"a.b": "scalar", "a.b.c": "child"}` -> interface-conversion panic) and empty keys (`""` -> `slice bounds out of range [:-1]`) in DR readiness rendering (crashing an unrecovered background goroutine and taking down the server) and tenant mTLS ingress reconciliation, despite an existing conflict-tolerant display helper noting mixed-state keys are reachable in Postgres. |
| **R2-P1-9** | `iac/messaging` | `faulttest.NewHTTPServer` + `http_redirect` 302 (1 cassette, `4->2`, 3/3) | Managed-Kafka live-topic discovery uses `http.DefaultClient` (no timeout, no `CheckRedirect`). On a `302` redirect returning `{}` (`200 OK`), JSON decoding leaves `Data == nil` and returns `(empty map, nil)`, misclassifying all live Kafka topics as missing instead of failing closed. |
| **R2-P1-10** | `cmd/preview` *(Round-1 Suspect #1)* | `go-test` deterministic input (1 cassette, `3->1`, 3/3) | Additions-only preview classifier initializes `verdict := !anyFailed` and writes `"true"` (fail-open) when zero stacks are classified, allowing empty/filtered CI previews to pass the unattended auto-deploy gate. |
| **R2-P1-11** | `server/dr` *(Round-1 Suspect #2)* | `go-test` shutdown barrier (1 cassette, `3->1`, 3/3) | DR readiness runs spawn an untracked `go func()` with `context.WithoutCancel(ctx)` and no `WaitGroup` drain. `HTTPServer.Shutdown` returns `nil` immediately and `db.Close()` closes Postgres before terminal status writes execute, leaving runs stuck `"running"` forever. |

### Round 2 Medium / P2 (5 New Bugs — 6 Cassettes)

| ID | Abstract Module | Fault Primitive & Cassettes | Confirmed Failure Mode |
|---|---|---|---|
| **R2-P2-1** | `server/gitauth` | `faulttest.NewHTTPServer` + `http_timeout` (1 cassette, `4->2`, 3/3) | VCS app token source holds `mu.Lock()` across a blocking 30s HTTP token-refresh request, starving concurrent callers past tighter context deadlines (blocked Caller 2 for 597ms past its 40ms deadline). |
| **R2-P2-2** | `server/http` *(Round-1 Suspect #3)* | `go-test` shutdown barrier (1 cassette, `3->1`, 3/3) | `HTTPServer.Shutdown` calls `cancelActiveProvisions` *before* `Server.Shutdown` drains in-flight HTTP admission; raced requests admitted afterward never receive cancellation and stall shutdown drain until timeout. |
| **R2-P2-3** | `iac/run` *(Round-1 Suspect #4)* | `faulttest` `ctx_cancel` (`4->2`) + double-release (`3->1`) (2 cassettes, 3/3 each) | Workspace pool `Acquire` uses an unprioritized `select` admitting already-canceled contexts (`35/64` trials), and its `release()` closure lacks `sync.Once` — deadlocking on double release in a 1-slot pool or duplicating a handle across two concurrent IaC runs in a multi-slot pool. |
| **R2-P2-4** | `server/sync` | `faulttest.ContextFromController` + `ctx_cancel` (1 cassette, `4->2`, 3/3) | Standby tenant syncer stamps `lastSweep = now` *before* the sweep succeeds and never resets it on leadership loss, suppressing retries and immediate post-failover sweeps for the full 10-minute interval. |
| **R2-P2-5** | `helm/oci` *(Round-1 Suspect #6)* | `go-test` hung object-store client (1 cassette, `3->1`, 3/3) | Legacy object-store key backfill spawns an untracked background upload goroutine with bare `context.Background()` (no deadline, no `WaitGroup`, no cancellation on shutdown). |

---

## 5. `deeprel` Stage 2 Verification & Shrunk Cassette Patterns

In Round 1, four representative packages (`store/plans`, `secrets/replication`, `helm/oci`, `preview/guard`) were verified through `deeprel`'s `go-test` adapter; in Round 2, all 24 cassettes exercised PR #6's declarative `faulttest` and `cluster` L4 TCP chaos primitives end-to-end (`verify` -> `shrink --export-schema1` -> 3× `replay`).

### Round 1 — Go Test Adapter (`secrets/replication`, flipped `exit 1` -> `exit 0` post-fix)

```json
{
  "schema": 1,
  "steps": [
    { "op": "test", "key": "^TestValidateReplicationFailsOnMissingReplica$" }
  ]
}
```

### Round 2 — Real 2-Node L4 TCP Chaos Proxy (`R2-P1-5`, `9 -> 5` 1-minimal, `3/3` replays)

```json
{
  "schema": 1,
  "steps": [
    { "op": "start_cluster" },
    { "op": "enqueue", "key": "submit_and_wait_commit" },
    { "op": "fault", "key": "node1", "value": "node2", "kind": "block_pair" },
    { "op": "heal_all" },
    { "op": "enqueue", "key": "await_result" }
  ]
}
```

### Round 2 — Go `faulttest` HTTP 307 Redirect & SQL Lock Leak (`R2-P1-2` & `R2-P1-1`, `4 -> 2` 1-minimal)

```json
{
  "schema": 1,
  "steps": [
    { "op": "fault", "kind": "http_redirect", "at": "/internal/leases/release/heartbeat", "args": { "status": "307" } },
    { "op": "test", "key": "^TestLeaseClient307RedirectLeaksBearerToken$" }
  ]
}
```

```json
{
  "schema": 1,
  "steps": [
    { "op": "fault", "kind": "sql_error", "at": "pg_advisory_unlock", "value": "injected unlock failure" },
    { "op": "test", "key": "^TestSecretMutationsLockLeaksAdvisoryLocksOnUnlockError$" }
  ]
}
```

Every Round-2 cassette shrank to a **1-minimal Schema 1** artifact (`one_minimal: true`, shrinking `4 -> 2` on `faulttest` cases, `3 -> 1` on deterministic input/barrier cases, and `9 -> 5` on the L4 TCP chaos cluster) and reproduced identically across **72/72 consecutive replays** (`exit_code: 1`, `status: "confirmed"`).

---

## 6. Disposition of Round-1 Unconfirmed Suspects & Ruled-Out Candidates

To uphold `deeprel`'s core principle that **only deterministic execution proves a bug**, Round 1 kept 8 static suspects strictly separate from confirmed bugs. Round 2 resolved all 8:

| Round-1 Suspect | Round-2 Status | Evidence / Resolution |
|---|---|---|
| **#1** Empty-preview fail-open verdict (`cmd/preview`) | **Proved -> `R2-P1-10`** | 1-minimal Schema 1 cassette (`3/3` replays, `-race` clean) |
| **#2** Untracked DR readiness goroutine racing shutdown DB close (`server/dr`) | **Proved -> `R2-P1-11`** | 1-minimal Schema 1 cassette (`3/3` replays, `-race` clean) |
| **#3** Shutdown cancel-before-HTTP-drain race (`server/http`) | **Proved -> `R2-P2-2`** | 1-minimal Schema 1 cassette (`3/3` replays, `-race` clean) |
| **#4** Workspace pool unguarded double-release & canceled-ctx select (`iac/run`) | **Proved -> `R2-P2-3`** | 2 1-minimal Schema 1 cassettes (`3/3` each, `-race` clean) |
| **#5** Ignored `defer dst.Close()` during workspace file copy (`iac/run`) | **Static-only (unconfirmed)** | Confirmed in source; requires OS-level `ENOSPC`/page-cache writeback failure to trigger flush error on `Close()`. |
| **#6** Untracked background object-store upload goroutine (`helm/oci`) | **Proved -> `R2-P2-5`** | 1-minimal Schema 1 cassette (`3/3` replays, `-race` clean) |
| **#7** Per-identity limiter unguarded `release()` (`mcp/proxy`) | **Ruled out as live bug** | Fragile API contract (lacks `sync.Once`), but verified every current call site invokes `defer release()` once. |
| **#8** Missing integration build tag on container-backed server test (`server/http`) | **Still open (build hygiene)** | Verified still breaking plain `go test` without integration build tag. |

Round 2 also kept 1 additional static-only observation separate (an inline external billing lookup inside HTTP server setup constructing a per-request `http.Client` with no `CheckRedirect`, status-code check, or `io.LimitReader`) and explicitly ruled out 4 inspected paths verified safe (already-guarded error returns, preserved secret-promotion rollback metadata, pre-written `"requested"` DR execution fencing, and a reference telemetry HTTP client already setting `Timeout: 30s` and `CheckRedirect: http.ErrUseLastResponse`).

---

## 7. Remediation Ordering & Concrete `deeprel` Lessons

### Remediation Waves

1. **Wave 1 — Control-plane safety barriers (Round-1 `P0-1 .. P0-4` — Fixed & Refuted):** Persisted/enforced `plan_expires_at` and advisory locks on direct saved-plan apply; preserved `%w` wrapping and failed closed on timeout/cancel in the lease client; failed closed on missing DR secret replicas; removed `zap.L().Fatal` from dotted-key parsing and deduplicated the parser.
2. **Wave 2 — Lock hygiene, redirect hardening, non-idempotent retries & rollback contexts (Round-1 `P1-1 .. P1-5` + Round-2 `R2-P1-1 .. R2-P1-11`):** Poison `*sql.Conn` with `driver.ErrBadConn` on every advisory-unlock error; install `CheckRedirect: http.ErrUseLastResponse` across all internal HTTP clients; restrict CLI `retryablehttp` retries to idempotent methods or explicit `Idempotency-Key` requests; wrap compensating rollbacks and post-commit verification queries in `context.WithTimeout(context.WithoutCancel(ctx), ...)` and join per-target rollback errors; promote conflict-tolerant dotted-key unflattening everywhere; fail closed on empty preview classifications; track and drain DR readiness goroutines on shutdown.
3. **Wave 3 — Helm/OCI integrity, cache isolation & recovery (Round-1 `P1-6 .. P1-9`, `P2-3 .. P2-5` + Round-2 `R2-P2-5`):** Verify OCI blob SHA-256 digests; isolate validation cache dirs from live pulls; decouple singleflight from Caller 1's context; patch pending revisions before promoting prior releases; fix index revalidation, deadline clamping, and bounded background S3 backfills.
4. **Wave 4 — Proxy boundaries, config merge & concurrency guards (Round-1 `P1-10 .. P1-12`, `P2-1`, `P2-2`, `P2-6 .. P2-9` + Round-2 `R2-P2-1 .. R2-P2-4`):** Release token-refresh and concurrency-gate mutexes before blocking network/semaphore waits; drain HTTP admission before canceling active provisions; check `ctx.Err()` before lock/workspace grants and guard `release()` with `sync.Once`; reset standby sync throttle on leadership loss and only stamp after successful sweeps; exclude `sets` from `deletes` in config merge; return partial sequential stack results; check `scanner.Err()` and support YAML block scalars.

### Concrete `deeprel` Takeaways (Round 1 -> Phase 4)

- **Shipped and validated in Phase 4 (PR #5 & PR #6):** Raising `max_files` to `4096` and skipping generated Go files cut OpenAPI Stage 1 noise by **67.9% (`137 -> 44`)** with zero silent truncation. Stdlib `faulttest` and the L4 TCP chaos proxy (`block_pair` + `heal_all`) exposed 11 brand-new bugs offline in milliseconds, and field-level delta shrinking (`args.status="307"`, `count`) caught weak fallback assertions during test authoring.
- **Four remaining harness edge cases surfaced in Round 2:**
  1. **Cassette `oracle` overrides silently shadow manifest `oracle.assertions`:** Partial `oracle` blocks in a bloated cassette dropped manifest assertions until exported to Schema 1; cassette oracle overrides should merge onto manifest defaults instead of replacing `assertions` wholesale.
  2. **`go-test` pre-oracle crash heuristic false-positives on recovered panics:** Scanning stdout for literal `"runtime error:"` or `"panic:"` misclassified tests that intentionally `recover()` a production bug's panic and log `%v` via `t.Fatalf` as exit `2` (`error`) even after a clean `--- FAIL:` summary. Analyzing `go test -json` or checking whether the test binary actually crashed resolves this.
  3. **Sandbox forces `CGO_ENABLED=0` during `build.cmd`:** Prevented running `-race` inside `deeprel`'s `build.cmd`, requiring a standalone env-scrubbed `go test -race` companion pass; an opt-in manifest `cgo: true` flag would unify both.
  4. **Cluster peer env var uppercasing (`DEEPREL_PEER_ADDR_NODE2`):** Documenting the exact `DEEPREL_PEER_ADDR_<UPPER_ID>` convention in `docs/onboarding.md` avoids subtle mismatches with lowercase manifest node IDs.

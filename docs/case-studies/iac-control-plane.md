# Case Study: Auditing a Production IaC / Kubernetes / DR Control Plane (Anonymized)

> **Anonymization note:** This case study summarizes a real `deeprel` Stage 1 + Stage 2 reliability audit conducted against a production Go control plane responsible for multi-region Infrastructure-as-Code (Pulumi), Kubernetes/Helm delivery, cloud secrets management, and disaster-recovery orchestration. Organization, repository, internal service, module, region, environment, and identifier names have been generalized to abstract names; all bug counts, failure mechanisms, and deterministic verification results are verbatim from the offline audit.

---

## 1. Executive Summary

| Dimension | Result |
|---|---|
| **Target System** | Production multi-region IaC / Kubernetes / DR control plane (Go, PostgreSQL, Pulumi, Helm/OCI, AWS Secrets Manager, HTTP/MCP APIs) |
| **Audit Scope** | Offline discovery and deterministic proof only — **zero** live cloud, Kubernetes, database, or state-store mutations and **zero** network egress |
| **Stage 1 Coverage** | All **723 non-test Go files** covered via path-scoped `--include` shards (working around `deeprel scan`'s 512-file single-run cap) |
| **Execution Environment** | Environment-scrubbed offline Go toolchain (`GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off`, `go test -race -p 1 -count=1`) + `deeprel` Stage 2 `go-test` adapter |
| **Confirmed Bugs** | **25 distinct bugs** (**4 P0**, **12 P1**, **9 P2**), proven by **31 deterministic failing `-race` reproducers (36 failing test/subtest cases)** across **12 packages** + **4 real `deeprel` 1-minimal Schema 1 cassettes** (`verify` -> `shrink` -> `replay` = `confirmed`, exit `1`) |
| **Unconfirmed Suspects** | **8 high-signal static findings** kept strictly separate from confirmed bugs until reproduced offline |
| **Triaged False Positives** | **~105 Stage 1 static candidates** filtered out (predominantly generated OpenAPI code and already-guarded transaction/file paths) |

Every confirmed bug was reproduced hermetically in an isolated offline environment with zero external credentials or network calls. No candidate was promoted to confirmed status on static inspection alone.

---

## 2. Stage 1 Discovery & Sharded Coverage

Running an unfiltered `deeprel scan` against the control-plane directory hit `deeprel`'s default `MaxScanFiles = 512` limit alphabetically mid-tree, omitting the HTTP server, PostgreSQL store, and entrypoint packages on the first pass (`files_scanned = 512`, `candidates = 127`).

Splitting discovery into path-scoped `--include` shards covered **100% of the 723 non-test Go files**:

- **High-signal Stage 1 hits:** Static heuristics directly surfaced real defects such as an unchecked `bufio.Scanner.Err()` in the preview allowlist parser (P2-6) alongside concurrency, error-handling, and state-transition hotspots that guided deep package audits.
- **Triage discipline (~105 false positives filtered):**
  - ~90 candidates came from generated OpenAPI request/response wrappers (`non-idempotent-retry` / `unbounded-read`) whose idempotency is enforced in the server/store layer and whose bodies are bounded at the transport layer.
  - Several flagged database approval transitions were verified to hold `FOR UPDATE` row locks, `pg_advisory_xact_lock`, and guarded state transitions.
  - Flagged non-atomic file writes were verified to target fresh per-run `os.MkdirTemp` directories prior to read; flagged buffered flushes were checked immediately via `writer.Error()` on the next line.
  - Core disaster-recovery state machine and ambiguity-fencing packages held up cleanly under inspection, isolating the actual DR-impacting bugs to session lock cleanup (`store/dr`), dotted-key parsing (`config/dots`), and shutdown tracking.

---

## 3. Confirmed Bugs (25 Deterministically Proven)

All 25 bugs below failed deterministically under offline `go test -race -p 1 -count=1`; four representative packages (`store/plans`, `secrets/replication`, `helm/oci`, `preview/guard`) were additionally onboarded through `deeprel init-target --kind go-test` and verified via `deeprel verify` -> `deeprel shrink --export-schema1` -> `deeprel replay` (`status: "confirmed"`, exit `1`).

### Critical / P0 (4 Bugs)

#### P0-1 — Direct Saved-Plan Apply Silently Bypasses Pre-Execution Expiry Enforcement (and Omits Advisory Lock)
- **Abstract modules:** `store/plans`, `server/apply`, `server/http`
- **Root cause:** The plan-claim transaction read `expires_at` from the saved-plans table and validated it at claim time, but neither the existing-row `UPDATE` nor the new-row `INSERT` into the provisions table wrote or returned `plan_expires_at`. Downstream, the direct-apply request omitted `ExpiresAt` / `Now` / pre-start hooks, and the execution harness gated pre-start expiry enforcement on `PlanExpiresAt.Valid` — which was unconditionally `false`. As a result, execution always fell through to the non-expiring start path, leaving the expiry-refusal handler completely unreachable. In the same transaction, conflict detection ran without `pg_advisory_xact_lock` (unlike the approval-gated apply path), allowing concurrent direct applies under PostgreSQL `READ COMMITTED` to pass conflict checks simultaneously.
- **Proof:** 2 deterministic `-race` reproducers (store + server layers) and a 1-minimal `deeprel` Schema 1 cassette confirming expired saved plans executed live provisioning instead of refusing.
- **Blast radius:** Any saved IaC plan admitted before expiry that queued behind exclusivity or stack locks past its deadline executed stale infrastructure mutations without refusal.

#### P0-2 — Lease Wait Timeout and Caller Cancellation Trigger Break-Glass Bypass of Active Exclusive Release Locks
- **Abstract module:** `server/lease` (client for an external lease/delivery coordinator)
- **Root cause:** The shared-lease HTTP client wrapped transport errors with `fmt.Errorf("%w: %v", ErrLeaseCoordinatorUnavailable, err)`. Using `%v` destroyed `context.Canceled` and `context.DeadlineExceeded` from the error chain and misclassified client-side timeouts/cancellations as coordinator unavailability. When polling a **healthy** lease/delivery coordinator holding an active exclusive (`X`-mode) control-plane release lock (`409 Conflict`, `acquired: false`), wait-deadline expiry or caller cancellation returned `ErrLeaseCoordinatorUnavailable`. With the break-glass lease-bypass flag enabled, the caller matched `errors.Is(err, ErrLeaseCoordinatorUnavailable)`, wrote a bypass audit record via `context.WithoutCancel(ctx)`, and proceeded without a lease.
- **Proof:** 3 deterministic `-race` subtests proving wait-timeout bypass during an active exclusive release lock, broken `context.Canceled` error-chain wrapping, and break-glass admission on an already-canceled caller context.
- **Blast radius:** With break-glass bypass enabled, provisions waiting behind an active control-plane upgrade silently bypassed mutual exclusion on timeout — and canceled requests bypassed admission rather than aborting.

#### P0-3 — Cloud Secrets Replication Validator Fails Open on Completely Missing DR Replica Regions
- **Abstract module:** `secrets/replication`
- **Root cause:** The replication validator called `_, err := client.MissingReplicaRegions(ctx, secret, regions...)` and returned `err`, discarding the returned `missingRegions` slice. When a required DR replica region existed in a failed state, an error was returned; when the required replica region did not exist on the secret at all, `MissingReplicaRegions` returned `([]string{"region-b"}, nil)` and validation returned `nil` (healthy).
- **Proof:** Deterministic `-race` reproducer and a 1-minimal `deeprel` Schema 1 cassette confirming `ValidateReplication` returned `nil` while a required secondary region was completely absent.
- **Blast radius:** Secondary-region secret validation reported DR readiness as healthy when required replicas were missing, deferring failure until failover.

#### P0-4 — Trailing Backslash in Dotted Config Key Terminates the Entire Control-Plane Process via `zap.L().Fatal`
- **Abstract modules:** `config/dots`, `server/http` (two duplicated implementations)
- **Root cause:** Both dotted-key parsers read the next rune after encountering `'\\'` and called `zap.L().Fatal(...)` on any read error — including `io.EOF` for any key ending in `\` (e.g., `"foo\"`). `zap.L().Fatal` invokes `os.Exit(1)` immediately, bypassing `net/http` panic recovery, provisioning recovery hooks, graceful HTTP shutdown, and PostgreSQL pool teardown.
- **Proof:** 2 subprocess `-race` reproducers proving both copies killed the host process with exit code `1`.
- **Blast radius:** Any stored or operator-supplied config key with a trailing backslash immediately terminated the entire control-plane server and every in-flight provision or DR check.

---

### High / P1 (12 Bugs)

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

---

### Medium / P2 (9 Bugs)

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

## 4. `deeprel` Stage 2 Verification & Shrunk Cassette Pattern

Four representative packages spanning database locking/expiry (`store/plans`), cloud DR replication (`secrets/replication`), OCI artifact integrity (`helm/oci`), and static-scan-discovered input parsing (`preview/guard`) were verified through `deeprel`'s `go-test` adapter (`init-target` -> `verify` -> `shrink --export-schema1` -> `replay`) using an offline, environment-scrubbed Go test binary.

Each cassette shrank cleanly to a **1-minimal fault-cassette Schema 1** artifact (`{"schema": 1, "steps": [...]}` — anonymized example below):

```json
{
  "schema": 1,
  "steps": [
    {
      "op": "test",
      "key": "^TestValidateReplicationFailsOnMissingReplica$"
    }
  ]
}
```

And every replay produced a deterministic binary oracle verdict (`exit_code: 1`, `status: "confirmed"`):

```json
{
  "schema": 1,
  "kind": "reliability-verdict",
  "status": "confirmed",
  "exit_code": 1,
  "invariant": "target_contract",
  "violations": [
    {
      "invariant": "target_contract",
      "rule": "tests_failed == 0",
      "expected": "0",
      "actual": "1",
      "message": "1 Go target test(s) failed under fault injection"
    }
  ]
}
```

---

## 5. Unconfirmed Suspects Kept Strictly Separate (8 Findings)

To uphold `deeprel`'s core principle that **only deterministic execution proves a bug**, 8 high-signal static findings were recorded separately for follow-up reproduction rather than counted as confirmed:

1. **Empty-preview fail-open verdict (`cmd/preview`):** Additions-only classifier initialized `verdict := !anyFailed` and could write `"true"` if the classified stack list was empty.
2. **Untracked DR readiness goroutine racing shutdown DB close (`server/dr`):** Detached `context.WithoutCancel(ctx)` goroutine was not tracked by a `WaitGroup` drained prior to `db.Close()`.
3. **Shutdown cancel-before-HTTP-drain race (`server/http`):** Active-provision cancellation ran before `Server.Shutdown` stopped admitting new requests.
4. **Workspace pool unguarded double-release (`iac/run`):** Returned release closure lacked `sync.Once`, risking duplicate channel returns or deadlock.
5. **Ignored `dst.Close()` error during workspace file copy (`iac/run`):** Deferred close ignored flush/storage errors under `ENOSPC`.
6. **Untracked background object-store upload goroutine (`helm/oci`):** Spawned with `context.Background()` and no timeout or shutdown coordination.
7. **Per-identity limiter unguarded `release()` (`mcp/proxy`):** Returned closure lacked `sync.Once` (safe at current single-`defer` call sites, fragile API contract).
8. **Missing build tag on container-backed server test (`server/http`):** Broke plain `go test` without the integration build tag.

---

## 6. Recommended Fix Ordering & Lessons for `deeprel`

The confirmed findings naturally grouped into four remediation waves by blast radius:

1. **Wave 1 — Control-plane safety barriers (P0-1 .. P0-4):** Persist/enforce `plan_expires_at` and advisory locks on direct saved-plan apply; preserve `%w` wrapping and disallow bypass on timeout/cancel in the lease client; fail closed on missing DR secret replicas; remove `zap.L().Fatal` from dotted-key parsing and deduplicate the parser.
2. **Wave 2 — Shutdown, DR lock hygiene & secret rollback (P1-1 .. P1-5):** Wrap `context.DeadlineExceeded` and add `sync.Once` in shutdown; poison `*sql.Conn` with `driver.ErrBadConn` on advisory unlock failure; fix multi-region secret replication, rollback ordering/routing, and detached cleanup contexts.
3. **Wave 3 — Helm/OCI integrity, cache isolation & recovery (P1-6 .. P1-9, P2-3 .. P2-5):** Verify OCI blob SHA-256 digests; isolate validation cache dirs from live pulls; decouple singleflight from Caller 1's context; check/patch pending revisions before promoting prior releases; fix index revalidation and deadline clamping/propagation.
4. **Wave 4 — Proxy boundaries, config merge & concurrency guards (P1-10 .. P1-12, P2-1, P2-2, P2-6 .. P2-9):** Disable automatic redirects (`http.ErrUseLastResponse`) on internal proxy clients; fix `MaxBytesError` classification and coalescing `defer`/`recover`; exclude `sets` from `deletes` in config merge; return partial sequential stack results; release gate mutex before blocking acquire; check `ctx.Err()` before lock grants; check `scanner.Err()` and support YAML block scalars.

### Concrete `deeprel` Takeaways

- **Remove or raise `MaxScanFiles=512` (or emit explicit truncation warnings):** On repositories exceeding 512 Go files, an alphabetical cap silently hides entire subsystems (`server/`, `store/`, `cmd/`) unless the operator shards `--include` manually.
- **Filter generated Go files by default (`// Code generated ... DO NOT EDIT.`):** Skipping generated OpenAPI/protobuf wrappers eliminates ~85% of Stage 1 noise (~90 of ~105 false positives here) without losing real control-plane signal.
- **Offline hermetic verification pays off immediately on cloud control planes:** By combining lightweight fakes for cloud/DB/HTTP boundaries with `GOPROXY=off GOSUMDB=off`, `go test -race`, and `deeprel` Stage 2 `go-test` cassettes, all 25 bugs — including four P0 safety-barrier bypasses — were deterministically proven in seconds without touching a single live account or cluster.

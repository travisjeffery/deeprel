# Case Study: Auditing a Production Go JIT Access-Control Service (Anonymized)

> **Anonymization note:** This case study summarizes a real Phase 4 `deeprel` Stage 1 + Stage 2 reliability and chaos audit conducted against a production Go Just-In-Time (JIT) access-control service managing time-bounded privileged access across cloud identity/IAM groups (AWS Identity Center and Okta), managed database roles (ClickHouse Cloud), workspace directory groups (Google Workspace Directory), Kubernetes RBAC ConfigMap snapshots, and chat/CLI/MCP approval workflows backed by PostgreSQL. Organization, repository, internal service, CLI binary, ConfigMap, custom header, and identifier names have been generalized to abstract names; all bug counts, failure mechanisms, shrink ratios, and deterministic verification results are verbatim from the offline audit.

---

## 1. Executive Summary

| Dimension | Result |
|---|---|
| **Target System** | Production Go JIT access-control service (PostgreSQL, AWS Identity Center, Okta, Google Workspace Directory, ClickHouse Cloud, Kubernetes `TokenReview` & ConfigMaps, Slack, Admin CLI, MCP gateway) |
| **Tooling** | `deeprel` at `462d56be3935` (PR #5 scan/oracle + PR #6 Go `faulttest` HTTP/SQL/context helpers & multi-node `cluster` L4 TCP chaos proxy) |
| **Audit Scope** | Complete offline source audit of all **45 production Go files** and SQL migrations (`001`–`012`), env-scrubbed (`GOPROXY=off GOSUMDB=off`), **zero** live cloud/IdP/Kubernetes/chat mutations and **zero** network egress |
| **Confirmed Bugs** | **14 distinct bugs** (**1 P0**, **8 P1**, **5 P2**) directly in unmodified production code |
| **Deterministic Proof** | **14 verified 1-minimal Schema 1 cassettes** (`one_minimal: true`), **42/42 consecutive offline `deeprel replay` confirmations** (`3/3` per cassette, `status: "confirmed"`, exit `1`, `leaked_processes: 0`, `proxy_leaked_conns: 0`) |
| **Chaos Primitives Exercised** | PR #6 Go `faulttest` (`http_redirect` 302/307, `http_body_drop`, `sql_lock_timeout`, `sql_error`, `ctx_cancel`) + real offline PostgreSQL double-verification + PR #6 L4 TCP chaos proxy (`cluster` adapter: `delay`, `drop_next_conn`) |
| **Ruled Out / Non-Cassette** | 6 Stage 1 static candidates triaged (1 FP + 5 low-risk CLI hygiene); 3 deeply inspected paths verified safe; 3 informational hardening notes kept strictly separate |

Every confirmed bug was reproduced hermetically offline with baseline negative controls proving healthy paths pass (`refuted`, exit `0`) before fault injection triggers the invariant violation (`confirmed`, exit `1`).

---

## 2. Stage 1 Discovery & Static Triage

Running `deeprel scan` against the service scanned all **45 production Go files** (`max_files=4096`, zero truncation) and emitted **6 medium-severity static candidates**:

- **1 ruled-out retry false positive (`internal/access`, `non-idempotent-retry`):** Manual inspection verified that upstream AWS group-membership calls treat `ConflictException` (add) and `ResourceNotFoundException` (delete) as idempotent success, single-attempt SDK mode disables duplicate SDK retries, and explicit horizon guards protect against late/duplicate adds.
- **5 low-risk operator CLI hygiene items (`cmd/access-admin`, `partial-write-io-timeout`):** Unbounded `io.ReadAll(resp.Body)` across five CLI HTTP helpers (`doGet`, `doPost`, `doDelete`, `doPut`, `revokeRequest`). Valid hardening items (wrap in `io.LimitReader` and disable redirects), kept separate from confirmed server bugs.

None of the 14 Stage 2 bugs below were flagged by Stage 1's existing generic rules, directly highlighting five high-leverage Go static patterns to add in future `deeprel` releases (Section 6).

---

## 3. Confirmed Bugs (14 Deterministically Proven — 42/42 Replays)

### Complete 3× Verification Matrix

| Rank | ID | Abstract Slug | Abstract Module | Adapter / Fault Primitive | 1-Min Shrink | 3× Replay | Faults Triggered |
|---:|:---:|---|---|---|---:|---:|---:|
| 1 | **P0-1** | `admin-revoke-ignores-still-covered` | `cmd/access-admin` vs `internal/api` | `go-test` (wire contract) | `3 -> 1` | `3/3` (`exit 1`) | n/a |
| 2 | **P1-1** | `failed-bundle-rollback-zombie-access` | `internal/access`, `internal/store` | `go-test` / `http_body_drop` (`count: 4` + real PG) | `4 -> 2` | `3/3` (`exit 1`) | `[4, 4, 4]` |
| 3 | **P1-2** | `domain-group-syncer-empty-directory-mass-wipe` | `internal/jobs`, `internal/directory` | `go-test` / `http_redirect` (302) | `4 -> 2` | `3/3` (`exit 1`) | `[1, 1, 1]` |
| 4 | **P1-3** | `k8sauth-tokenreview-redirect-token-leak` | `internal/k8sauth` | `go-test` / `http_redirect` (307) | `4 -> 2` | `3/3` (`exit 1`) | `[1, 1, 1]` |
| 5 | **P1-4** | `dbroles-client-redirect-false-success` | `internal/dbroles` | `go-test` / `http_redirect` (302) | `4 -> 2` | `3/3` (`exit 1`) | `[1, 1, 1]` |
| 6 | **P1-5** | `configmap-writer-redirect-false-success` | `internal/configmap` | `go-test` / `http_redirect` (307 HTTPS->HTTP) | `4 -> 2` | `3/3` (`exit 1`) | `[1, 1, 1]` |
| 7 | **P1-6** | `mcpclient-redirect-identity-leak` | `cmd/access-mcp`, `internal/mcpclient` | `go-test` / `http_redirect` (302) | `4 -> 2` | `3/3` (`exit 1`) | `[1, 1, 1]` |
| 8 | **P1-7** | `requests-unconfirmed-grant-recovery-deadlock` | `internal/requests`, `internal/access` | `go-test` / `sql_lock_timeout` (1-shot) | `4 -> 2` | `3/3` (`exit 1`) | `[1, 1, 1]` |
| 9 | **P1-8** | `directory-l4-stall-hangs-domain-syncer` | `internal/directory`, `internal/jobs` | **`cluster` / L4 TCP `delay`** (`node2->node1`, 300ms) | `6 -> 3` | `3/3` (`exit 1`) | `[1, 1, 1]` |
| 10 | **P2-1** | `api-revoke-swallows-db-persistence-error` | `internal/api` | `go-test` / `sql_lock_timeout` | `4 -> 2` | `3/3` (`exit 1`) | `[1, 1, 1]` |
| 11 | **P2-2** | `agentapi-l4-drop-misclassifies-chat-outage-as-403` | `internal/agentapi` | **`cluster` / L4 TCP `drop_next_conn`** (`node1->node2`) | `5 -> 3` | `3/3` (`exit 1`) | `[1, 1, 1]` |
| 12 | **P2-3** | `chat-revoke-ctx-cancel-skips-db-persistence` | `internal/chat` | `go-test` / `ctx_cancel` | `4 -> 2` | `3/3` (`exit 1`) | `[1, 1, 1]` |
| 13 | **P2-4** | `chat-approve-ignores-errnotfound-overwrites-revoked-card` | `internal/chat` | `go-test` / `sql_error` (`ErrNotFound`) | `4 -> 2` | `3/3` (`exit 1`) | `[1, 1, 1]` |
| 14 | **P2-5** | `store-migrations-non-atomic-and-pool-leak` | `internal/store` | `go-test` / `sql_error` (+ real PG) | `4 -> 2` | `3/3` (`exit 1`) | `[1, 1, 1]` |

---

### Critical / P0 (1 Bug)

#### P0-1 — Emergency-Revoke Admin CLI Silently Reports Success When Live Access Remains Covered (`still_covered` Contract Mismatch)
- **Abstract modules:** `cmd/access-admin` vs. `internal/api`
- **Root cause:** The server's revoke handler serializes `RevokeResponse` using JSON fields `still_covered` and `ended`, returning `success: true` and `message: "access revoked successfully"` even when `still_covered` is non-empty. The operator admin CLI (`access-admin requests revoke`) instead decoded removed legacy JSON field names (`access_retained`, `covering_grants`, `additional_request_ids`, `removal_unverified`), completely ignoring `still_covered` and `ended`. Existing CLI unit tests masked the drift by mocking the obsolete JSON response schema instead of wiring the real HTTP API handler.
- **Blast radius:** During an incident or employee offboarding, `access-admin requests revoke` exits `0` printing `"Successfully revoked access to prod-admin@example.com for alice@example.com"` while the user **still holds live production access** via an overlapping bundle or covering grant (and sibling ended grant IDs are omitted from output).
- **Proof:** 1-minimal Schema 1 cassette (`3 -> 1`, `3/3` confirmed in 4ms) wiring the real API handler against the CLI command.

---

### High / P1 (8 Bugs)

#### P1-1 — Failed Bundle Rollback Leaves Unreconciled Zombie Privileges Hidden for Up to 24 Hours
- **Abstract modules:** `internal/access`, `internal/store`
- **Root cause:** When a multi-part bundle grant succeeds on parent `P` (AWS, clearing `aws_add_sent_at`) and child `C1` (Okta) and then fails on `C2`, rollback marks `[P, C1]` with `rollback_pending=true` and retries Okta removal via `withRetry` (`maxRetries=3`, 4 total attempts over ~3.5s). On `count: 1..3` dropped responses, retries recover cleanly. If all 4 attempts fail during a brief ~4-second Okta blip (`count: 4` `http_body_drop`), rollback gives up leaving `P` and `C1` in `status='approved'`, `rollback_pending=true`, `revoked_at=NULL`, `aws_add_sent_at=NULL`, `expires_at=NOW()+24h`. Once Okta recovers:
  1. `GetExpiredApprovedRequests` only queries `rollback_pending` before `expires_at` when `aws_add_sent_at IS NOT NULL`, so the expiry reconciler skips `P` and `C1` for up to 24 hours.
  2. The Okta reconciler query requires `status IN ('expired','revoked','grant_failed') OR revoked_at IS NOT NULL OR parent.status <> 'approved'`, skipping `C1` for up to 24 hours.
  3. Open-request listings exclude `rollback_pending=true`, hiding the active zombie privilege from self-service access listings.
- **Proof:** `faulttest` `http_body_drop` (`4 -> 2`, `3/3` confirmed, `faults_triggered=4`) — delta shrinking proved `count: 4` is strictly 1-minimal (rejecting `count: 1..3` where retries pass) — plus **real offline PostgreSQL verification** confirming `GetExpiredApprovedRequests=0`, `ClaimOktaCleanups=0`, and `ListOpenRequestsForEmail=0`.

#### P1-2 — Empty-Directory Group Sync Mass-Wipes 100% of Non-OWNER Employees
- **Abstract modules:** `internal/jobs`, `internal/directory`
- **Root cause:** Unlike three sibling reconcilers in the same codebase that fail closed when `len(users) == 0`, `DomainGroupSyncer.sync` has **no empty-directory guard** and **no max-removals safety cap**. Compounding this, the Google Directory HTTP client omits `CheckRedirect`; on a `302` redirect returning `200 OK {"redirect_sink": true}`, the Admin SDK decodes `([]User{}, nil)` with zero error and `DomainGroupSyncer` removes **100% of active non-OWNER employees** (`3/3`) from managed workspace groups.
- **Proof:** `faulttest` `http_redirect` (302), `4 -> 2` 1-minimal cassette, `3/3` confirmed (baseline negative control passes).

#### P1-3 .. P1-6 — Missing `CheckRedirect` Across Four Additional Privileged HTTP Clients
Unlike the service's Okta client (which explicitly installs `CheckRedirect: http.ErrUseLastResponse`), four other privileged HTTP clients construct `&http.Client{...}` with Go's default redirect-following behavior:

| Bug | Abstract Module | Fault Trigger | Confirmed Failure Mode & Blast Radius |
|---|---|---|---|
| **P1-3** | `internal/k8sauth` | `http_redirect` (307) | Kubernetes `TokenReview` passes `bytes.NewReader(body)` (setting `req.GetBody`); on `307`, Go rewinds and POSTs the caller's projected ServiceAccount JWT cross-host (including HTTPS->HTTP downgrade) and caches a forged `200 OK authenticated: true` response for 30s. |
| **P1-4** | `internal/dbroles` | `http_redirect` (302) | Managed database role assignment (`PATCH`) downgrades to `GET` on `302`; `doJSON(..., nil)` discards the `200 OK` body and returns `nil`, marking the grant revoked/expired in Postgres while production database roles stay active. |
| **P1-5** | `internal/configmap` | `http_redirect` (307 HTTPS->HTTP) | Kubernetes `rbac-groups` ConfigMap snapshot writer downgrades pinned-CA HTTPS to plaintext HTTP on `307`, exfiltrates the full employee RBAC membership snapshot (`groups.json`), and returns `nil` without patching the ConfigMap (leaving departed/expired users active). |
| **P1-6** | `cmd/access-mcp`, `internal/mcpclient` | `http_redirect` (302) | MCP gateway client attaches custom requester-identity headers (`X-Requester-Email`, `X-Requester-Subject`, `X-Client-Name`). On cross-host `302`, Go strips `Authorization` but forwards all three custom identity headers cross-host and unmarshals `200 OK` into an empty `SubmitResponse{}` with `err == nil`. |

All four were confirmed `3/3` via `faulttest` `http_redirect` (`4 -> 2` 1-minimal Schema 1 cassettes) with passing baseline controls.

#### P1-7 — Unconfirmed Grant Recovery Deadlock Locks Out Requesters for Up to 24 Hours
- **Abstract modules:** `internal/requests`, `internal/access`
- **Root cause:** After all parts of a bundle (or database-role) grant succeed and record per-part markers (`granted_at` or `db_user_id`), the service makes a single post-grant DB confirmation write (`MarkBundleGranted` / `MarkGranted`), logging and ignoring non-`ErrNotFound` SQL errors. If that single write hits a transient 1-shot `sql_lock_timeout` (or pod crash), every subsequent `Submit` retry routes into recovery -> `GrantAccess` -> `refuseGrantedAgain`, which observes the per-part marker and unconditionally returns `ErrGrantOutcomeUnknown` / HTTP `502` for the entire lease duration (up to 24h) — directly contradicting the code's documented expectation that retries confirm the grant.
- **Proof:** `faulttest` 1-shot `sql_lock_timeout`, `4 -> 2` 1-minimal cassette, `3/3` confirmed (baseline passes).

#### P1-8 — Unbounded L4 TCP Mid-Body Directory Stall Permanently Hangs `DomainGroupSyncer`
- **Abstract modules:** `internal/directory`, `internal/jobs`
- **Root cause:** The Google Directory HTTP client explicitly sets `client.Timeout = 0` and only configures `ResponseHeaderTimeout: 30s`, delegating body-read bounding entirely to caller contexts. However, `DomainGroupSyncer.Run` passes the unbounded process context directly into `sync(ctx)` with **no per-run `context.WithTimeout`** (unlike its three sibling reconcilers, which bound each tick to `interval * 9 / 10`). Once `200 OK` headers arrive, response-side L4 TCP stalling hangs the syncer past `3 × interval` (`1201ms` on a `400ms` tick interval) without ever self-canceling.
- **Proof:** Real PR #6 `cluster` adapter + loopback L4 TCP chaos proxy (`6 -> 3` 1-minimal cassette, `3/3` confirmed, `proxy_delayed_ops=5`, `leaked_processes=0`, `proxy_leaked_conns=0`). Baseline negative control (no L4 delay) returned `refuted` (`exit 0`). Notably, `deeprel shrink` automatically deleted request-side `delay(node1->node2)` and preserved strictly response-side `delay(node2->node1, 300ms)`, proving the stall occurs purely during body streaming after response headers pass `ResponseHeaderTimeout`.

---

### Medium / P2 (5 Bugs)

| ID | Abstract Module | Fault Primitive & Shrink | Confirmed Failure Mode |
|---|---|---|---|
| **P2-1** | `internal/api` | `go-test` / `sql_lock_timeout` (`4 -> 2`, 3/3) | Admin revoke handler silently swallows non-ambiguous `store.RevokeRequest` SQL errors after external removal and returns HTTP `200 OK {"success": true}` while the DB row remains `status = 'approved'` (still returned by active-access queries for up to the 1h expiry-retry horizon, unlike the chat handler's explicit persistence-failure alert). |
| **P2-2** | `internal/agentapi` | **`cluster` / L4 TCP `drop_next_conn`** (`5 -> 3`, 3/3) | Identity lookup maps *any* Slack `GetUserByEmail` error — including a transient L4 TCP connection reset — to permanent HTTP `403 Forbidden` (`no_slack_user`) instead of retryable `502`/`503`, suppressing client retries and conflating transport outages with authorization denials (baseline negative control `refuted`, exit `0`). |
| **P2-3** | `internal/chat` | `go-test` / `ctx_cancel` (`4 -> 2`, 3/3) | Both chat revoke handlers (interactive button and slash command) pass raw caller `ctx` (missing `context.WithoutCancel(ctx)`) to `store.RevokeRequest` after external revocation completes, leaving DB `status='approved'` on pod shutdown cancellation. |
| **P2-4** | `internal/chat` | `go-test` / `sql_error` (`ErrNotFound`, `4 -> 2`, 3/3) | Chat approval handler ignores `store.ErrNotFound` from `MarkGranted` / `MarkBundleGranted` when a request is revoked concurrently during provisioning, overwriting the revoked card as `*Approved*` and DMing the requester approval. |
| **P2-5** | `internal/store` | `go-test` / `sql_error` + **real PG** (`4 -> 2`, 3/3) | Startup migrations run each DDL file and `INSERT INTO schema_migrations` as separate non-transactional statements with no PostgreSQL advisory lock and no `ON CONFLICT DO NOTHING` — stranding split DDL/version-table state on SQL failure and crashing concurrent rolling-upgrade replicas with `SQLSTATE 23505` (verified against real offline PostgreSQL). `store.New` also leaks `*sqlx.DB` on `Ping`/migration error. |

---

## 4. Shrunk Cassette Patterns (Anonymized Schema 1)

### `faulttest` HTTP Mid-Body Drop — Exact Retry-Boundary Proof (`P1-1`, `4 -> 2`, 1-minimal)

Delta shrinking rejected `count: 1`, `2`, and `3` (where `withRetry`'s `maxRetries=3` recovered cleanly) and converged strictly on `count: 4`:

```json
{
  "schema": 1,
  "steps": [
    { "op": "fault", "kind": "http_body_drop", "at": "DELETE /api/v1/groups/idp-g1/users/idp-u1", "bytes": 8, "count": 4 },
    { "op": "test", "key": "^TestFailedBundleRollbackLeavesZombieAccessUnreconciled$" }
  ]
}
```

### L4 TCP Chaos Proxy — Strictly Response-Side Stall (`P1-8`, `6 -> 3`, 1-minimal)

Delta shrinking dropped request-side latency (`node1->node2`) and kept strictly response-side `delay(node2->node1, 300ms)`:

```json
{
  "schema": 1,
  "steps": [
    { "op": "start_cluster" },
    { "op": "delay", "key": "node2", "value": "node1", "timeout_ms": 300 },
    { "op": "run_domain_syncer" }
  ]
}
```

### L4 TCP Chaos Proxy — Upstream Reset Misclassified as `403` (`P2-2`, `5 -> 3`, 1-minimal)

```json
{
  "schema": 1,
  "steps": [
    { "op": "start_cluster" },
    { "op": "drop_next_conn", "key": "node1", "value": "node2" },
    { "op": "call_agentapi_me" }
  ]
}
```

---

## 5. Investigated & Ruled-Out Paths (Kept Strictly Separate)

Three suspected issues were investigated deeply and explicitly **ruled out** as live bugs:

1. **Advisory-lock connection poisoning (`internal/store`):** Verified against Go 1.26's `database/sql` stdlib that returning `driver.ErrBadConn` from `conn.Raw(...)` invokes `releaseConn(driver.ErrBadConn)` and closes the poisoned backend session properly.
2. **Directory-client concurrency slot handoff (`internal/access`):** Verified `inherited`/`handedOff` slot ownership across retries and late callbacks with no double-release or slot leak path.
3. **Database-role `2xx` response body discard (`internal/dbroles`):** Ignoring body-read errors on `2xx` `PATCH` responses when `out == nil` is an intentional post-apply disconnect safeguard (covered by existing tests); the real bug is the `302` redirect downgrading `PATCH` to `GET` before reaching `200 OK` (`P1-4`).

Three additional non-cassette hardening notes were recorded separately for routine cleanup: missing `ReadHeaderTimeout`/`ReadTimeout`/`IdleTimeout` and `http.MaxBytesReader` on the main Admin HTTP server, one-time startup CA loading in `k8sauth` (no rotation reload), and undrained HTTP 200 response bodies in `configmap.Writer` preventing keep-alive reuse.

---

## 6. Remediation Ordering & Concrete `deeprel` Lessons

### Remediation Waves

1. **Wave 1 — Emergency revocation & zombie-access safety (`P0-1`, `P1-1`, `P1-2`):** Share the server's `RevokeResponse` (`still_covered`, `ended`) with the admin CLI and exit non-zero whenever access remains covered; include `rollback_pending` with a retry timestamp in both expiry and Okta reconcilers and stop hiding active zombie grants from open-request listings; add an empty-directory fail-closed guard and max-removal threshold to `DomainGroupSyncer`.
2. **Wave 2 — Privileged HTTP redirect & timeout boundaries (`P1-3 .. P1-6`, `P1-8`):** Install `CheckRedirect: http.ErrUseLastResponse` across `k8sauth`, `dbroles`, `configmap`, `mcpclient`, and `directory` HTTP clients (matching the Okta client); bound every `DomainGroupSyncer` tick with `context.WithTimeout(ctx, interval*9/10)`.
3. **Wave 3 — Grant recovery, persistence signaling & migrations (`P1-7`, `P2-1 .. P2-5`):** Retry post-grant completion writes and heal already-granted bundles in recovery instead of tripping `refuseGrantedAgain`; surface DB revoke persistence failures in the admin API; distinguish Slack `users_not_found` (`403`) from transport/5xx errors (`503`); detach DB revoke persistence contexts in chat handlers with `context.WithoutCancel`; handle `ErrNotFound` in chat approval; serialize migrations under `pg_advisory_lock` inside transactions with `ON CONFLICT DO NOTHING` and close `*sqlx.DB` on every `store.New` error path.

### Concrete `deeprel` Takeaways (Phase 4 -> Next Wave)

- **What excelled in Phase 4:**
  - `require_fault_triggered: true` immediately caught an unexercised draft test (`exit 3`, `inconclusive`) where alphabetical ordering skipped the target provider before `http_body_drop` could fire.
  - Delta shrinking validated exact failure boundaries automatically — proving `count: 4` matches `maxRetries=3` on `P1-1` and isolating response-side-only `delay(node2->node1)` on `P1-8`.
  - The loopback L4 TCP chaos proxy ran 50+ shrink/replay cycles with zero leaked processes or sockets.
- **Five high-leverage Phase 5 improvements surfaced:**
  1. **New Go Stage 1 static rules:** Flag `&http.Client{}` without `CheckRedirect` (especially near auth/identity headers), `client.Timeout = 0` paired with callers lacking deadlines, raw caller `ctx` passed to DB writes after external side effects, non-transactional/unlocked `schema_migrations` inserts, and `Remove*`/`Delete*` loops driven by `List*` without empty-list guards.
  2. **Include failing test lines in `go-test` Verdict JSON:** Surfacing `--- FAIL:` / assertion text inside `Verdict.Observation.Facts` makes verdicts self-auditing and distinguishes precondition failures from invariant violations.
  3. **Optional HTTP method filtering in `faulttest.HTTPServer`:** Adding `args: {"method": "DELETE"}` alongside path matching makes REST APIs sharing a single path for grant (`PUT`) and revoke (`DELETE`) drop-in testable without custom `ctrl.Consume` handlers.
  4. **`faulttest.NewTLSHTTPServer`:** Clients enforcing `https://` with pinned CA certs currently wrap `httptest.NewTLSServer` manually; a native TLS helper enables one-line HTTPS->HTTP redirect downgrade tests.
  5. **Per-node `client_port` opt-in in `cluster` adapter:** Allowing passive mock upstream nodes to omit a separate client port avoids extra readiness boilerplate when `client_ports: true` is enabled.

# Case Study: Auditing and Hardening `jocko` (Rust Distributed Kafka / Raft Broker)

This case study documents an end-to-end `deeprel` reliability audit of [`travisjeffery/jocko`](https://github.com/travisjeffery/jocko), a distributed Kafka-protocol message broker written in Rust (6 Cargo workspace crates, 43 `.rs` source files) backed by custom segmented write-ahead log (WAL) storage and OpenRaft consensus.

Across two focused hardening campaigns starting from baseline commit `9187d7e60b3e` (audited with `deeprel` at `cc669842afbb`), deterministic Stage 2 fault injection uncovered and verified **21 confirmed reliability bugs** across storage, Raft persistence, leader fencing, replication, and group/transaction coordinators. Every bug was captured as a minimal replayable `deeprel` cassette (**32 shrunk cassettes total**), fixed in two merged public pull requests, and verified to flip from `confirmed` (exit `1`) to `refuted` (exit `0`) via `deeprel replay`:

| Campaign | Scope | Merged PR | Squash Commit | Confirmed Bugs Fixed | Shrunk Cassettes (`confirmed` -> `refuted`) | New Rust Regression Tests |
|---|---|---|---:|---:|---:|---:|
| **1. Storage & Durability** | WAL segments, `.index`/`.timeindex`, recovery checkpoints, `DeleteRecords`, truncation, compaction, group-commit idempotency (`crates/jocko-storage`) | [jocko#206](https://github.com/travisjeffery/jocko/pull/206) | `f11e62c9eb29` | 8 root causes | 19 | 13 |
| **2. Consensus, Fencing & Coordinators** | Raft persistence, quorum leases, partition leader fencing, `acks=-1`, follower truncation, ISR convergence, 2PC transactions, classic & KIP-848 groups (`crates/jocko-raft`, `jocko-coordinator`, `jocko-broker`) | [jocko#207](https://github.com/travisjeffery/jocko/pull/207) | `17ed9c817df3` | 13 bugs (8 families) | 13 | 19 |
| **Total** | Full storage + consensus + broker stack | 2 merged PRs | — | **21 confirmed bugs** | **32 shrunk cassettes** | **32 new tests (93/93 workspace pass)** |

---

## 1. Stage 1 Discovery: Catching a Real Rust Blind Spot in `deeprel`

The audit began by running Stage 1 (`deeprel scan` and `deeprel init-target`) directly against `jocko` at `9187d7e60b3e`. That first step immediately exposed a major gap in `deeprel` itself:

| Command | `files_scanned` | `go_files_parsed` | `config_files_scanned` | `candidates` |
|---|---:|---:|---:|---:|
| `deeprel scan --target . --provider static --json` (clean tree) | 24 | 0 | 24 | 0 |
| `deeprel scan --target . --provider mock --json` | 24 | 0 | 24 | 0 |
| `deeprel scan --target . --provider cli --cli-cmd <inspector> --json` | 24 | 0 | 24 | 0 |
| `deeprel scan --target . --provider static --include crates/jocko-storage --json` | 1 | 0 | 1 | 0 |
| `deeprel scan --target . --provider static --include crates/jocko-raft --json` | 1 | 0 | 1 | 0 |
| `deeprel scan --target . --provider static --include crates/jocko-coordinator --json` | 1 | 0 | 1 | 0 |
| `deeprel scan --target . --provider static --include crates/jocko-broker --json` | 1 | 0 | 1 | 0 |
| `deeprel scan --target . --provider static --json` (after `cargo build`) | 25 | 0 | 25 | 0 |

Inspecting `deeprel` explained all four Stage 1 blind spots:

1. **Zero `.rs` file coverage — even for external CLI/HTTP scanners:** `classifyFile()` in `internal/scan/static.go` recognized `.go`, `.js`/`.mjs`, `.ts`, systemd units, and config files (`.toml`, `.yaml`, `.yml`, `.json`, `.conf`, `.ini`), silently discarding all **43 `.rs` files** across `jocko-storage` (9), `jocko-raft` (5), `jocko-coordinator` (4), `jocko-broker` (18), `jocko-security` (5), and `jocko` (2). Because `scanStatic()` constructs `FileSummary` inputs only from classified files, capturing the request sent to `--provider cli` confirmed that external/LLM scanners also received only config files (6 `Cargo.toml` manifests + 18 root/chart/compose/example configs) and zero Rust code.
2. **`target/` build directory not skipped:** `shouldSkipDir()` excluded `.git`, `vendor`, `node_modules`, `dist`, and `build`, but not Cargo's `target/`. Running `cargo build` immediately polluted subsequent scans (`files_scanned` rose from 24 to 25 as `deeprel` ingested `target/.rustc_info.json`).
3. **Narrow config heuristics:** `config.example.toml` was scanned (with settings such as `data_dir = "/tmp/jocko"`, `retention_bytes = -1`, `min_insync_replicas = 1`, and `flush_interval_ms = 0`) yet emitted zero findings because the static config analyzer matched only a small set of hardcoded keys.
4. **No Cargo auto-detection in `init-target`:** `deeprel init-target --repo . --kind auto` exited `2` (`could not auto-detect runnable target`) because repository inspection checked only `go.mod`/`.go` layouts and executable scripts.

Because Stage 1 could not inspect Rust code, Stage 2 hypotheses were derived directly from source-level reliability audits of the storage engine, Raft layer, replication loop, and coordinators, then verified, shrunk, and replayed through `deeprel` against compiled `jocko` binaries and isolated Rust drivers.

---

## 2. Campaign 1: Storage Crash Recovery & Durability (`jocko#206`)

### Setup & Negative Controls

Stage 2 exercised **27 deterministic fault-injection campaigns** across two compiled targets driven via `deeprel`'s `cli` adapter and a custom `observe_cmd`:

- **Live broker target (`jocko-broker-driver`):** Spawns the compiled `jocko broker` binary and executes real Kafka wire-protocol TCP RPCs (`CreateTopics`, `Produce`, `Fetch`, `ListOffsets`, `DeleteRecords`) across `SIGKILL`, restart, and on-disk corruption.
- **Storage driver (`jocko-storage-driver`):** Drives `jocko_storage::PartitionLog` directly across native `deeprel` `fault:truncate`, `SIGKILL` write storms, binary header/index/timeindex corruption, `DeleteRecords`, `truncate_to`, compaction swaps, legacy snapshots, and multi-batch idempotent appends.

Before any fixes were applied, **8 of 27 campaigns** already returned `refuted` (exit `0`), serving as negative controls proving that existing crash-recovery paths held: `SIGKILL` during an active write storm, torn active `.log` tail + torn `producer-state.json`, torn active `.index`/`.timeindex`, group-commit flush ordering, compaction + restart, live broker `SIGKILL` post-ack idempotent retry, and live broker torn active `.log` recovery.

The remaining **19 campaigns** returned `confirmed` (exit `1`) on baseline `9187d7e6` (including **2 end-to-end live `jocko broker` failures** over Kafka TCP), tracing to **8 distinct root causes**.

### Confirmed Storage Failure Modes & Fixes

1. **Non-monotonic, below-base, and successor-overlapping `base_offset` outside RecordBatch CRC32C (`01a`, `01b`, `10`):**
   In Kafka RecordBatch v2, `base_offset` (bytes `0..8`) and `batch_length` (bytes `8..12`) lie outside the CRC32C checksum (which begins at byte 21). `Segment::open` did not enforce `meta.base_offset >= next_offset` or closed-segment `batch_next <= successor.base_offset`, allowing corrupt headers to produce `log_end_offset < log_start_offset` (panicking inside `i64::clamp` in `set_high_watermark`) or corrupt `PartitionLog`'s segment binary search.
   *Fix:* Resolve successor segment base offsets during `Segment::open`, enforce monotonic and successor-bounded offsets across full scan, closed-header walk, and checkpoint recovery, truncate + `sync_data()` on violation, and ignore negative segment filenames.

2. **Corrupt or torn `.index` / `.timeindex` accepted by fast recovery paths (`02a`, `02b`, `02c`, `08b`, `08c`, `12d`, `14d`):**
   `try_checkpoint_recovery` checked only `.index` and `.timeindex` byte lengths against `.recovery` without verifying entry contents, bounds, or monotonicity. `recover_closed_headers` checked only `.index` non-emptiness and ignored `.timeindex`. `OffsetIndex::open` and `TimeIndex::open` silently truncated torn tails without flagging that a rebuild was required, leaving closed segments with truncated or empty indexes (and causing a live `jocko broker` to return Kafka `error_code=2` `CorruptMessage` on `Fetch`).
   *Fix:* Track `had_torn_tail` (with `sync_data()` on truncation), add structural monotonicity/log-bound validation and CRC32C checksums to both indexes, bump `.recovery` to `JSGRCP02` (76 bytes storing both index CRCs), and lockstep-verify every `.index`/`.timeindex` entry during closed-segment header walks, falling back to full rebuild on any mismatch or torn tail.

3. **Zero-byte `.log` retaining stale `.index`/`.timeindex` on open and unsafe file deletion ordering (`03`):**
   When a crash left a 0-byte `.log` alongside non-empty `.index`/`.timeindex` files, `Segment::open` kept the stale index entries; subsequent appends computed corrupt byte positions (`invalid batch length -1658663680 at pos 177`). Separately, `Segment::delete_files` removed `.log` before removing `.index`/`.timeindex`/`.recovery`, risking orphaned sidecars on crash.
   *Fix:* Clear and flush `.index`/`.timeindex` and remove stale `.recovery` whenever opening a 0-byte `.log`; delete `.recovery`, `.index`, and `.timeindex` before deleting `.log`.

4. **`DeleteRecords` `log_start_offset` lost across restart (`04`, `04b`, `14c`):**
   Advancing `log_start_offset` within a live segment was kept only in memory. On restart, `PartitionLog::open` reset `log_start_offset` to `segments[0].base_offset` — resurrecting deleted records (verified against a live `jocko broker`, which returned `ListOffsets(EARLIEST)=0` instead of `>= 5` after restart) and exposing pruned aborted transactions to `read_committed` consumers. Timestamp offset lookups could also return offsets below `log_start_offset`.
   *Fix:* Persist backward-compatible `#[serde(default)] log_start_offset` in `producer-state.json`, restore and clamp it on open, persist on `delete_records_before`/`run_maintenance`/`truncate_to`, and bound timestamp lookups to `[log_start_offset, visible_end)`.

5. **`truncate_to` below `log_start_offset` panicked in `set_high_watermark` / `append_follower_batches` (`05`):**
   Lowering `leo` below `log_start_offset` without updating `log_start_offset` caused `hw.clamp(log_start_offset, leo)` to panic (`min > max`).
   *Fix:* Clamp and persist `log_start_offset = log_start_offset.min(new_leo)` during `truncate_to` and guard `clamp` bounds defensively.

6. **Mid-batch `truncate_to` wiped surviving straddling batch from `producer_state` (`06`):**
   Truncating to offset `1` inside a multi-record batch `[0..=2]` preserved the entire batch on disk (`new_leo = 3`), but truncated `producer_state` to `target_offset` (`1`) instead of `new_leo` (`3`). Retrying the surviving batch appended a duplicate.
   *Fix:* Truncate `producer_state` using the actual post-truncation `new_leo`.

7. **Multi-batch Produce payload idempotent validation across all four append paths (`07a`, `07b`):**
   Direct and group-commit append paths pre-validated every batch in a multi-batch Produce request against un-updated `producer_state`. Valid consecutive batches `[seq=1, seq=2]` for an existing producer were rejected with `OutOfOrderSequenceNumber`, while fresh-producer intra-request duplicates `[seq=0, seq=0]` bypassed validation and were silently duplicated.
   *Fix:* Track per-producer in-flight `(epoch, expected_next_seq)` across batches in a request and across pipelined group-commit items, rejecting mixed duplicate/fresh payloads atomically before writing any bytes.

8. **Legacy `producer-state.json` tail replay & durability ordering gaps (`09`):**
   Legacy snapshots without `snapshot_offset` skipped tail replay on open, dropping unsnapshotted idempotent batches on crash. In addition, `producer_state::persist` lacked `sync_data()` and `sync_dir()`; `cleaner.rs` renamed the compacted `.log` before removing the old `.recovery` checkpoint; and `Segment::append`/`truncate_to`/rolls lacked rollback on append I/O error and directory fsyncs.
   *Fix:* Fall back to `max_recorded_offset()` for legacy tail replay; switch snapshot persistence to `write_all` + `sync_data` + `rename` + `sync_dir`; unlink stale `.recovery` and `sync_dir` before swapping compacted `.log`/indexes; roll back partial append mutations on error and fsync truncations and segment creation/rolls.

### Storage Verification Outcome (`jocko#206`)

- **19/19** frozen shrunk cassettes (`*.shrunk.json`) and **19/19** exported Schema 1 cassettes (`*.schema1.json`) flipped `confirmed` (exit `1`) -> `refuted` (exit `0`) under `deeprel replay`.
- **27/27** full campaigns (`22` storage + `5` live `jocko broker`) passed `refuted` (exit `0`).
- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` (**74/74 passed**, including 13 new deterministic storage regression tests) all passed cleanly.

---

## 3. Campaign 2: Raft Consensus, Leader Fencing & Coordinator Recovery (`jocko#207`)

### Multi-Broker Fault Proxy & Harness Architecture

Distributed consensus and replication failures require simultaneous control over multiple real broker processes and network links. Campaign 2 ran compiled 3-broker `jocko` clusters behind a Rust L4 TCP fault proxy supporting symmetric node isolation, asymmetric inter-broker Kafka/Raft packet drops, immediate active-socket severing, and `SIGKILL`/restart, bridged into `deeprel`'s `http` adapter (`/step` control plane) + `observe_cmd` + `custom_assertions`.

Across **8 multi-broker campaigns** on baseline `9187d7e6`:

- **7 campaigns confirmed 13 real distributed-systems bugs**, delta-shrunk via `deeprel shrink --export-schema1` into **13 minimal cassettes** (`13/13` `confirmed`, exit `1`).
- **1 campaign (`c8-raft-snapshot-purge`):** isolating a follower across >520 Raft writes (forcing snapshot + log purge), `SIGKILL`-ing the leader, and healing the follower passed both baseline and post-fix.

### Confirmed Consensus, Replication & Coordinator Failure Modes

| Family | Confirmed Bugs & Shrunk Cassettes | Baseline Failure Mode | Hardened Fix (`jocko#207`) |
|---|---|---|---|
| **1. Raft Storage Durability** | `01-torn-raft-log`, `01b-torn-raft-state-machine` | `FileLogStore::open` and `MetadataStateMachine::open` called `serde_json::from_slice(...).unwrap_or_default()`, silently wiping vote/log/state on torn JSON (triggering OpenRaft panic `vote <T1-N1:Q> must be greater than last_log_id` or double-vote); `.tmp` renames lacked `sync_all()` on file and parent dir. | `atomic_write_fsync()` (write + `sync_all` + rename + dir `sync_all`), stale `.json.tmp` cleanup on open, and fail-closed `io::ErrorKind::InvalidData` on corrupt Raft files. |
| **2. Partitioned Coordinator Fencing** | `02-stale-coordinator-fencing`, `02b-stale-coordinator-write` | Cached `metrics.current_leader` served stale `OffsetFetch`/`DescribeGroups`/`DescribeTransactions` indefinitely while isolated; coordinator write helpers swallowed Raft errors with `let _ = self.raft.apply(...).await`, returning `error_code = 0` on a deposed leader. | Added quorum lease (`has_quorum_lease()` bounded by `election_timeout_min = 400ms`), `ensure_linearizable(ReadPolicy::ReadIndex)`, linearizable hydration barrier on term change, and leader-local `apply_as_leader()` (rejecting `ForwardToLeader` so deposed coordinators cannot forward stale snapshots to a new leader). |
| **3. Partition Leader Write Fencing** | `03-stale-partition-leader-produce` | Isolated partition leaders checked only cached `pmeta.leader == my_id` and accepted split-brain `acks=1` writes after failover. | Controller-backed broker write lease strictly bounded by the broker's own controller-committed `last_heartbeat_ms`, refreshed only after local Raft state machine application, immediately revoked on `MarkBrokerDown`, with quorum-confirmed renewal via `ensure_broker_lease()`. |
| **4. `acks=-1` Safety & Single-ISR HW** | `04-acks-all-deposed-false-ack` | Deposed leaders returned false `error_code = 0` for lost records when an epoch-1 overwrite advanced `HW` at the same offset; single-ISR promoted leaders left `HW < LEO`, hiding committed records. | Unified `wait_for_acks_all()` checking leadership, `leader_epoch`, broker lease, and `isr_len < min_isr` before `high_watermark >= target_leo`, waking waiters on demotion/ISR shrink, tracking KIP-497 maximal ISR (`pending_isr_additions`), and advancing single-ISR HW safely on promotion. |
| **5. Divergent Follower Truncation** | `05-divergent-follower-truncation` | `run_follower_fetcher` sent the *new* `leader_epoch` instead of the follower's own recorded epoch in `OffsetForLeaderEpoch`, and skipped truncation after a single transient RPC error — rejoining ISR with divergent uncommitted records and serving them after re-election. | Moved `OffsetForLeaderEpoch` inside the retry loop guarded by `epoch_synced`, queried the follower's own last recorded epoch, walked down multi-epoch divergences iteratively until follower and leader share an exact epoch boundary, and retried on RPC or `truncate_to` errors. |
| **6. Idle-Partition ISR & Monotonic Epochs** | `06-dead-follower-idle-isr` | Dead followers stayed in `isr` indefinitely on idle partitions (`log_end_offset >= leo` exemption), `leader = dead_broker` remained set when no eligible leader existed, and `UpdatePartitionState` accepted lower `leader_epoch` values. | Removed dead followers from ISR into `offline_replicas` even on idle partitions, enforced monotonic `leader_epoch` (`StaleEpoch`), preserved last-known ISR when setting `leader = -1` for automatic recovery, serialized updates under `partition_update_lock`, and added a controller-takeover grace window. |
| **7. Transaction 2PC & Stale Markers** | `07-txn-unreachable-markers-complete`, `08-txn-prepare-crash-retry`, `09-txn-stale-write-markers` | Failed `WriteTxnMarkers` or `CommitOffsets` still marked transactions complete (permanently pinning `READ_COMMITTED` LSO); `EndTxn` retries during `PrepareCommit`/`PrepareAbort` returned fatal `InvalidTxnState` (48) instead of retriable `ConcurrentTransactions` (51); hardcoded `coordinator_epoch = 1` accepted unfenced zombie markers. | Kept incomplete transactions in `PrepareCommit`/`PrepareAbort` for background retry, persisted `PrepareAbort` before fenced `InitProducerId` abort markers, returned `ConcurrentTransactions` (51) during `Prepare*`, tracked monotonic Raft-term `coordinator_epoch`, and enforced `TransactionCoordinatorFenced` (52) across local and remote marker paths. |
| **8. Classic `SyncGroup` & KIP-848 Commits** | `10-classic-empty-sync-failover`, `11-kip848-fenced-offset-commit` | Empty leader `SyncGroup` assignments skipped Raft persistence (regressing groups to `CompletingRebalance` on failover); KIP-848 `OffsetCommit` skipped member/epoch/static-instance checks, accepting commits from unknown zombie members. | Persisted leader `SyncGroup` transitions via `SyncGroupOutcome::state_changed` and KIP-848 `owned_partitions`; implemented `Kip848Coordinator::validate_offset_commit` fencing with `UnknownMemberId` (25), `StaleMemberEpoch`, and `FencedInstanceId`. |

### Multi-Round Review Hardening & Verification Outcome (`jocko#207`)

Iterative adversarial review on `jocko#207` caught and closed additional subtle consensus races before merge — notably ensuring broker write leases cannot be extended by unrelated Raft entries or before local follower state machine catch-up, enforcing leader-local non-forwarding writes (`apply_as_leader`), enforcing `min.insync.replicas` during mid-`Produce` ISR shrinks, preserving offline RF=1 ISR for automatic re-election, and tracking in-flight KIP-497 ISR expansions.

Final exact-head verification on `jocko#207`:

- **13/13** shrunk cassettes flipped `confirmed` (exit `1`) -> `refuted` (exit `0`) under `deeprel replay`.
- **8/8** multi-broker Stage 2 fault campaigns passed with zero violations.
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace -- --test-threads=4` (**93/93 passed**, adding 19 new deterministic unit and multi-broker tests), and all **3/3** GitHub Actions workflows (`build-and-test`, `kafka-cli-compat`, `Storage crate on Windows`) passed cleanly.

---

## 4. Shrunk Cassette Patterns

Delta shrinking (`deeprel shrink --export-schema1`) consistently reduced multi-step exploratory fault scenarios to compact, deterministic **fault-cassette Schema 1** artifacts (`{"schema": 1, "steps": [...]}`).

### Storage: Torn Closed-Segment `.timeindex` (`9 -> 5` steps, native `fault:truncate`)

```json
{
  "schema": 1,
  "steps": [
    { "op": "append", "key": "t", "value": "count=5;pad=60;ts=1000;track_ts=1" },
    { "op": "force_roll" },
    { "op": "fault", "kind": "truncate", "path": "part/00000000000000000000.timeindex", "bytes": 7 },
    { "op": "reopen_verify", "value": "each_offset=1;append_after=0" },
    { "op": "check_index_rebuilt", "key": "00000000000000000000", "value": "min_idx=40;min_tidx=60" }
  ]
}
```

### Storage: Zero-Byte `.log` with Stale `.index` (`5 -> 4` steps, native `fault:truncate`)

```json
{
  "schema": 1,
  "steps": [
    { "op": "append", "key": "old", "value": "count=5;pad=100;flush=1;track=0" },
    { "op": "fault", "kind": "truncate", "path": "part/00000000000000000000.log" },
    { "op": "append_exact_sizes_after_zero" },
    { "op": "reopen_verify", "value": "each_offset=1" }
  ]
}
```

### Consensus: Isolated Partition Leader Split-Brain Write (`7 -> 4` steps, 1-minimal)

```json
{
  "schema": 1,
  "steps": [
    { "op": "start_cluster", "value": "3" },
    { "op": "create_topic", "key": "fence-p", "value": "1:3" },
    { "op": "isolate_part_leader", "key": "fence-p" },
    { "op": "probe_stale_leader_produce", "key": "fence-p" }
  ]
}
```

### Selected Shrink Ratios Across Both Campaigns

| Cassette | Area | Steps (Before -> After) | Baseline (`9187d7e6`) | Post-Fix |
|---|---|---:|---|---|
| `02c-corrupt-index-closed-no-checkpoint` | Storage | `7 -> 4` | `confirmed` (exit `1`) | `refuted` (exit `0`) |
| `03-zero-byte-log-stale-index` | Storage | `5 -> 4` | `confirmed` (exit `1`) | `refuted` (exit `0`) |
| `10-closed-segment-base-offset-overlap-successor` | Storage | `7 -> 3` | `confirmed` (exit `1`) | `refuted` (exit `0`) |
| `12d-torn-index-and-timeindex-closed` | Storage | `9 -> 5` | `confirmed` (exit `1`) | `refuted` (exit `0`) |
| `14c-broker-delete-records-restart-resurrection` | Live broker | `2 -> 2` | `confirmed` (exit `1`) | `refuted` (exit `0`) |
| `01-torn-raft-log` | Consensus | `6 -> 3` (1-min) | `confirmed` (exit `1`) | `refuted` (exit `0`) |
| `01b-torn-raft-state-machine` | Consensus | `6 -> 2` (1-min) | `confirmed` (exit `1`) | `refuted` (exit `0`) |
| `03-stale-partition-leader-produce` | Consensus | `7 -> 4` (1-min) | `confirmed` (exit `1`) | `refuted` (exit `0`) |
| `04-acks-all-deposed-false-ack` | Consensus | `8 -> 5` | `confirmed` (exit `1`) | `refuted` (exit `0`) |
| `05-divergent-follower-truncation` | Consensus | `10 -> 7` | `confirmed` (exit `1`) | `refuted` (exit `0`) |
| `07-txn-unreachable-markers-complete` | Consensus | `6 -> 3` (1-min) | `confirmed` (exit `1`) | `refuted` (exit `0`) |
| `10-classic-empty-sync-failover` | Consensus | `6 -> 2` (1-min) | `confirmed` (exit `1`) | `refuted` (exit `0`) |
| `11-kip848-fenced-offset-commit` | Consensus | `6 -> 2` (1-min) | `confirmed` (exit `1`) | `refuted` (exit `0`) |

---

## 5. Lessons Learned & Concrete `deeprel` Improvements Surfaced

Running `deeprel` against a real Rust distributed system directly revealed eight actionable gaps in `deeprel` itself:

1. **Oracle `RequireFaultTriggered` precedence during `shrink` (High):** In `internal/oracle/oracle.go`, `len(violations) > 0` returned `StatusConfirmed` *before* checking `c.Oracle.RequireFaultTriggered`. On 6 storage/broker cassettes, `deeprel shrink` deleted both setup and `fault` steps, reducing the cassette to a vacuous 1-step check that failed trivially on an empty directory with zero faults triggered. Enforcing `RequireFaultTriggered` before `StatusConfirmed` — and writing step probes that verify preconditions (such as confirming a new leader was elected before probing the deposed leader) — is essential for truthful delta shrinking.
2. **Polyglot Stage 1 blindness to Rust (`.rs`) and `target/` (High):** Adding `.rs` file classification (for both static detectors and CLI/HTTP scanner summaries), skipping Cargo `target/` directories, and auto-detecting `Cargo.toml` in `init-target` (with `CARGO_HOME`/`RUSTUP_HOME`/`CARGO_TARGET_DIR` preserved in `scrubbedBuildEnv`) eliminates the onboarding cliff for Rust repositories.
3. **Cross-language crash/usage classification vs. post-fault recovery panics (High):** `detectCrashSignature` checked `"panic:"` (Go) but missed Rust's `"panicked at"`, allowing harness panics after a fault to be misclassified as `confirmed` (exit `1`). Conversely, when a real *target* broker panicked *after* a `truncate` fault (OpenRaft's `vote <= last_log_id` panic), treating all crash signatures identically as `error` (exit `2`) blocked `deeprel shrink` from minimizing a real crash-on-recovery bug. Distinguishing pre-fault/harness crashes (`error`, exit `2`) from post-fault target recovery panics (`confirmed`, exit `1`) — and recognizing `clap`/POSIX usage errors alongside Go `flag` errors — resolves both directions.
4. **Binary fault-injection primitives & validators (Medium):** `fault:partial_write` only supported UTF-8 string appends or truncation, and `state_files` validated only `json`, `jsonl`, `non_empty`, and `exists`. Binary storage engines (Kafka WALs, Raft logs, LSM/SQLite files) benefit from native `fault:overwrite` (`path`, `offset`, `hex`/`base64`) and `fault:bitflip` primitives so binary corruption tests can keep `require_fault_triggered: true` natively.
5. **Multi-node cluster & L4 TCP fault primitives (Medium):** Testing consensus fencing, asymmetric partitions, and follower truncation required an external multi-node harness and L4 TCP fault proxy bridged over HTTP. Supporting a generic TCP/daemon or cluster adapter (plus reporting proxy-injected faults into `observation.facts.faults_triggered`) removes custom bridge boilerplate.
6. **Separate filesystem vs. HTTP URL path validation (Low-Medium):** `schema.ValidateCassette` applied filesystem `ValidateRelativePath` to `step.Path` even on HTTP steps, rejecting leading `/` URL paths like `"/healthz"`. Separating `url_path` from filesystem `path` avoids awkward workarounds.
7. **Non-Go regression test emission (Low-Medium):** `--emit-test` currently emits only Go `_test.go` files; pluggable emitters (starting with Rust `#[test]`/`#[tokio::test]`) would close the loop for non-Go targets.
8. **Deterministic replay turns flaky distributed failures into permanent invariants:** Even with manual Rust harness glue where `deeprel` had gaps, freezing all 32 failing fault schedules into Schema 1 cassettes and requiring every cassette to flip `confirmed` -> `refuted` alongside 32 native Rust regression tests gave exact, repeatable proof for every fix across both PRs.

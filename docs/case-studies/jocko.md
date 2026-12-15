# Case Study: Auditing and Hardening `jocko` (Rust Distributed Kafka / Raft Broker)

This case study documents a two-round `deeprel` reliability and chaos audit of [`travisjeffery/jocko`](https://github.com/travisjeffery/jocko), a distributed Kafka-protocol message broker written in Rust (6 Cargo workspace crates) backed by custom segmented write-ahead log (WAL) storage and OpenRaft consensus.

Across **Round 1** (starting from baseline `9187d7e60b3e`, audited with `deeprel` at `cc669842afbb`) and **Round 2 / Phase 4** (re-auditing post-fix `17ed9c817df3` with `deeprel` at `462d56be3935` after shipping native Rust/Cargo support, binary disk faults, and the multi-node `cluster` L4 TCP chaos proxy), deterministic Stage 2 fault injection uncovered **32 confirmed reliability bugs** backed by **44 shrunk `fault-cassette` Schema 1 artifacts**:

| Campaign | Baseline & Tooling | Scope | Status / PR | Confirmed Bugs | Shrunk Schema 1 Cassettes | Verification Outcome |
|---|---|---|---|---:|---:|---|
| **1. Storage & Durability** (Round 1) | `9187d7e60b3e` · `deeprel` `cc669842` | WAL segments, `.index`/`.timeindex`, checkpoints, `DeleteRecords`, truncation, compaction, group-commit idempotency (`crates/jocko-storage`) | Merged [jocko#206](https://github.com/travisjeffery/jocko/pull/206) (`f11e62c9eb29`) | 8 root causes | 19 | 19/19 `confirmed` -> `refuted` (13 new Rust tests, 74/74 workspace pass) |
| **2. Consensus, Fencing & Coordinators** (Round 1) | `9187d7e60b3e` · `deeprel` `cc669842` | Raft persistence, quorum leases, leader fencing, `acks=-1`, follower truncation, ISR convergence, 2PC transactions, classic & KIP-848 groups (`jocko-raft`, `jocko-coordinator`, `jocko-broker`) | Merged [jocko#207](https://github.com/travisjeffery/jocko/pull/207) (`17ed9c817df3`) | 13 bugs (8 families) | 13 | 13/13 `confirmed` -> `refuted` (19 new Rust tests, 93/93 workspace pass) |
| **3. Chaos & Disk-Fault Discovery** (Phase 4) | `17ed9c817df3` · `deeprel` `462d56be` | Post-`#206`/`#207` audit exercising PR #5 (`rust-test`, binary `bitflip`/`overwrite`, Rust `--emit-test`) and PR #6 (3-broker `cluster` + L4 TCP chaos proxy) | Discovery & deterministic proof | **11 new bugs** (5 P0, 6 P1) | **12** (1-minimal) | **36/36** consecutive `deeprel replay` runs `confirmed` (exit `1`) |
| **Total** | Full storage + consensus + broker stack | Rounds 1 & 2 | 2 merged PRs + Phase 4 discovery | **32 confirmed bugs** (21 fixed + 11 new) | **44 shrunk cassettes** | 32/32 Round 1 refuted; 36/36 Phase 4 replays confirmed |

---

## 1. Stage 1 Discovery: Closing the Rust Blind Spot (Round 1 -> Phase 4)

### Round 1 Baseline (`deeprel` at `cc669842afbb`)

The audit began by running Stage 1 (`deeprel scan` and `deeprel init-target`) directly against `jocko` at `9187d7e60b3e`. That first step immediately exposed four gaps in `deeprel` itself:

| Command (`cc669842afbb`) | `files_scanned` | `rust_files_scanned` | `config_files_scanned` | `candidates` |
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

1. **Zero `.rs` file coverage — even for external CLI/HTTP scanners:** `classifyFile()` in `internal/scan/static.go` recognized `.go`, `.js`/`.mjs`, `.ts`, systemd units, and config files (`.toml`, `.yaml`, `.yml`, `.json`, `.conf`, `.ini`), silently discarding all **43 `.rs` files** at `9187d7e60b3e` across `jocko-storage` (9), `jocko-raft` (5), `jocko-coordinator` (4), `jocko-broker` (18), `jocko-security` (5), and `jocko` (2). Because `scanStatic()` built `FileSummary` inputs only from classified files, external CLI/LLM scanners received only config files and zero Rust code.
2. **`target/` build directory not skipped:** `shouldSkipDir()` excluded `.git`, `vendor`, `node_modules`, `dist`, and `build`, but not Cargo's `target/`. Running `cargo build` immediately polluted subsequent scans (`files_scanned` rose from 24 to 25 as `deeprel` ingested `target/.rustc_info.json`).
3. **Narrow config heuristics:** `config.example.toml` was scanned (with settings such as `data_dir = "/tmp/jocko"`, `retention_bytes = -1`, `min_insync_replicas = 1`, and `flush_interval_ms = 0`) yet emitted zero findings because the static config analyzer matched only a small set of hardcoded keys.
4. **No Cargo auto-detection in `init-target`:** `deeprel init-target --repo . --kind auto` exited `2` (`could not auto-detect runnable target`) because repository inspection checked only `go.mod`/`.go` layouts and executable scripts.

In Round 1, Stage 2 hypotheses were therefore derived directly from source-level reliability audits of the storage engine, Raft layer, replication loop, and coordinators, then verified, shrunk, and replayed through `deeprel` against compiled `jocko` binaries and custom Rust drivers.

### Phase 4 Follow-Up (`deeprel` at `462d56be3935`, after PR #5 & PR #6)

Re-running Stage 1 on `jocko` at `17ed9c817df3` after landing PR #5 (`402d7db`) directly validated the Rust/Cargo improvements:

| Command (`462d56be3935`) | `files_scanned` | `rust_files_scanned` | `config_files_scanned` | `candidates` |
|---|---:|---:|---:|---:|
| `deeprel scan --target . --provider none --json` | **63** (zero truncation, `max_files=4096`) | **39** (5 `tests/*.rs` skipped, `target/` skipped) | 24 | **10** |

- **`init-target` & `rust-test` worked out of the box:** `deeprel init-target --kind auto` natively detected the Cargo workspace and binary target (`cargo-bin`), `adapter: "rust-test"` compiled/cached `cargo test --offline --no-run --message-format=json` and replayed individual Rust test reproducers in `~26–65ms`, and `--emit-test --test-lang rust` / `rust-tokio` emitted standalone Rust regression tests cleanly.
- **Stage 1 candidate triage (10 static candidates, all `partial-write-io-timeout`):**
  - **4 false positives on length-checked fixed byte-slice conversions:** `parse_batch_v2_header_only`, `patch_batch_v2`, and `build_control_batch` in `crates/jocko-storage/src/batch.rs`, plus `Segment::locate_read_slice` in `crates/jocko-storage/src/segment.rs` (`buf[..].try_into().unwrap()` after explicit length guards).
  - **2 false positives on infallible HMAC initialization:** `hmac_sha256` and `hmac_sha512` in `crates/jocko-security/src/sasl.rs` (`Hmac::new_from_slice(key).expect(...)`, infallible for any key length).
  - **4 low-risk `set_len()` sync observations:** `OffsetIndex::rewrite` and `TimeIndex::rewrite` in `crates/jocko-storage/src/index.rs` (normal callers flush afterward and indexes rebuild from `.log` on restart) and error-rollback paths in `Segment::append` / `Segment::append_vectored`.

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

Distributed consensus and replication failures require simultaneous control over multiple real broker processes and network links. Campaign 2 ran compiled 3-broker `jocko` clusters behind a custom Rust L4 TCP fault proxy supporting symmetric node isolation, asymmetric inter-broker Kafka/Raft packet drops, immediate active-socket severing, and `SIGKILL`/restart, bridged into `deeprel`'s `http` adapter (`/step` control plane) + `observe_cmd` + `custom_assertions`.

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

## 4. Campaign 3 (Phase 4): Multi-Node L4 TCP Chaos & Binary Disk-Fault Audit (Post-`#206`/`#207`)

After shipping PR #5 (`402d7db` — Rust/Cargo analyzer, `rust-test` adapter, binary `bitflip`/`overwrite` faults, Rust `--emit-test`) and PR #6 (`462d56be3935` — built-in multi-node `cluster` adapter + loopback L4 TCP chaos proxy), we re-audited `jocko` on top of merged PRs `#206` and `#207` (`17ed9c817df30004f43e6b7db1da4726dcd3432b`).

Without custom HTTP proxy bridge glue, `deeprel`'s built-in 3-broker `cluster` adapter (`block_pair`, `isolate_node`, `drop_next_conn`, `delay`, `sigkill_node`, `start_node`, `heal_all`), `rust-test` adapter, and binary disk faults (`bitflip`, `overwrite`) exposed **11 brand-new P0/P1 bugs** beyond `#206`/`#207` (**5 P0**, **6 P1**). All 11 bugs were delta-shrunk into **12 verified 1-minimal Schema 1 cassettes** (`one_minimal: true`, including both `bitflip` and `overwrite` variants for `S7`) and confirmed across **3/3 consecutive `deeprel replay` runs** (**36/36 total replays `confirmed`**, exit `1`, with `leaked_processes: 0` and `proxy_leaked_conns: 0`).

### Ranked Confirmed New Bugs (11 Bugs Beyond `#206`/`#207`)

| Rank | ID | Sev | Subsystem | Confirmed Failure Mode | Adapter & Faults | 1-Minimal Shrink | 3x Replay |
|---:|---|---|---|---|---|---:|---|
| 1 | **B1** | **P0** | Storage / Replication | `PartitionLog::open` (`commit_log.rs:239`) initializes `high_watermark = leo` unconditionally on restart, exposing failed `acks=-1` unreplicated tail records | `cluster` + `block_pair`, `sigkill_node`, `start_node` | `7 -> 7` | 3/3 (`exit 1`) |
| 2 | **B2a** | **P0** | Transactions / Replication | `execute_end_txn_plan` (`broker.rs:939, 956-1127`) marks `CompleteCommit`/`CompleteAbort` before control markers replicate to ISR; leader `SIGKILL` permanently freezes LSO and deadlocks `read_committed` | `cluster` + `block_pair`, `sigkill_node` | `7 -> 6` | 3/3 (`exit 1`) |
| 3 | **T3** | **P0** | Transaction Coordinator | `collect_expired_transactions` (`transaction.rs:616-639`) aborts timed-out transactions without bumping `producer_epoch`, leaving timed-out zombie producers unfenced | `cluster` + `delay` (20ms) | `3 -> 3` | 3/3 (`exit 1`) |
| 4 | **S4a** | **P0** | Storage / Transactions | `PartitionLog::truncate_to` + `ProducerStateStore::truncate_to` (`producer_state.rs:427-443`, `commit_log.rs:1587-1622`) drop txn marker state and persist stale `producer-state.json`, leaking uncommitted & aborted data to `read_committed` across restarts | `rust-test` | `2 -> 1` | 3/3 (`exit 1`) |
| 5 | **S3a** | **P0** | Storage / Compaction | `run_log_compaction` (`cleaner.rs:175-295`, `commit_log.rs:25-51`) ignores aborted/uncommitted transaction state and silently deletes committed keys superseded by ABORTED transactional batches | `rust-test` | `2 -> 1` | 3/3 (`exit 1`) |
| 6 | **B2c** | **P1** | Replication / Admin | `replication.rs:521-526` only handles `fetch_offset > hw` on `OFFSET_OUT_OF_RANGE`, permanently livelocking partitioned followers after leader `DeleteRecords`/retention advances `log_start_offset` past follower LEO | `cluster` + `isolate_node`, `heal_all` | `6 -> 6` | 3/3 (`exit 1`) |
| 7 | **A1** | **P1** | Controller / Admin | Unclean `ElectLeaders` (`election_type=1`, `handlers/admin.rs:1042, 1076-1114`) elects an out-of-ISR replica without updating `isr` (or checking `unclean.leader.election.enable`), leaving `leader ∉ isr` | `cluster` + `block_pair`, `sigkill_node` | `7 -> 6` | 3/3 (`exit 1`) |
| 8 | **C2** | **P1** | KIP-848 Consumer Group | `reconcile_for_member` (`kip848.rs:209-248`) removes revoked partitions from `current_assignment` before the member acknowledges revocation, assigning them immediately to a second member (dual ownership) | `cluster` + `drop_next_conn` | `3 -> 3` | 3/3 (`exit 1`) |
| 9 | **S7** | **P1** | Storage / Disk Recovery | Binary `bitflip` or `overwrite` on a closed `.log` segment causes `Segment::open` (`segment.rs:306-419, 464-566`) to silently truncate committed data (creating an offset hole) while `PartitionLog::open` (`commit_log.rs:166-193`) trusts stale `producer-state.json` and returns a false idempotent ACK on retry | `cli` + `bitflip` & `overwrite` | `4 -> 3` (×2) | 3/3 + 3/3 (`exit 1`) |
| 10 | **S4b** | **P1** | Storage / Producer State | `ProducerStateStore::truncate_to` (`producer_state.rs:427-443`) leaves `producer_epoch` stuck high (false `InvalidProducerEpoch`) and empties `recent_batches` when >= 5 trailing batches are truncated (bypassing dedup and appending duplicates) | `rust-test` | `2 -> 1` | 3/3 (`exit 1`) |
| 11 | **S3c** | **P1** | Storage / Retention | `run_delete_retention` / `ProducerStateStore::prune_below` (`producer_state.rs:446-449`, `cleaner.rs:107-168`) fail to clear open transactions below `log_start_offset`, leaving `last_stable_offset < log_start_offset` and permanently deadlocking `read_committed` reads | `rust-test` | `2 -> 1` | 3/3 (`exit 1`) |

### Detailed Highlights (5 P0 Bugs)

1. **`B1` — Restart resets `high_watermark = leo`, exposing failed `acks=-1` records:** `PartitionLog::open` (`crates/jocko-storage/src/commit_log.rs:239`) initializes `high_watermark: leo` unconditionally without consulting a persisted replication offset checkpoint, and `broker.rs:301, 404-410` never caps `high_watermark` when `isr.len() > 1`. On a real 3-broker cluster (`RF=3`, `min.insync.replicas=2`), severing replication sockets via `block_pair node2->node1` caused `Produce(acks=-1)` to fail with `error_code=7` (`RequestTimedOut`, `hw_before_restart=1`); after `sigkill_node("node1")` + `start_node("node1")`, `hw_after_restart` jumped to `2` and `Fetch` returned the failed unreplicated record at offset `1`.
2. **`B2a` — Unreplicated transaction markers permanently freeze LSO on failover:** `append_txn_marker_local` (`crates/jocko-broker/src/broker.rs:939`) and `handle_write_txn_markers` (`crates/jocko-broker/src/handlers/transactions.rs:515`) append COMMIT/ABORT control batches locally and return `Ok(0)` without waiting for `wait_for_acks_all` ISR replication, after which `execute_end_txn_plan` (`broker.rs:956-1127`) persists `CompleteCommit`/`CompleteAbort`. After `block_pair node2->node1` + `EndTxn(committed=true)` (`error_code=0`) + `sigkill_node("node1")`, the newly elected leader accepted new non-transactional committed writes (`rc_hw=2`), yet `Fetch(READ_COMMITTED)` remained permanently stuck at `rc_lso=0` returning `0` records while `DescribeTransactions` reported `CompleteCommit`.
3. **`T3` — Timed-out transaction abort never bumps `producer_epoch`:** `collect_expired_transactions` (`crates/jocko-coordinator/src/transaction.rs:616-639`) transitions expired `Ongoing` transactions to `PrepareAbort` using the existing `txn.producer_epoch` (and `fenced_abort_plan` in `transaction.rs:296-318` / `handlers/transactions.rs:105-145` similarly writes ABORT markers at the old epoch before bumping). Under a 20ms L4 TCP `delay` on `node2->node1`, after expiration completed (`CompleteAbort`, `producer_epoch=0`), the timed-out zombie producer issued `Produce(epoch=0, seq=1)`, `AddPartitionsToTxn(epoch=0)`, and `EndTxn(epoch=0, committed=true)` — all three succeeded with `error_code=0`.
4. **`S4a` — Truncating a control marker corrupts persisted `producer-state.json`:** `ProducerStateStore::truncate_to` (`crates/jocko-storage/src/producer_state.rs:427-443`) drops `aborted_transactions` at `>= target_offset` without restoring `current_txn_start_offset` for surviving data batches, and `PartitionLog::truncate_to` (`commit_log.rs:1587-1622`) immediately writes `snapshot_offset = new_leo` to `producer-state.json` so restarts skip log replay. Truncating offset `1` jumped `last_stable_offset()` to `1` (leaking uncommitted data), and appending the real ABORT marker afterward recorded `0` aborted transactions — permanently leaking the aborted record to `read_committed` even across reopen.
5. **`S3a` — Log compaction deletes committed keys superseded by ABORTED transactions:** `run_log_compaction` (`crates/jocko-storage/src/cleaner.rs:175-295`) receives only `segments: &mut [Segment]` with no `ProducerStateStore` / `aborted_transactions` / `last_stable_offset` context. Scanning an ABORTED transactional batch for key `acct-1` at offset `2` superseded and permanently deleted the committed record at offset `0` during `run_maintenance()`, leaving `read_committed` consumers seeing the key as completely vanished.

### Investigated, Ruled-Out & Unconfirmed Candidates (Kept Strictly Separate)

- **`R1` (`MetadataStateMachine::current_snapshot` in-memory only, `crates/jocko-raft/src/storage.rs:210, 394-410`) — Empirically refuted (`exit 0`):** Isolating `node3`, pushing 531 Raft metadata writes past `SnapshotPolicy::LogsSinceLast(500)` (purging `node1/data/raft/log.json` to 444 entries), `sigkill_node` + restarting both `node1` and `node2`, and running `heal_all` still converged (`node3_caught_up = true`) because OpenRaft 0.10 invokes `state_machine.build_snapshot()` on demand when `get_current_snapshot()` returns `Ok(None)`.
- **`R4` (Concurrent `JoinCluster` read-modify-write, `crates/jocko-raft/src/network.rs:180-216`) — Not reproduced (`0/8` trials):** OpenRaft's overlapping-membership guard rejected concurrent `change_membership` calls and `join_peers` retried to 3/3 voters every time; excluded from confirmed bugs.
- **`M1` (`try_handle_produce_group_mut` `maximal_isr_len`, `crates/jocko-broker/src/handlers/messaging.rs:1770, 1875`) — Code observation only:** Narrow sub-millisecond KIP-497 expansion window with no external reproduction; excluded from confirmed bugs.
- **Prior `#206`/`#207` fixes verified intact:** Raft atomic fsync persistence / fail-closed JSON decode, broker write-lease fencing, and multi-epoch follower truncation remained unbroken on `17ed9c817df3`.

---

## 5. Shrunk Cassette Patterns (Round 1 & Phase 4)

Delta shrinking (`deeprel shrink --export-schema1`) consistently reduced multi-step exploratory fault scenarios to compact, deterministic **fault-cassette Schema 1** artifacts (`{"schema": 1, "steps": [...]}`).

### Round 1 — Storage: Torn Closed-Segment `.timeindex` (`9 -> 5` steps, native `fault:truncate`)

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

### Round 1 — Consensus: Isolated Partition Leader Split-Brain Write (`7 -> 4` steps, 1-minimal)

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

### Phase 4 — Cluster L4 TCP Chaos: `B1` Restart Exposes Uncommitted `acks=-1` Write (`7 -> 7`, 1-minimal)

```json
{
  "schema": 1,
  "steps": [
    { "op": "start_cluster" },
    { "op": "b1_setup" },
    { "op": "block_pair", "key": "node2", "value": "node1" },
    { "op": "b1_produce_uncommitted" },
    { "op": "sigkill_node", "key": "node1" },
    { "op": "start_node", "key": "node1" },
    { "op": "b1_verify_after_restart" }
  ]
}
```

### Phase 4 — Binary Disk Faults: `S7` Closed-Segment `bitflip` & `overwrite` (`4 -> 3`, 1-minimal)

```json
{
  "schema": 1,
  "steps": [
    { "op": "seed" },
    { "op": "fault", "kind": "bitflip", "path": "s7-0/00000000000000000001.log", "offset": 90, "mask": "0x01" },
    { "op": "reopen" }
  ]
}
```

```json
{
  "schema": 1,
  "steps": [
    { "op": "seed" },
    { "op": "fault", "kind": "overwrite", "path": "s7-0/00000000000000000001.log", "offset": 80, "hex": "deadbeef" },
    { "op": "reopen" }
  ]
}
```

### Selected Shrink Ratios Across Round 1 & Phase 4

| Cassette | Round / Area | Steps (Before -> After) | Baseline | Verification |
|---|---|---:|---|---|
| `02c-corrupt-index-closed-no-checkpoint` | Round 1 / Storage | `7 -> 4` | `confirmed` (exit `1`) | `refuted` (exit `0`, `#206`) |
| `03-zero-byte-log-stale-index` | Round 1 / Storage | `5 -> 4` | `confirmed` (exit `1`) | `refuted` (exit `0`, `#206`) |
| `10-closed-segment-base-offset-overlap-successor` | Round 1 / Storage | `7 -> 3` | `confirmed` (exit `1`) | `refuted` (exit `0`, `#206`) |
| `12d-torn-index-and-timeindex-closed` | Round 1 / Storage | `9 -> 5` | `confirmed` (exit `1`) | `refuted` (exit `0`, `#206`) |
| `01-torn-raft-log` | Round 1 / Consensus | `6 -> 3` (1-min) | `confirmed` (exit `1`) | `refuted` (exit `0`, `#207`) |
| `03-stale-partition-leader-produce` | Round 1 / Consensus | `7 -> 4` (1-min) | `confirmed` (exit `1`) | `refuted` (exit `0`, `#207`) |
| `05-divergent-follower-truncation` | Round 1 / Consensus | `10 -> 7` | `confirmed` (exit `1`) | `refuted` (exit `0`, `#207`) |
| `07-txn-unreachable-markers-complete` | Round 1 / Consensus | `6 -> 3` (1-min) | `confirmed` (exit `1`) | `refuted` (exit `0`, `#207`) |
| `b1-restart-hw-exposes-uncommitted` | Phase 4 / Cluster L4 (`B1`) | `7 -> 7` (1-min) | `confirmed` (exit `1`) | `3/3` consecutive replays |
| `b2a-end-txn-unreplicated-marker-lso-deadlock` | Phase 4 / Cluster L4 (`B2a`) | `7 -> 6` (1-min) | `confirmed` (exit `1`) | `3/3` consecutive replays |
| `t3-txn-timeout-unfenced-zombie` | Phase 4 / Cluster L4 (`T3`) | `3 -> 3` (1-min) | `confirmed` (exit `1`) | `3/3` consecutive replays |
| `b2c-delete-records-follower-livelock` | Phase 4 / Cluster L4 (`B2c`) | `6 -> 6` (1-min) | `confirmed` (exit `1`) | `3/3` consecutive replays |
| `a1-unclean-elect-leaders-outside-isr` | Phase 4 / Cluster L4 (`A1`) | `7 -> 6` (1-min) | `confirmed` (exit `1`) | `3/3` consecutive replays |
| `c2-kip848-rebalance-dual-ownership` | Phase 4 / Cluster L4 (`C2`) | `3 -> 3` (1-min) | `confirmed` (exit `1`) | `3/3` consecutive replays |
| `s7-closed-segment-bitflip` / `-overwrite` | Phase 4 / Binary Disk (`S7`) | `4 -> 3` (1-min, ×2) | `confirmed` (exit `1`) | `3/3` + `3/3` consecutive replays |
| `s4a` / `s4b` / `s3a` / `s3c` (`rust-test`) | Phase 4 / Storage (`rust-test`) | `2 -> 1` (1-min, ×4) | `confirmed` (exit `1`) | `3/3` each (`12/12` replays) |

---

## 6. Lessons Learned & Concrete `deeprel` Improvements Surfaced

### Round 1 Gaps (Seven Actionable Gaps and One Core Takeaway)

Running Round 1 against a real Rust distributed system directly revealed seven actionable gaps in `deeprel` itself (and one enduring methodological takeaway):

1. **Oracle `RequireFaultTriggered` precedence during `shrink` (High — fixed in PR #5):** In `internal/oracle/oracle.go`, `len(violations) > 0` returned `StatusConfirmed` *before* checking `c.Oracle.RequireFaultTriggered`, allowing `deeprel shrink` to drop fault steps into vacuous 1-step failures on 6 Round-1 cassettes. PR #5 moved `RequireFaultTriggered` enforcement strictly before `StatusConfirmed`.
2. **Polyglot Stage 1 blindness to Rust (`.rs`) and `target/` (High — fixed in PR #5):** Adding `.rs` scanning, skipping Cargo `target/`, and auto-detecting Cargo workspaces/binaries (`rust-test` + `cli`) eliminated the onboarding cliff in Phase 4 (`0 -> 39` `.rs` files scanned).
3. **Cross-language crash/usage classification vs. post-fault recovery panics (High — fixed in PR #5):** In Round 1, `detectCrashSignature` checked Go's `"panic:"` but missed Rust's `"panicked at"` on `cli` drivers, while on the `http` cluster adapter a post-fault OpenRaft recovery panic (`vote <= last_log_id`) tripped the crash detector as `error` (exit `2`), blocking `shrink`. PR #5 separated pre-fault/harness crashes and CLI usage errors (`error`, exit `2`) from post-fault target recovery panics (`confirmed`, exit `1`).
4. **Binary fault-injection primitives (Medium — fixed in PR #5):** Native `fault:overwrite` (`offset`, `hex`/`base64`) and `fault:bitflip` (`offset`, `mask`) directly proved `S7` in Phase 4 with `require_fault_triggered: true`.
5. **Multi-node cluster & L4 TCP fault primitives (Medium — fixed in PR #6):** Built-in `adapter: "cluster"` + loopback L4 `tcpproxy` (`block_pair`, `isolate_node`, `drop_next_conn`, `delay`, `sigkill_node`, `heal_all`) and `observation.facts.faults_triggered` eliminated Round 1's custom HTTP bridge boilerplate and drove 6 live 3-broker chaos proofs in Phase 4.
6. **Separate filesystem vs. HTTP URL path validation (Low-Medium — fixed in PR #5):** HTTP steps now accept leading-`/` paths via `step.path`/`step.url_path` while filesystem fault paths stay strictly relative inside `DEEPREL_STATE_DIR`.
7. **Non-Go regression test emission (Low-Medium — fixed in PR #5):** `--emit-test --test-lang rust|rust-tokio` now emits standalone Rust regression tests cleanly.
8. **Core takeaway — deterministic replay turns flaky distributed failures into permanent invariants:** Freezing every failing schedule into Schema 1 cassettes and requiring Round-1 fixes to flip all 32 cassettes `confirmed` -> `refuted` gave repeatable proof for every fix across `#206` and `#207`, and Phase 4's 12 new 1-minimal cassettes now form the exact same deterministic regression target for the next hardening wave.

### Phase 4 Field Feedback (5 Remaining Harness Improvements)

Exercising PR #5 and PR #6 against live 3-broker `jocko` clusters surfaced five sharper next-wave improvements for `deeprel`:

1. **Single-advertised-address protocols vs. per-pair `tcpproxy` ports:** Distributed systems like Kafka/Jocko, OpenRaft, and etcd gossip a single canonical `advertised_addr` per node rather than a distinct peer address per caller. Supporting an optional per-node `inbound_proxy` mode (or documenting the shared-pair mapping pattern) avoids collapsing caller identity when a third peer connects through the advertised proxy port.
2. **Pinning the original violation rule during `deeprel shrink`:** Under `target_contract`, dropping an earlier setup step in a multi-step `cluster.step_cmd` workflow can flip a semantic violation (`state_corrupted == false`) into a generic post-fault exit failure (`recovery_failed == false`) — still exit `1`, allowing over-shrinking unless the manifest switches to `custom_assertions` pinning the semantic metric. Pinning the initial `Violations[].Rule` set by default would close this cleanly.
3. **Ephemeral port TOCTOU under parallel cluster runs:** `reserveDistinctLoopbackPorts` binds, records ports, and closes listeners before spawning child daemons, which occasionally collided when launching 3 concurrent `deeprel replay` cluster processes on the same host (sequential replays ran 36/36 cleanly).
4. **`init-target` Cargo naming & `rust_analyze.go` static precision:** `init-target --kind auto` derives manifest `name` from `filepath.Base(repoDir)` rather than `[package].name` in `Cargo.toml`, and `rust_analyze.go`'s unchecked `unwrap`/`expect` disk-I/O rule should filter length-checked fixed-size `try_into().unwrap()` slice conversions and infallible HMAC `new_from_slice(...).expect(...)` helpers.
5. **1-based `DEEPREL_NODE_ID` vs. 0-based `DEEPREL_NODE_INDEX`:** Documenting this explicitly in `docs/onboarding.md` prevents off-by-one broker/Raft ID collisions when launching cluster nodes.

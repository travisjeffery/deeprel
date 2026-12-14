---
name: deeprel
description: Run a bounded reliability discovery, deterministic fault verification, shrinking, and hardening campaign using the deeprel CLI and Pi extension. Use when asked to audit reliability hazards, prove crash/retry/corruption bugs with deeprel, shrink fault cassettes, or harden a target in a bounded keep/revert loop.
license: MIT
---

# deeprel Bounded Reliability Campaign

Run a strictly bounded reliability hardening campaign over a repository using the standalone `deeprel` CLI wrapped by the `deeprel` Pi extension.

## Core Invariant

**Models propose; `deeprel`'s deterministic binary oracle decides.**

- Exit `0` (`refuted`): clean run, invariant held.
- Exit `1` (`confirmed`): deterministic oracle proved a concrete invariant violation.
- Exit `2` (`error`): usage/input/sandbox error, pre-oracle crash, panic, traceback, timeout, or malformed observation. **Never** treat exit `2` as `confirmed`.
- Exit `3` (`inconclusive`): clean run, but fault or invariant was not exercised. **Never** treat exit `3` as `confirmed` or `refuted`.

## Non-Negotiable Guardrails

1. **Explicit bounded budget:** Always set an explicit `max_iterations` and `step_timeout_seconds` in `deeprel_campaign_init`. Stop immediately when all proved findings are fixed or when the budget is exhausted — never attempt to reset your own budget.
2. **Clean git baseline:** Prefer starting on a clean git branch so failed fix iterations revert cleanly without risking unrelated edits. Only pass `allow_dirty: true` for read-only discovery/verify/shrink runs.
3. **Frozen oracle and cassette immutability:** Never modify, weaken, delete, or overwrite frozen cassettes, target manifests (`deeprel-target.json`), oracle assertions, or `.deeprel-pi/` ledger files. Fix the target's production code instead.
4. **Full regression gate:** Never decide keep vs revert manually. Always call `deeprel_evaluate_fix`, which verifies all frozen SHA-256 digests, runs the configured `test_cmd`, and replays **every** proved campaign cassette (both open and previously fixed).

## Campaign Workflow

### 1. Initialize the Bounded Campaign

Confirm the target repository, clean git status, test command (if any), and explicit iteration budget, then call `deeprel_campaign_init`:

- `name`: concise campaign title (e.g. `"Harden ledger retry & crash recovery"`)
- `target`: target directory, binary, or existing `deeprel-target.json` manifest
- `max_iterations`: bounded integer (start with `5`–`8`)
- `step_timeout_seconds`: bounded per-step timeout (e.g. `60`–`120`)
- `test_cmd`: optional argv array (no shell), e.g. `["go", "test", "-race", "./..."]`

### 2. Discover Hazards and Onboard Stage 2 Target

- Call `deeprel_scan` to map static polyglot hazards across the six failure classes (`crash-after-side-effect`, `non-idempotent-retry`, `lease-fence-regression`, `stale-restore-reopen`, `partial-write-io-timeout`, `state-machine-race`).
- If the repository does not yet have a Stage 2 target harness or `deeprel-target.json` manifest, call `deeprel_init_target` (`kind: "auto" | "cli" | "http" | "go-test"`, plus `--state-files` / `--lock-path` / `--socket-path` / `--health-url` as appropriate). The scaffolded manifest and starter cassettes are automatically SHA-256 pinned.

### 3. Prove Failures Deterministically (`deeprel_verify`)

- Call `deeprel_verify` on starter cassettes or candidate schedules from `deeprel_scan`.
- Focus hardening only on findings that return `confirmed` (exit `1`) with concrete oracle violations.
- Treat `refuted` (exit `0`) as negative-control passes, and investigate `inconclusive` (exit `3`) or `error` (exit `2`) before proceeding.

### 4. Minimize Reproducers (`deeprel_shrink`)

- For every confirmed finding, call `deeprel_shrink` (`export_schema1: true`) before editing code.
- Shrinking produces a 1-minimal Cassette v1 and `fault-cassette` Schema 1 JSON artifact and pins both by SHA-256 while checking that the oracle invariant does not drift.

### 5. Bounded Hardening Loop (`edit` -> `deeprel_evaluate_fix`)

Repeat while open confirmed findings remain AND `iterationsUsed < max_iterations`:

1. Read the shrunk cassette, violation details, and target source code to understand the root cause (for example: missing idempotency ledger, non-atomic write without temp-file + `fsync` + `rename`, missing receipt reconciliation, stale lock/socket handling, or generation fence regression).
2. Make a minimal, targeted edit to the target source code only.
3. Call `deeprel_evaluate_fix` with a clear `description` of the fix:
   - If all frozen SHA-256 checks, `test_cmd`, and **all** proved cassettes return `refuted` (exit `0`), the gate keeps (and auto-commits on clean git repos) the fix.
   - If any check fails, the gate automatically reverts working-tree edits while keeping frozen cassettes and `.deeprel-pi/` intact. Analyze the failure evidence before trying a structurally different fix.
4. Never thrash on the same failed approach across multiple iterations.

### 6. Emit Regression Tests and Final Report

- Once findings are fixed, optionally call `deeprel_replay` with `emit_test` to generate a standalone Go regression test from the shrunk cassette.
- Call `deeprel_report` to generate the aggregated Stage 1/2/3 JSON report and inspect the final campaign ledger.
- Report clearly: proved findings, shrunk cassettes (step counts), kept commits, reverted attempts, any unresolved findings if budget was reached, and verification evidence.

## Operator Controls

- `/deeprel status` — show compact campaign status
- `/deeprel toggle` or `ctrl+alt+r` — expand or collapse inline widget above editor
- `/deeprel dashboard` or `ctrl+shift+alt+r` — fullscreen scrollable campaign dashboard
- `/deeprel stop` — stop the active campaign cleanly
- `/deeprel reset` — archive `.deeprel-pi/campaign.jsonl` and reset to idle (human-confirmed)

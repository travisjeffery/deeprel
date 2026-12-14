# deeprel Pi Integration (Optional)

Optional thin TypeScript Pi extension and skill under `integrations/pi/` that wrap the standalone `deeprel` Go CLI for bounded reliability hardening campaigns:

```text
scan -> init-target / verify -> shrink -> edit -> replay (keep / revert) -> report
```

`deeprel`'s Go core (`cmd/`, `internal/`, `go.mod`) remains 100% standalone and zero-dependency — it has zero build or runtime coupling to Node.js or Pi. This package has zero third-party runtime npm dependencies and invokes `deeprel` strictly as an external subprocess.

---

## Prerequisites

1. Build or install the `deeprel` Go binary and place it on `PATH` (or set `DEEPREL_BIN=/path/to/deeprel`):

```bash
go build -o deeprel ./cmd/deeprel
```

2. Pi coding agent (`pi`) and Node.js 22.18+ (for running tests directly with `node --test`).

---

## Install

Install from a local clone of `deeprel`:

```bash
git clone https://github.com/travisjeffery/deeprel.git
pi install ./deeprel/integrations/pi
```

Or try it for a single session without modifying Pi settings:

```bash
pi -e ./deeprel/integrations/pi
```

Pi reads `integrations/pi/package.json` and automatically loads:

- Extension: `./extensions/deeprel/index.ts`
- Skill: `./skills/deeprel/SKILL.md`

Alternatively, copy the extension and skill directly into `~/.pi/agent/extensions/deeprel` and `~/.pi/agent/skills/deeprel`, then run `/reload` in Pi.

---

## Usage

Start a bounded campaign in Pi with the bundled skill:

```text
/skill:deeprel harden ./my-service with max 6 iterations
```

Or drive the tools directly:

| Tool | Wraps | Purpose |
|---|---|---|
| `deeprel_campaign_init` | — | Configure target, `max_iterations`, `step_timeout_seconds`, optional `test_cmd`, git cleanliness check, and initial SHA-256 frozen pins |
| `deeprel_scan` | `deeprel scan --json` | Stage 1 polyglot hazard discovery (`Reliability Candidate v1`) |
| `deeprel_init_target` | `deeprel init-target --json` | Scaffold `deeprel-target.json` + starter cassettes and freeze their SHA-256 digests |
| `deeprel_verify` | `deeprel verify --json` | Stage 2 deterministic fault verification (pins confirmed cassettes) |
| `deeprel_shrink` | `deeprel shrink --json` | Delta-minimize a confirmed cassette to 1-minimal Cassette v1 + Schema 1 and freeze both |
| `deeprel_replay` | `deeprel replay --json` | Replay a cassette or emit a standalone Go regression test (`emit_test`) |
| `deeprel_evaluate_fix` | `deeprel replay --json` (+ `test_cmd`) | Deterministic keep/revert gate across all proved cassettes and tests |
| `deeprel_fix` | `deeprel fix --json` | Optional wrapper for Stage 3 CLI fixer loop (clamped to remaining budget, `dry_run: true` default) |
| `deeprel_report` | `deeprel report --json` | Aggregate Stage 1/2/3 JSON summary and campaign ledger stats |

### Interactive TUI Controls

- **Footer status:** `deeprel[hardening] | iter 2/8 | proved 2 (1 fixed) | shrunk 2 | keep 1/rev 1`
- **Inline widget (above editor):** compact live summary of campaign phase, iteration budget, proved findings, shrunk cassettes, and keep/revert counts.
- **`/deeprel status`** — show current status notification.
- **`/deeprel toggle`** or **`ctrl+alt+r`** — expand/collapse the inline findings & iteration history dashboard.
- **`/deeprel dashboard`** or **`ctrl+shift+alt+r`** — open the fullscreen scrollable dashboard (including SHA-256 pinned frozen files).
- **`/deeprel stop`** — cleanly stop the active campaign.
- **`/deeprel reset`** — human-confirmed archive of `.deeprel-pi/campaign.jsonl` to start fresh (not exposed as an LLM tool).

---

## Bounded-Campaign Guardrails

All guardrails fail closed by default:

1. **Explicit iteration & step caps:** `max_iterations` (`1..100`) and `maxSteps` are enforced cumulatively from `.deeprel-pi/campaign.jsonl`. Calling `deeprel_campaign_init` again while a campaign exists is rejected so an agent cannot silently reset its own budget.
2. **Per-step timeouts & process-group reaping:** Every `deeprel` and `test_cmd` subprocess runs via direct `argv` (never a shell) with bounded timeout and POSIX process-group `SIGKILL` cleanup.
3. **Strict CLI exit-code validation:** `deeprel` exit codes (`0` refuted, `1` confirmed, `2` error, `3` inconclusive) are cross-checked against strict Verdict v1 JSON payloads; mismatches, timeouts, panics, or malformed JSON always fail closed as `error` (exit `2`).
4. **Git cleanliness & safe keep/revert:**
   - Refuses to start on a dirty git worktree unless `allow_dirty: true` is explicitly passed (which disables destructive auto-revert and auto-commit).
   - `deeprel_evaluate_fix` keeps (and commits only target source changes, excluding `.deeprel-pi/`) **only** when `test_cmd` passes AND every proved campaign cassette (both open and previously fixed, catching regressions) returns `refuted` (exit `0`).
   - On failure, reverts tracked edits to `HEAD` and cleans only newly created scratch files while preserving `.deeprel-pi/`, frozen cassettes/manifests, and pre-existing untracked files.
5. **Frozen cassette & oracle immutability:**
   - Confirmed cassettes, shrunk cassettes, Schema 1 exports, `deeprel-target.json` manifests, and user `frozen_paths` are pinned by SHA-256.
   - A `tool_call` hook blocks `edit`/`write` (and mutating `bash` commands) targeting frozen files or `.deeprel-pi/`.
   - Cryptographic SHA-256 verification runs before and after every `deeprel_*` operation (rejecting symlink swaps and path escapes), blocking and reverting any out-of-band tampering.

Campaign ledger and artifacts are stored under `.deeprel-pi/` inside the workspace and are excluded from auto-commits.

---

## Running Tests

Run the unit and end-to-end integration tests with Node.js (zero `npm install` required):

```bash
cd integrations/pi
node --test tests/*.test.ts
```

When a built `deeprel` binary is available (or `go` is installed), the integration suite also exercises the full end-to-end campaign loop against the real `deeprel` CLI and bundled fixtures.

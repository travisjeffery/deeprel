/**
 * deeprel — Optional Thin Pi Extension
 *
 * Wraps the standalone Go `deeprel` CLI for bounded reliability hardening
 * campaigns (`scan` -> `init-target`/`verify` -> `shrink` -> edit -> `replay`
 * -> deterministic keep/revert -> `report`) while keeping the Go core 100%
 * standalone and decoupled.
 *
 * Features:
 * - Sequential campaign tools wrapping every `deeprel` subcommand
 * - Live TUI status bar + collapsible/expanded widget + fullscreen dashboard
 * - Strict bounded-campaign guardrails:
 *   * explicit max_iterations and max_steps budgets (never resettable by tools)
 *   * per-step subprocess timeouts with process-group reaping
 *   * git dirty-worktree checks and safe revert-on-regression / keep-on-proof
 *   * SHA-256 frozen-file pinning + tool_call write/edit/bash protection so
 *     frozen cassettes, manifests, and oracle invariants are never silently altered
 */

import {
  createEmptyCampaignState,
  evaluateFixIteration,
  getCampaignStats,
  initCampaign,
  loadCampaignState,
  resetCampaign,
  runCampaignFixCli,
  runCampaignInitTarget,
  runCampaignReplay,
  runCampaignReport,
  runCampaignScan,
  runCampaignShrink,
  runCampaignVerify,
  stopCampaign,
  type EvaluateFixParams,
  type FixCliParams,
  type InitCampaignParams,
  type InitTargetParams,
  type ReplayParams,
  type ScanParams,
  type ShrinkParams,
  type VerifyParams,
} from "./campaign.ts";
import { truncateForLLM } from "./cli.ts";
import {
  DEFAULT_MAX_ITERATIONS,
  DEFAULT_STATE_DIR,
  DEFAULT_STEP_TIMEOUT_SECONDS,
  guardToolCall,
  MAX_ALLOWED_ITERATIONS,
  MAX_ALLOWED_STEP_TIMEOUT_SECONDS,
} from "./guardrails.ts";
import {
  createDashboardOverlay,
  createLinesComponent,
  formatStatusBar,
  renderCollapsedWidgetLines,
  renderDashboardLines,
  renderToolCallComponent,
  renderToolResultComponent,
} from "./ui.ts";
import type {
  CampaignState,
  PiAutocompleteItem,
  PiExtensionAPI,
  PiExtensionContext,
  PiToolResult,
} from "./types.ts";

const STATUS_KEY = "deeprel";
const WIDGET_KEY = "deeprel";
const SESSION_ENTRY_TYPE = "deeprel-campaign-state";

export interface DeeprelExtensionOptions {
  stateDir?: string;
}

function textResult<T extends Record<string, unknown>>(
  text: string,
  details: T,
  isError = false,
): PiToolResult<T> {
  const truncated = truncateForLLM(text, 140, 36_000);
  return {
    content: [{ type: "text", text: truncated.content }],
    details,
    ...(isError ? { isError: true } : {}),
  };
}

export function createDeeprelExtension(options: DeeprelExtensionOptions = {}) {
  const stateDir = options.stateDir ?? DEFAULT_STATE_DIR;

  return function deeprelExtension(pi: PiExtensionAPI): void {
    let state: CampaignState = createEmptyCampaignState();
    let dashboardExpanded = false;
    let runningOp: string | null = null;
    let overlayTui: { requestRender(): void } | null = null;

    const refreshUI = (ctx: PiExtensionContext): void => {
      if (!ctx.hasUI) return;
      const bar = formatStatusBar(state, runningOp);
      ctx.ui.setStatus(STATUS_KEY, bar);

      if (!state.config || state.phase === "idle") {
        ctx.ui.setWidget(WIDGET_KEY, undefined);
        return;
      }

      // Custom widget factories are TUI-only; fall back to plain string[] lines in RPC/other UI modes.
      const isTui = ctx.mode === undefined || ctx.mode === "tui";
      if (!isTui) {
        ctx.ui.setWidget(WIDGET_KEY, bar ? [bar] : undefined);
        return;
      }

      if (dashboardExpanded) {
        ctx.ui.setWidget(WIDGET_KEY, (_tui, theme) =>
          createLinesComponent((width) => {
            const title = `deeprel: ${state.config?.name ?? "campaign"}`;
            const hint = " ctrl+alt+r collapse • /deeprel dashboard ";
            const fill = Math.max(1, width - 5 - title.length - hint.length);
            return [
              theme.fg("borderMuted", "───") +
                theme.fg("accent", ` ${title} `) +
                theme.fg("borderMuted", "─".repeat(fill)) +
                theme.fg("dim", hint),
              ...renderDashboardLines(state, width, theme, {
                maxHistoryRows: 6,
                showFrozen: false,
                runningOp,
              }),
            ];
          }),
        );
      } else {
        ctx.ui.setWidget(WIDGET_KEY, (_tui, theme) =>
          createLinesComponent((width) =>
            renderCollapsedWidgetLines(state, width, theme, runningOp),
          ),
        );
      }
      overlayTui?.requestRender();
    };

    const syncFromDisk = (ctx: PiExtensionContext): void => {
      // .deeprel-pi/campaign.jsonl is the authoritative durable state; relying strictly on disk
      // ensures /deeprel reset and /tree reloads never resurrect an archived campaign.
      state = loadCampaignState(ctx.cwd, stateDir);
      refreshUI(ctx);
    };

    const persistSessionSnapshot = (): void => {
      try {
        pi.appendEntry(SESSION_ENTRY_TYPE, {
          version: 1,
          phase: state.phase,
          iterationsUsed: state.iterationsUsed,
          stepsUsed: state.stepsUsed,
          configName: state.config?.name,
          findingsCount: Object.keys(state.findings).length,
        });
      } catch {
        // Non-fatal: .deeprel-pi/campaign.jsonl is the durable source of truth
      }
    };

    // -----------------------------------------------------------------------
    // Lifecycle & Guardrail Hooks
    // -----------------------------------------------------------------------

    pi.on("session_start", async (_event, ctx) => {
      syncFromDisk(ctx);
    });

    pi.on("session_tree", async (_event, ctx) => {
      syncFromDisk(ctx);
    });

    pi.on("session_shutdown", async () => {
      runningOp = null;
      overlayTui = null;
    });

    pi.on("tool_call", async (event, ctx) => {
      const current = state.config ? state : loadCampaignState(ctx.cwd, stateDir);
      return guardToolCall(event.toolName, event.input, ctx.cwd, current);
    });

    pi.on("before_agent_start", async (event, ctx) => {
      const current = state.config ? state : loadCampaignState(ctx.cwd, stateDir);
      if (!current.config) return undefined;
      if (current.phase === "idle" || current.phase === "stopped") {
        return undefined;
      }
      const st = getCampaignStats(current);
      if (current.phase === "completed" && st.confirmedOpen === 0) {
        return undefined;
      }
      const reminder =
        "\n\n## deeprel Bounded Reliability Campaign (ACTIVE)" +
        `\n- Campaign: ${current.config.name} (phase=${current.phase}, target=${current.config.target})` +
        `\n- Budget: ${current.iterationsUsed}/${current.config.maxIterations} hardening iterations, ${current.stepsUsed}/${current.config.maxSteps} CLI steps, step timeout ${current.config.stepTimeoutSeconds}s.` +
        `\n- Findings: ${st.confirmedOpen} open confirmed, ${st.fixedCount} fixed, ${st.shrunkCount} shrunk, ${st.frozenCount} frozen file(s) pinned by SHA-256.` +
        "\n- Rules: Never modify frozen cassettes, target manifests, oracle specs, or .deeprel-pi/ campaign state. Use deeprel_verify/deeprel_shrink to prove & minimize failures, edit target source code, and call deeprel_evaluate_fix so the deterministic oracle decides keep vs revert. Stop immediately when all findings are fixed or budget is exhausted.";
      return {
        systemPrompt: event.systemPrompt + reminder,
      };
    });

    // -----------------------------------------------------------------------
    // Tool 1: deeprel_campaign_init
    // -----------------------------------------------------------------------

    pi.registerTool<InitCampaignParams, Record<string, unknown>>({
      name: "deeprel_campaign_init",
      label: "deeprel Campaign Init",
      description:
        "Initialize a bounded deeprel reliability campaign with explicit max_iterations, step timeout, git cleanliness check, and frozen-file SHA-256 pinning.",
      promptSnippet:
        "Initialize a bounded deeprel reliability campaign (target, max_iterations, timeout, test_cmd, git safety)",
      promptGuidelines: [
        "Call deeprel_campaign_init once at the start of a reliability hardening campaign to set an explicit iteration budget and git safety baseline.",
        "Do not attempt to re-call deeprel_campaign_init to reset an exhausted budget; stop and report remaining findings instead.",
      ],
      executionMode: "sequential",
      parameters: {
        type: "object",
        properties: {
          name: { type: "string", description: "Short human-readable campaign name." },
          target: {
            type: "string",
            description: "Target directory, executable binary, or deeprel-target.json manifest (default: '.').",
          },
          mode: { type: "string", description: "Optional --mode override passed to deeprel (e.g. 'buggy' or 'fixed')." },
          max_iterations: {
            type: "integer",
            minimum: 1,
            maximum: MAX_ALLOWED_ITERATIONS,
            description: `Hard cap on hardening iterations (default: ${DEFAULT_MAX_ITERATIONS}, max: ${MAX_ALLOWED_ITERATIONS}).`,
          },
          step_timeout_seconds: {
            type: "integer",
            minimum: 1,
            maximum: MAX_ALLOWED_STEP_TIMEOUT_SECONDS,
            description: `Per-step subprocess timeout in seconds (default: ${DEFAULT_STEP_TIMEOUT_SECONDS}, max: ${MAX_ALLOWED_STEP_TIMEOUT_SECONDS}).`,
          },
          deeprel_bin: {
            type: "string",
            description: "Optional explicit path to the deeprel CLI binary (falls back to DEEPREL_BIN or PATH).",
          },
          test_cmd: {
            type: "array",
            items: { type: "string" },
            description: "Optional test command argv array (no shell), e.g. ['go', 'test', '-race', './...'], run on every keep/revert gate.",
          },
          allow_dirty: {
            type: "boolean",
            description: "Allow starting on a dirty git worktree (default: false; disables auto-commit and auto-revert).",
          },
          auto_commit: {
            type: "boolean",
            description: "Automatically git commit kept fixes on clean git repos (default: true when clean git repo, else false).",
          },
          frozen_paths: {
            type: "array",
            items: { type: "string" },
            description: "Optional additional workspace-relative files or globs to pin and protect as immutable.",
          },
        },
        required: ["name"],
        additionalProperties: false,
      },
      async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
        const res = initCampaign(ctx.cwd, params, stateDir);
        state = res.state;
        refreshUI(ctx);
        if (!res.ok) {
          return textResult(`Campaign init blocked: ${res.error}`, { ok: false, phase: state.phase }, true);
        }
        persistSessionSnapshot();
        return textResult(res.summary, {
          ok: true,
          phase: state.phase,
          config: state.config,
          git: state.git,
          frozenCount: Object.keys(state.frozenFiles).length,
        });
      },
      renderCall: (args, theme) => renderToolCallComponent("deeprel_campaign_init", args as unknown as Record<string, unknown>, theme),
      renderResult: (res, opts, theme, context) => renderToolResultComponent("deeprel_campaign_init", res, opts, theme, context),
    });

    // -----------------------------------------------------------------------
    // Tool 2: deeprel_scan
    // -----------------------------------------------------------------------

    pi.registerTool<ScanParams, Record<string, unknown>>({
      name: "deeprel_scan",
      label: "deeprel Scan",
      description:
        "Run Stage 1 `deeprel scan --json` to discover candidate reliability hazards and save the scan report in campaign artifacts.",
      promptSnippet: "Run Stage 1 deeprel scan to discover reliability hazard candidates",
      promptGuidelines: [
        "Use deeprel_scan after deeprel_campaign_init to map static/polyglot reliability hazards before deterministic Stage 2 verification.",
      ],
      executionMode: "sequential",
      parameters: {
        type: "object",
        properties: {
          target: { type: "string", description: "Directory or file to scan (defaults to campaign target)." },
          includes: {
            type: "array",
            items: { type: "string" },
            description: "Optional repeatable --include path prefix or glob filters.",
          },
          provider: {
            type: "string",
            enum: ["none", "mock", "openai", "cli"],
            description: "Scanner provider (default: 'none' for pure offline static scanning).",
          },
          scanner_cmd: { type: "string", description: "External scanner argv string for provider='cli'." },
          openai_url: { type: "string", description: "OpenAI-compatible base URL for provider='openai'." },
          openai_model: { type: "string", description: "Model name for provider='openai'." },
          openai_key_env: { type: "string", description: "Environment variable name holding API key." },
          max_summary_bytes: { type: "integer", minimum: 1 },
          timeout_seconds: { type: "integer", minimum: 1 },
        },
        additionalProperties: false,
      },
      async execute(_toolCallId, params, signal, onUpdate, ctx) {
        state = loadCampaignState(ctx.cwd, stateDir);
        runningOp = "scan";
        refreshUI(ctx);
        onUpdate?.({ content: [{ type: "text", text: "Running deeprel scan..." }], details: { phase: "running" } });
        try {
          const res = await runCampaignScan(ctx.cwd, state, params, signal);
          state = res.state;
          if (!res.ok) {
            return textResult(`deeprel scan failed: ${res.error}`, { ok: false }, true);
          }
          persistSessionSnapshot();
          const lines = [
            `Scan complete: ${res.report.candidates.length} candidate(s) across ${res.report.stats.files_scanned} file(s) (saved to ${res.reportPath})`,
          ];
          for (const c of res.report.candidates.slice(0, 25)) {
            const loc = c.locations[0] ? `${c.locations[0].file}:${c.locations[0].line}` : "-";
            const sched = c.suggested_schedule?.length ? `schedule=${c.suggested_schedule.length} steps` : "no schedule";
            lines.push(`- ${c.id} [${c.severity}] ${c.class} @ ${loc} (${sched}): ${c.title}`);
          }
          if (res.report.candidates.length > 25) {
            lines.push(`... +${res.report.candidates.length - 25} more candidate(s) in ${res.reportPath}`);
          }
          return textResult(lines.join("\n"), {
            ok: true,
            reportPath: res.reportPath,
            candidateCount: res.report.candidates.length,
            filesScanned: res.report.stats.files_scanned,
          });
        } finally {
          runningOp = null;
          refreshUI(ctx);
        }
      },
      renderCall: (args, theme) => renderToolCallComponent("deeprel_scan", args as unknown as Record<string, unknown>, theme),
      renderResult: (res, opts, theme, context) => renderToolResultComponent("deeprel_scan", res, opts, theme, context),
    });

    // -----------------------------------------------------------------------
    // Tool 3: deeprel_init_target
    // -----------------------------------------------------------------------

    pi.registerTool<InitTargetParams, Record<string, unknown>>({
      name: "deeprel_init_target",
      label: "deeprel Init Target",
      description:
        "Run `deeprel init-target --json` to scaffold a declarative deeprel-target.json manifest and starter fault cassettes, then freeze their SHA-256 digests.",
      promptSnippet: "Scaffold a deeprel-target.json manifest + starter cassettes and freeze them",
      promptGuidelines: [
        "Use deeprel_init_target when onboarding a CLI, HTTP, or Go-test repository that does not yet have a deeprel-target.json manifest.",
      ],
      executionMode: "sequential",
      parameters: {
        type: "object",
        properties: {
          repo: { type: "string", description: "Target repository directory to inspect (default: '.')." },
          kind: { type: "string", enum: ["auto", "cli", "http", "go-test"], description: "Adapter kind (default: 'auto')." },
          name: { type: "string" },
          out: { type: "string", description: "Workspace-relative output directory (default: '.deeprel')." },
          cmd: { type: "string", description: "Explicit target command argv string (no shell)." },
          build_cmd: { type: "string", description: "Optional offline build command argv string (no shell)." },
          pkg: { type: "string", description: "Optional Go package path relative to repo." },
          health_url: { type: "string", description: "Loopback HTTP health URL for http targets." },
          http_path: { type: "string" },
          http_method: { type: "string" },
          idempotency_header: { type: "string" },
          state_files: {
            type: "array",
            items: { type: "string" },
            description: "Durable state file specs path[:format[:key]].",
          },
          unique_key_field: { type: "string" },
          balance_field: { type: "string" },
          socket_path: { type: "string" },
          lock_path: { type: "string" },
          test_pattern: { type: "string" },
          mode_flag: { type: "string" },
          force: { type: "boolean" },
          timeout_seconds: { type: "integer", minimum: 1 },
        },
        additionalProperties: false,
      },
      async execute(_toolCallId, params, signal, onUpdate, ctx) {
        state = loadCampaignState(ctx.cwd, stateDir);
        runningOp = "init-target";
        refreshUI(ctx);
        onUpdate?.({ content: [{ type: "text", text: "Running deeprel init-target..." }], details: { phase: "running" } });
        try {
          const res = await runCampaignInitTarget(ctx.cwd, state, params, signal);
          state = res.state;
          if (!res.ok) {
            return textResult(`deeprel init-target failed: ${res.error}`, { ok: false }, true);
          }
          persistSessionSnapshot();
          const lines = [
            `Scaffolded target "${res.report.name}" (adapter=${res.report.adapter})`,
            `Manifest: ${res.report.manifest_path}`,
            `Starter cassettes (${res.report.cassettes.length}): ${res.report.cassettes.join(", ")}`,
            `Frozen SHA-256 pins added: ${res.pinnedCount}`,
          ];
          return textResult(lines.join("\n"), {
            ok: true,
            manifestPath: res.report.manifest_path,
            adapter: res.report.adapter,
            cassettes: res.report.cassettes,
            pinnedCount: res.pinnedCount,
          });
        } finally {
          runningOp = null;
          refreshUI(ctx);
        }
      },
      renderCall: (args, theme) => renderToolCallComponent("deeprel_init_target", args as unknown as Record<string, unknown>, theme),
      renderResult: (res, opts, theme, context) => renderToolResultComponent("deeprel_init_target", res, opts, theme, context),
    });

    // -----------------------------------------------------------------------
    // Tool 4: deeprel_verify
    // -----------------------------------------------------------------------

    pi.registerTool<VerifyParams, Record<string, unknown>>({
      name: "deeprel_verify",
      label: "deeprel Verify",
      description:
        "Run Stage 2 `deeprel verify --json` against a cassette or Stage 1 scan candidate. Exit 1 = confirmed (pins cassette SHA-256), exit 0 = refuted, exit 3 = inconclusive, exit 2 = error.",
      promptSnippet: "Deterministically verify a cassette or scan candidate via deeprel verify",
      promptGuidelines: [
        "Use deeprel_verify to prove failures deterministically before shrinking or editing code.",
        "Treat deeprel_verify exit 2 (error) and exit 3 (inconclusive) fail-closed; never interpret crashes or inconclusive runs as confirmed bugs.",
      ],
      executionMode: "sequential",
      parameters: {
        type: "object",
        properties: {
          cassette: { type: "string", description: "Path to Cassette v1 or Schema 1 JSON file." },
          scan: { type: "string", description: "Path to Stage 1 scan JSON (defaults to campaign scan report)." },
          candidate: { type: "string", description: "Candidate ID inside scan report." },
          target: { type: "string", description: "Target directory, binary, or manifest (defaults to campaign target)." },
          mode: { type: "string", description: "Optional --mode override." },
          timeout_seconds: { type: "integer", minimum: 1 },
        },
        additionalProperties: false,
      },
      async execute(_toolCallId, params, signal, onUpdate, ctx) {
        state = loadCampaignState(ctx.cwd, stateDir);
        runningOp = "verify";
        refreshUI(ctx);
        onUpdate?.({ content: [{ type: "text", text: "Running deeprel verify..." }], details: { phase: "running" } });
        try {
          const res = await runCampaignVerify(ctx.cwd, state, params, signal);
          state = res.state;
          if (!res.ok) {
            return textResult(`deeprel verify blocked: ${res.error}`, { ok: false }, true);
          }
          persistSessionSnapshot();
          const v = res.verdict;
          const lines = [
            `Verdict [${v.status.toUpperCase()}] (exit ${v.exit_code}, ${v.duration_ms}ms) — finding=${res.finding.id}`,
            `Summary: ${v.summary}`,
            `Cassette: ${res.finding.cassettePath || "(none)"} | Saved verdict: ${res.verdictPath}`,
          ];
          if (v.violations && v.violations.length > 0) {
            lines.push("Violations:");
            for (const viol of v.violations) {
              lines.push(`- [${viol.invariant}/${viol.rule}] expected=${viol.expected} actual=${viol.actual}: ${viol.message}`);
            }
          }
          if (v.error_detail) {
            lines.push(`Error detail: ${v.error_detail}`);
          }
          if (res.finding.status === "confirmed" && v.status !== "confirmed") {
            lines.push(
              "Note: this finding remains marked confirmed in campaign state; use deeprel_evaluate_fix to prove fixes across all cassettes and tests.",
            );
          }
          return textResult(
            lines.join("\n"),
            {
              ok: v.status !== "error",
              findingId: res.finding.id,
              status: v.status,
              exitCode: v.exit_code,
              verdictPath: res.verdictPath,
              cassettePath: res.finding.cassettePath,
            },
            v.status === "error",
          );
        } finally {
          runningOp = null;
          refreshUI(ctx);
        }
      },
      renderCall: (args, theme) => renderToolCallComponent("deeprel_verify", args as unknown as Record<string, unknown>, theme),
      renderResult: (res, opts, theme, context) => renderToolResultComponent("deeprel_verify", res, opts, theme, context),
    });

    // -----------------------------------------------------------------------
    // Tool 5: deeprel_shrink
    // -----------------------------------------------------------------------

    pi.registerTool<ShrinkParams, Record<string, unknown>>({
      name: "deeprel_shrink",
      label: "deeprel Shrink",
      description:
        "Run Stage 2 `deeprel shrink --json` to delta-minimize a confirmed cassette to a 1-minimal reproducer, optionally export fault-cassette Schema 1, and SHA-256 freeze the shrunk artifact.",
      promptSnippet: "Delta-shrink a confirmed cassette to a 1-minimal Schema 1 reproducer",
      promptGuidelines: [
        "Run deeprel_shrink on confirmed findings before authoring fixes so hardening gates replay minimal, fast, frozen reproducers.",
      ],
      executionMode: "sequential",
      parameters: {
        type: "object",
        properties: {
          cassette: { type: "string", description: "Path to confirmed cassette file OR campaign finding ID." },
          target: { type: "string" },
          mode: { type: "string" },
          max_iters: { type: "integer", minimum: 1, description: "Max ddmin shrink evaluations." },
          export_schema1: { type: "boolean", description: "Also export minimal fault-cassette Schema 1 JSON (default: true)." },
          timeout_seconds: { type: "integer", minimum: 1 },
        },
        required: ["cassette"],
        additionalProperties: false,
      },
      async execute(_toolCallId, params, signal, onUpdate, ctx) {
        state = loadCampaignState(ctx.cwd, stateDir);
        runningOp = "shrink";
        refreshUI(ctx);
        onUpdate?.({ content: [{ type: "text", text: "Running deeprel shrink..." }], details: { phase: "running" } });
        try {
          const res = await runCampaignShrink(ctx.cwd, state, params, signal);
          state = res.state;
          if (!res.ok) {
            return textResult(`deeprel shrink failed: ${res.error}`, { ok: false }, true);
          }
          persistSessionSnapshot();
          const s = res.verdict.shrink;
          const lines = [
            `Shrunk finding ${res.finding.id}: ${s ? `${s.original_steps} -> ${s.shrunk_steps} steps (1-minimal=${s.one_minimal}, evals=${s.evaluations})` : "confirmed"}`,
            `Shrunk Cassette v1 (frozen): ${res.shrunkPath}`,
            ...(res.schema1Path ? [`Schema 1 export (frozen): ${res.schema1Path}`] : []),
            `Summary: ${res.verdict.summary}`,
          ];
          return textResult(lines.join("\n"), {
            ok: true,
            findingId: res.finding.id,
            shrunkPath: res.shrunkPath,
            schema1Path: res.schema1Path,
            shrink: s,
          });
        } finally {
          runningOp = null;
          refreshUI(ctx);
        }
      },
      renderCall: (args, theme) => renderToolCallComponent("deeprel_shrink", args as unknown as Record<string, unknown>, theme),
      renderResult: (res, opts, theme, context) => renderToolResultComponent("deeprel_shrink", res, opts, theme, context),
    });

    // -----------------------------------------------------------------------
    // Tool 6: deeprel_replay
    // -----------------------------------------------------------------------

    pi.registerTool<ReplayParams, Record<string, unknown>>({
      name: "deeprel_replay",
      label: "deeprel Replay",
      description:
        "Run Stage 2 `deeprel replay --json` on a cassette or finding ID (optionally emitting a standalone Go regression test via emit_test or Schema 1 export).",
      promptSnippet: "Replay a cassette deterministically or emit a Go regression test via deeprel replay",
      promptGuidelines: [
        "Use deeprel_replay for single-cassette checks or generating Go regression tests (--emit-test); use deeprel_evaluate_fix for the full keep/revert hardening gate.",
      ],
      executionMode: "sequential",
      parameters: {
        type: "object",
        properties: {
          cassette: { type: "string", description: "Cassette file path or campaign finding ID." },
          target: { type: "string" },
          mode: { type: "string" },
          emit_test: { type: "string", description: "Workspace-relative path to write generated Go regression test." },
          test_pkg: { type: "string" },
          test_name: { type: "string" },
          export_schema1: { type: "string" },
          timeout_seconds: { type: "integer", minimum: 1 },
        },
        required: ["cassette"],
        additionalProperties: false,
      },
      async execute(_toolCallId, params, signal, onUpdate, ctx) {
        state = loadCampaignState(ctx.cwd, stateDir);
        runningOp = "replay";
        refreshUI(ctx);
        onUpdate?.({ content: [{ type: "text", text: "Running deeprel replay..." }], details: { phase: "running" } });
        try {
          const res = await runCampaignReplay(ctx.cwd, state, params, signal);
          state = res.state;
          if (!res.ok) {
            return textResult(`deeprel replay failed: ${res.error}`, { ok: false }, true);
          }
          persistSessionSnapshot();
          const v = res.verdict;
          const lines = [
            `Replay [${v.status.toUpperCase()}] (exit ${v.exit_code}, ${v.duration_ms}ms): ${v.summary}`,
            `Verdict saved: ${res.verdictPath}`,
            ...(res.emittedTestPath ? [`Regression test emitted: ${res.emittedTestPath}`] : []),
          ];
          return textResult(
            lines.join("\n"),
            {
              ok: v.status !== "error",
              status: v.status,
              exitCode: v.exit_code,
              verdictPath: res.verdictPath,
              emittedTestPath: res.emittedTestPath,
            },
            v.status === "error",
          );
        } finally {
          runningOp = null;
          refreshUI(ctx);
        }
      },
      renderCall: (args, theme) => renderToolCallComponent("deeprel_replay", args as unknown as Record<string, unknown>, theme),
      renderResult: (res, opts, theme, context) => renderToolResultComponent("deeprel_replay", res, opts, theme, context),
    });

    // -----------------------------------------------------------------------
    // Tool 7: deeprel_evaluate_fix
    // -----------------------------------------------------------------------

    pi.registerTool<EvaluateFixParams, Record<string, unknown>>({
      name: "deeprel_evaluate_fix",
      label: "deeprel Evaluate Fix",
      description:
        "Run the deterministic keep/revert gate after editing target source code: verifies all frozen SHA-256 digests, runs configured test_cmd, replays EVERY proved campaign cassette, and keeps (auto-committing) ONLY if every check passes or reverts working-tree edits on any failure.",
      promptSnippet: "Run deterministic keep/revert gate (frozen digests + tests + all proved cassettes)",
      promptGuidelines: [
        "After editing target source code to fix a proved reliability bug, always call deeprel_evaluate_fix instead of deciding keep/revert manually.",
        "Do not manually git commit before calling deeprel_evaluate_fix when auto_commit is enabled; the gate commits only after deterministic proof passes.",
      ],
      executionMode: "sequential",
      parameters: {
        type: "object",
        properties: {
          description: { type: "string", description: "Concise summary of the target fix attempt." },
          cassettes: {
            type: "array",
            items: { type: "string" },
            description: "Optional additional cassettes to include alongside all proved campaign findings.",
          },
          dry_run: {
            type: "boolean",
            description: "Evaluate gate without committing or reverting (still consumes 1 iteration).",
          },
          timeout_seconds: { type: "integer", minimum: 1 },
        },
        required: ["description"],
        additionalProperties: false,
      },
      async execute(_toolCallId, params, signal, onUpdate, ctx) {
        state = loadCampaignState(ctx.cwd, stateDir);
        runningOp = "evaluate-fix";
        refreshUI(ctx);
        onUpdate?.({
          content: [{ type: "text", text: "Evaluating fix against deterministic oracle gate..." }],
          details: { phase: "running" },
        });
        try {
          const res = await evaluateFixIteration(ctx.cwd, state, params, signal);
          state = res.state;
          if (!res.ok) {
            return textResult(`Evaluate fix blocked: ${res.error}`, { ok: false, phase: state.phase }, true);
          }
          persistSessionSnapshot();
          const rec = res.record;
          const lines = [
            `Iteration #${rec.iteration}/${state.config?.maxIterations ?? "?"}: ${rec.action.toUpperCase()} (${rec.durationMs}ms)`,
            `Reason: ${rec.reason}`,
            `Gate: tests=${rec.testsPassed === undefined ? "n/a" : rec.testsPassed ? "PASS" : `FAIL (exit ${String(rec.testExitCode)})`} | cassettes=${rec.cassettesPassed}/${rec.cassettesChecked} refuted`,
            `Campaign phase: ${state.phase}`,
          ];
          if (rec.commit) lines.push(`Commit: ${rec.commit}`);
          if (rec.changedFiles.length > 0) {
            lines.push(`Changed files (${rec.changedFiles.length}): ${rec.changedFiles.slice(0, 15).join(", ")}`);
          }
          for (const v of rec.verdicts) {
            lines.push(`- ${v.findingId}: ${v.status} (exit ${v.exitCode}) — ${v.summary}`);
          }
          const isErr = rec.action === "blocked_tamper";
          return textResult(
            lines.join("\n"),
            {
              ok: rec.action === "kept" || rec.action === "kept_dry_run",
              action: rec.action,
              iteration: rec.iteration,
              phase: state.phase,
              commit: rec.commit,
              cassettesPassed: rec.cassettesPassed,
              cassettesChecked: rec.cassettesChecked,
            },
            isErr,
          );
        } finally {
          runningOp = null;
          refreshUI(ctx);
        }
      },
      renderCall: (args, theme) => renderToolCallComponent("deeprel_evaluate_fix", args as unknown as Record<string, unknown>, theme),
      renderResult: (res, opts, theme, context) => renderToolResultComponent("deeprel_evaluate_fix", res, opts, theme, context),
    });

    // -----------------------------------------------------------------------
    // Tool 8: deeprel_fix (optional Stage 3 CLI wrapper)
    // -----------------------------------------------------------------------

    pi.registerTool<FixCliParams, Record<string, unknown>>({
      name: "deeprel_fix",
      label: "deeprel Fix CLI",
      description:
        "Invoke the Go CLI's built-in Stage 3 `deeprel fix --json` loop bounded by the campaign's remaining iteration budget (defaults to dry_run=true).",
      promptSnippet: "Run deeprel CLI Stage 3 fix loop bounded by remaining campaign budget (dry_run=true default)",
      promptGuidelines: [
        "Use deeprel_fix only when explicitly delegating patch generation to deeprel's pluggable Fixer provider; prefer dry_run=true first.",
      ],
      executionMode: "sequential",
      parameters: {
        type: "object",
        properties: {
          cassettes: { type: "array", items: { type: "string" } },
          provider: { type: "string", enum: ["mock", "openai", "cli"] },
          cli_cmd: { type: "string" },
          openai_url: { type: "string" },
          openai_model: { type: "string" },
          openai_key_env: { type: "string" },
          max_iters: { type: "integer", minimum: 1 },
          dry_run: { type: "boolean", description: "Verify patches in isolated copy without mutating target workspace (default: true)." },
          timeout_seconds: { type: "integer", minimum: 1 },
        },
        additionalProperties: false,
      },
      async execute(_toolCallId, params, signal, onUpdate, ctx) {
        state = loadCampaignState(ctx.cwd, stateDir);
        runningOp = "fix";
        refreshUI(ctx);
        onUpdate?.({ content: [{ type: "text", text: "Running deeprel fix..." }], details: { phase: "running" } });
        try {
          const res = await runCampaignFixCli(ctx.cwd, state, params, signal);
          state = res.state;
          if (!res.ok) {
            return textResult(`deeprel fix failed: ${res.error}`, { ok: false }, true);
          }
          persistSessionSnapshot();
          const r = res.report;
          const iterCount = Array.isArray(r.iterations) ? r.iterations.length : 0;
          const lines = [
            `deeprel fix [${r.succeeded ? "SUCCEEDED" : "UNRESOLVED"}] (dry_run=${r.dry_run}, applied=${r.applied}, iters=${iterCount}/${r.max_iters})`,
            `Summary: ${r.summary}`,
            `Report saved: ${res.reportPath} | Campaign phase: ${state.phase}`,
          ];
          return textResult(lines.join("\n"), {
            ok: r.succeeded,
            succeeded: r.succeeded,
            applied: r.applied,
            dryRun: r.dry_run,
            reportPath: res.reportPath,
            phase: state.phase,
          });
        } finally {
          runningOp = null;
          refreshUI(ctx);
        }
      },
      renderCall: (args, theme) => renderToolCallComponent("deeprel_fix", args as unknown as Record<string, unknown>, theme),
      renderResult: (res, opts, theme, context) => renderToolResultComponent("deeprel_fix", res, opts, theme, context),
    });

    // -----------------------------------------------------------------------
    // Tool 9: deeprel_report
    // -----------------------------------------------------------------------

    pi.registerTool<{ out?: string }, Record<string, unknown>>({
      name: "deeprel_report",
      label: "deeprel Report",
      description:
        "Aggregate Stage 1 scan, Stage 2 verdicts, and Stage 3 fix outputs via `deeprel report --json` together with the campaign ledger summary.",
      promptSnippet: "Generate aggregated deeprel report and campaign summary",
      promptGuidelines: [
        "Call deeprel_report at the end of a campaign (whether completed or budget_exhausted) to produce an auditable summary artifact.",
      ],
      executionMode: "sequential",
      parameters: {
        type: "object",
        properties: {
          out: { type: "string", description: "Optional workspace-relative output path for SummaryReport JSON." },
        },
        additionalProperties: false,
      },
      async execute(_toolCallId, params, signal, _onUpdate, ctx) {
        state = loadCampaignState(ctx.cwd, stateDir);
        runningOp = "report";
        refreshUI(ctx);
        try {
          const res = await runCampaignReport(ctx.cwd, state, params.out, signal);
          state = res.state;
          if (!res.ok) {
            return textResult(`deeprel report failed: ${res.error}`, { ok: false }, true);
          }
          persistSessionSnapshot();
          const st = getCampaignStats(state);
          const sr = res.summaryReport;
          const lines = [
            `Campaign Report: "${state.config?.name}" (phase=${state.phase})`,
            `deeprel summary: ${sr.summary} (exit=${sr.exit_code})`,
            `Budget: ${state.iterationsUsed}/${state.config?.maxIterations} iterations, ${state.stepsUsed}/${state.config?.maxSteps} steps`,
            `Findings: ${st.confirmedOpen + st.fixedCount} proved (${st.fixedCount} fixed, ${st.confirmedOpen} open), ${st.shrunkCount} shrunk`,
            `History: ${st.keptCount} kept, ${st.revertedCount} reverted, ${st.blockedCount} tamper-blocked`,
            `Report saved: ${res.reportPath}`,
          ];
          return textResult(lines.join("\n"), {
            ok: true,
            reportPath: res.reportPath,
            phase: state.phase,
            summaryReport: sr,
            stats: st,
          });
        } finally {
          runningOp = null;
          refreshUI(ctx);
        }
      },
      renderCall: (args, theme) => renderToolCallComponent("deeprel_report", args as unknown as Record<string, unknown>, theme),
      renderResult: (res, opts, theme, context) => renderToolResultComponent("deeprel_report", res, opts, theme, context),
    });

    // -----------------------------------------------------------------------
    // Interactive Command & Keyboard Shortcuts
    // -----------------------------------------------------------------------

    const openDashboard = async (ctx: PiExtensionContext): Promise<void> => {
      state = loadCampaignState(ctx.cwd, stateDir);
      if (!ctx.hasUI) return;
      if (ctx.mode !== undefined && ctx.mode !== "tui") {
        ctx.ui.notify(
          "deeprel dashboard requires interactive TUI mode (use /deeprel status instead).",
          "info",
        );
        return;
      }
      if (!state.config) {
        ctx.ui.notify("No active deeprel campaign. Use /skill:deeprel or deeprel_campaign_init to begin.", "info");
        return;
      }
      await ctx.ui.custom<undefined>(
        (tui, theme, keybindings, done) => {
          overlayTui = tui;
          const comp = createDashboardOverlay(
            () => state,
            () => runningOp,
            tui,
            theme,
            keybindings,
            (val) => {
              overlayTui = null;
              done(val);
            },
          );
          return comp;
        },
        {
          overlay: true,
          overlayOptions: {
            width: "95%",
            maxHeight: "90%",
            anchor: "center",
          },
        },
      );
      overlayTui = null;
    };

    const SUBCOMMANDS: PiAutocompleteItem[] = [
      { value: "status", label: "status", description: "Show campaign status summary" },
      { value: "dashboard", label: "dashboard", description: "Open fullscreen scrollable campaign dashboard" },
      { value: "toggle", label: "toggle", description: "Expand or collapse inline campaign widget" },
      { value: "stop", label: "stop", description: "Stop the active campaign cleanly" },
      { value: "reset", label: "reset", description: "Archive current campaign ledger and reset to idle" },
      { value: "help", label: "help", description: "Show deeprel extension commands and shortcuts" },
    ];

    pi.registerCommand("deeprel", {
      description: "Inspect or control a bounded deeprel reliability campaign",
      getArgumentCompletions: (prefix: string): PiAutocompleteItem[] | null => {
        const clean = prefix.trim().toLowerCase();
        const matches = SUBCOMMANDS.filter((item) => item.value.startsWith(clean));
        return matches.length > 0 ? matches : null;
      },
      handler: async (args: string, ctx: PiExtensionContext) => {
        state = loadCampaignState(ctx.cwd, stateDir);
        const [subRaw = "status", ...rest] = args.trim().split(/\s+/).filter(Boolean);
        const sub = subRaw.toLowerCase();

        switch (sub) {
          case "status": {
            const bar = formatStatusBar(state, runningOp);
            if (!bar) {
              ctx.ui.notify("No active deeprel campaign. Run /skill:deeprel to start one.", "info");
            } else {
              ctx.ui.notify(bar, "info");
            }
            refreshUI(ctx);
            return;
          }
          case "toggle": {
            if (!state.config) {
              ctx.ui.notify("No active deeprel campaign to display.", "info");
              return;
            }
            dashboardExpanded = !dashboardExpanded;
            refreshUI(ctx);
            return;
          }
          case "dashboard": {
            await openDashboard(ctx);
            return;
          }
          case "stop": {
            if (!state.config) {
              ctx.ui.notify("No active deeprel campaign to stop.", "info");
              return;
            }
            const reason = rest.join(" ").trim() || "stopped via /deeprel stop";
            state = stopCampaign(ctx.cwd, state, reason);
            persistSessionSnapshot();
            refreshUI(ctx);
            ctx.ui.notify(`Stopped deeprel campaign "${state.config.name}" (${reason}).`, "warning");
            return;
          }
          case "reset": {
            if (!state.config) {
              ctx.ui.notify("No campaign ledger to reset.", "info");
              return;
            }
            if (ctx.hasUI) {
              const confirmed = await ctx.ui.confirm(
                "Reset deeprel campaign?",
                `Archive ${stateDir}/campaign.jsonl for "${state.config.name}" and return to idle?`,
              );
              if (!confirmed) {
                ctx.ui.notify("Campaign reset cancelled.", "info");
                return;
              }
            }
            const res = resetCampaign(ctx.cwd, stateDir);
            state = res.state;
            dashboardExpanded = false;
            refreshUI(ctx);
            ctx.ui.notify(
              res.archivedTo
                ? `deeprel campaign reset (previous ledger archived to ${res.archivedTo}).`
                : "deeprel campaign reset.",
              "info",
            );
            return;
          }
          case "help":
          default: {
            ctx.ui.notify(
              "deeprel commands: /deeprel status | dashboard | toggle | stop | reset  (shortcuts: ctrl+alt+r toggle, ctrl+shift+alt+r dashboard)",
              "info",
            );
          }
        }
      },
    });

    pi.registerShortcut("ctrl+alt+r", {
      description: "Toggle deeprel campaign dashboard widget",
      handler: async (ctx) => {
        state = loadCampaignState(ctx.cwd, stateDir);
        if (!state.config) {
          ctx.ui.notify("No active deeprel campaign.", "info");
          return;
        }
        dashboardExpanded = !dashboardExpanded;
        refreshUI(ctx);
      },
    });

    pi.registerShortcut("ctrl+shift+alt+r", {
      description: "Open fullscreen deeprel campaign dashboard",
      handler: async (ctx) => {
        await openDashboard(ctx);
      },
    });
  };
}

const defaultExtension = createDeeprelExtension();
export default defaultExtension;

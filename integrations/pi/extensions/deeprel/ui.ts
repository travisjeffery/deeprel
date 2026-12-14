/**
 * Live TUI status bar, inline collapsible/expanded campaign widget, fullscreen
 * scrollable dashboard overlay, and tool call/result renderers.
 *
 * Pure Pi Component implementations with zero external TUI runtime imports.
 */

import { getCampaignStats } from "./campaign.ts";
import type {
  CampaignPhase,
  CampaignState,
  PiComponent,
  PiKeybindingsManager,
  PiTheme,
  PiThemeColor,
  PiToolRenderContext,
  PiToolRenderOptions,
  PiToolResult,
  PiTUI,
} from "./types.ts";

// eslint-disable-next-line no-control-regex
const ANSI_SGR_RE = /\x1b\[[0-9;]*m/g;

export function stripAnsi(s: string): string {
  return s.replace(ANSI_SGR_RE, "");
}

export function visibleWidth(s: string): number {
  let width = 0;
  for (const ch of stripAnsi(s)) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f)) continue;
    // Basic East Asian / emoji wide-character heuristic
    if (
      (cp >= 0x1100 && cp <= 0x115f) ||
      (cp >= 0x2e80 && cp <= 0xa4cf) ||
      (cp >= 0xac00 && cp <= 0xd7a3) ||
      (cp >= 0xf900 && cp <= 0xfaff) ||
      (cp >= 0xfe10 && cp <= 0xfe19) ||
      (cp >= 0xfe30 && cp <= 0xfe6f) ||
      (cp >= 0xff00 && cp <= 0xff60) ||
      (cp >= 0xffe0 && cp <= 0xffe6) ||
      cp >= 0x1f300
    ) {
      width += 2;
    } else {
      width += 1;
    }
  }
  return width;
}

/**
 * Truncates an ANSI-styled line so its visible terminal column width never
 * exceeds `maxWidth`, preserving valid SGR sequences and closing open styles.
 */
export function truncateAnsi(line: string, maxWidth: number): string {
  if (maxWidth <= 0) return "";
  if (visibleWidth(line) <= maxWidth) return line;

  const ellipsis = maxWidth >= 2 ? "…" : "";
  const limit = maxWidth - visibleWidth(ellipsis);
  let out = "";
  let vis = 0;
  let sawAnsi = false;
  let i = 0;

  while (i < line.length) {
    if (line[i] === "\x1b" && line[i + 1] === "[") {
      const m = line.slice(i).match(/^\x1b\[[0-9;]*m/);
      if (m) {
        out += m[0];
        sawAnsi = true;
        i += m[0].length;
        continue;
      }
    }
    const cp = line.codePointAt(i) ?? 0;
    const ch = String.fromCodePoint(cp);
    const chW = visibleWidth(ch);
    if (vis + chW > limit) break;
    out += ch;
    vis += chW;
    i += ch.length;
  }

  out += ellipsis;
  if (sawAnsi) out += "\x1b[0m";
  return out;
}

function padRight(s: string, width: number): string {
  if (s.length >= width) return s.slice(0, Math.max(0, width - 1)) + (width > 1 ? " " : "");
  return s + " ".repeat(width - s.length);
}

function phaseColor(phase: CampaignPhase): PiThemeColor {
  switch (phase) {
    case "completed":
      return "success";
    case "budget_exhausted":
    case "stopped":
      return "warning";
    case "hardening":
    case "shrunk":
    case "verified":
      return "accent";
    default:
      return "muted";
  }
}

function findingColor(status: string): PiThemeColor {
  switch (status) {
    case "fixed":
    case "refuted":
      return "success";
    case "confirmed":
      return "error";
    case "inconclusive":
      return "warning";
    default:
      return "error";
  }
}

function actionColor(action: string): PiThemeColor {
  switch (action) {
    case "kept":
    case "kept_dry_run":
      return "success";
    case "reverted":
    case "failed_no_revert":
      return "warning";
    case "blocked_tamper":
      return "error";
    default:
      return "accent";
  }
}

/**
 * Compact persistent footer status string for `ctx.ui.setStatus("deeprel", ...)`.
 */
export function formatStatusBar(state: CampaignState, runningOp?: string | null): string | undefined {
  if (!state.config || state.phase === "idle") return undefined;
  const st = getCampaignStats(state);
  const parts = [
    `deeprel[${state.phase}]`,
    `iter ${state.iterationsUsed}/${state.config.maxIterations}`,
    `proved ${st.confirmedOpen + st.fixedCount} (${st.fixedCount} fixed)`,
    `shrunk ${st.shrunkCount}`,
    `keep ${st.keptCount}/rev ${st.revertedCount}`,
  ];
  if (runningOp) parts.push(`running: ${runningOp}`);
  return parts.join(" | ");
}

/**
 * Compact inline widget rendered above the editor when collapsed.
 */
export function renderCollapsedWidgetLines(
  state: CampaignState,
  width: number,
  theme: PiTheme,
  runningOp?: string | null,
): string[] {
  if (!state.config || state.phase === "idle") return [];
  const cfg = state.config;
  const st = getCampaignStats(state);
  const provedTotal = st.confirmedOpen + st.fixedCount;

  const line1Parts = [
    theme.fg("accent", theme.bold("deeprel")),
    theme.fg("dim", " "),
    theme.fg(phaseColor(state.phase), `[${state.phase}]`),
    theme.fg("text", ` ${cfg.name}`),
    theme.fg("dim", " │ "),
    theme.fg("muted", `iter ${state.iterationsUsed}/${cfg.maxIterations}`),
    theme.fg("dim", " │ "),
    provedTotal > 0
      ? theme.fg(
          st.confirmedOpen > 0 ? "error" : "success",
          `proved ${provedTotal} (${st.fixedCount} fixed, ${st.confirmedOpen} open)`,
        )
      : theme.fg("muted", "proved 0"),
    theme.fg("dim", " │ "),
    theme.fg("accent", `shrunk ${st.shrunkCount}`),
    theme.fg("dim", " │ "),
    theme.fg("success", `${st.keptCount} kept`),
    theme.fg("dim", "/"),
    theme.fg(st.revertedCount > 0 ? "warning" : "muted", `${st.revertedCount} rev`),
    st.blockedCount > 0 ? theme.fg("error", ` ${st.blockedCount} blocked`) : "",
  ];

  const line2Parts = [
    theme.fg("dim", `  target: ${cfg.target}`),
    state.git?.isGitRepo
      ? theme.fg("dim", ` • git: ${state.git.branch ?? "HEAD"}@${state.git.headSha ?? "unborn"}`)
      : "",
    theme.fg("dim", ` • pinned: ${st.frozenCount}`),
    runningOp ? theme.fg("warning", ` • running: ${runningOp}`) : "",
    theme.fg("dim", "  (ctrl+alt+r expand • /deeprel dashboard)"),
  ];

  return [
    truncateAnsi(line1Parts.join(""), width),
    truncateAnsi(line2Parts.join(""), width),
  ];
}

/**
 * Multi-line campaign dashboard lines (shared by expanded inline widget and
 * fullscreen scrollable overlay).
 */
export function renderDashboardLines(
  state: CampaignState,
  width: number,
  theme: PiTheme,
  options: { maxHistoryRows?: number; showFrozen?: boolean; runningOp?: string | null } = {},
): string[] {
  const lines: string[] = [];
  if (!state.config || state.phase === "idle") {
    lines.push(truncateAnsi(`  ${theme.fg("dim", "No active deeprel campaign.")}`, width));
    return lines;
  }

  const cfg = state.config;
  const st = getCampaignStats(state);
  const provedTotal = st.confirmedOpen + st.fixedCount;
  const sepWidth = Math.max(8, width - 4);

  // Campaign summary block
  lines.push(
    truncateAnsi(
      `  ${theme.fg("muted", "Campaign:")} ${theme.fg("text", theme.bold(cfg.name))}  ` +
        `${theme.fg(phaseColor(state.phase), `[${state.phase}]`)}` +
        (options.runningOp ? `  ${theme.fg("warning", `running: ${options.runningOp}`)}` : ""),
      width,
    ),
  );
  lines.push(
    truncateAnsi(
      `  ${theme.fg("muted", "Target:")} ${theme.fg("text", cfg.target)}` +
        (cfg.mode ? theme.fg("dim", ` (mode=${cfg.mode})`) : "") +
        `  ${theme.fg("muted", "Budget:")} ${theme.fg("accent", `${state.iterationsUsed}/${cfg.maxIterations} iter`)}` +
        theme.fg("dim", ` (${state.stepsUsed}/${cfg.maxSteps} steps, timeout ${cfg.stepTimeoutSeconds}s)`),
      width,
    ),
  );

  const gitInfo = state.git?.isGitRepo
    ? `${state.git.branch ?? "HEAD"}@${state.git.headSha ?? "unborn"} ` +
      `(autoCommit=${cfg.autoCommit}, canRevert=${state.git.canRevert})`
    : "non-git workspace";
  lines.push(
    truncateAnsi(
      `  ${theme.fg("muted", "Safety:")} ${theme.fg("dim", gitInfo)}  ` +
        `${theme.fg("muted", "Pinned:")} ${theme.fg("text", String(st.frozenCount))}  ` +
        `${theme.fg("muted", "Scan candidates:")} ${theme.fg("text", String(state.scanCandidateCount))}`,
      width,
    ),
  );
  lines.push(
    truncateAnsi(
      `  ${theme.fg("muted", "Totals:")} ` +
        `${theme.fg(st.confirmedOpen > 0 ? "error" : "success", `${provedTotal} proved (${st.fixedCount} fixed, ${st.confirmedOpen} open)`)}  ` +
        `${theme.fg("accent", `${st.shrunkCount} shrunk`)}  ` +
        `${theme.fg("success", `${st.keptCount} kept`)}  ` +
        `${theme.fg(st.revertedCount > 0 ? "warning" : "muted", `${st.revertedCount} reverted`)}` +
        (st.blockedCount > 0 ? `  ${theme.fg("error", `${st.blockedCount} tamper-blocked`)}` : ""),
      width,
    ),
  );

  // Findings & shrunk cassettes table
  const findings = Object.values(state.findings);
  lines.push("");
  lines.push(truncateAnsi(`  ${theme.fg("accent", theme.bold("Findings & Cassettes"))}`, width));
  lines.push(truncateAnsi(`  ${theme.fg("borderMuted", "─".repeat(sepWidth))}`, width));
  if (findings.length === 0) {
    lines.push(truncateAnsi(`  ${theme.fg("dim", "No verified findings yet.")}`, width));
  } else {
    const fHeader =
      `  ${theme.fg("muted", padRight("id", 20))}` +
      `${theme.fg("muted", padRight("status", 13))}` +
      `${theme.fg("muted", padRight("invariant", 22))}` +
      `${theme.fg("muted", padRight("steps", 16))}` +
      `${theme.fg("muted", "cassette")}`;
    lines.push(truncateAnsi(fHeader, width));
    for (const f of findings) {
      const stepsStr =
        f.shrunkSteps !== undefined
          ? `${f.originalSteps ?? "?"}->${f.shrunkSteps}${f.oneMinimal ? " (1-min)" : ""}`
          : f.originalSteps !== undefined
            ? `${f.originalSteps}`
            : "-";
      const casDisplay = f.shrunkCassettePath || f.cassettePath || "-";
      const row =
        `  ${theme.fg("text", padRight(f.id, 20))}` +
        `${theme.fg(findingColor(f.status), padRight(f.status, 13))}` +
        `${theme.fg("muted", padRight(f.invariant || "-", 22))}` +
        `${theme.fg("accent", padRight(stepsStr, 16))}` +
        `${theme.fg("dim", casDisplay)}`;
      lines.push(truncateAnsi(row, width));
    }
  }

  // Iteration keep/revert history table
  lines.push("");
  lines.push(truncateAnsi(`  ${theme.fg("accent", theme.bold("Keep / Revert History"))}`, width));
  lines.push(truncateAnsi(`  ${theme.fg("borderMuted", "─".repeat(sepWidth))}`, width));
  if (state.iterations.length === 0) {
    lines.push(truncateAnsi(`  ${theme.fg("dim", "No hardening iterations evaluated yet.")}`, width));
  } else {
    const maxRows = options.maxHistoryRows ?? 6;
    const startIdx = maxRows > 0 ? Math.max(0, state.iterations.length - maxRows) : 0;
    if (startIdx > 0) {
      lines.push(
        truncateAnsi(`  ${theme.fg("dim", `… ${startIdx} earlier iteration(s)`)}`, width),
      );
    }
    const hHeader =
      `  ${theme.fg("muted", padRight("#", 4))}` +
      `${theme.fg("muted", padRight("action", 16))}` +
      `${theme.fg("muted", padRight("commit", 9))}` +
      `${theme.fg("muted", padRight("gate", 14))}` +
      `${theme.fg("muted", "description")}`;
    lines.push(truncateAnsi(hHeader, width));
    for (let i = startIdx; i < state.iterations.length; i++) {
      const it = state.iterations[i];
      const gateStr =
        it.testsPassed === false
          ? "tests FAIL"
          : `${it.cassettesPassed}/${it.cassettesChecked} pass`;
      const row =
        `  ${theme.fg("dim", padRight(String(it.iteration), 4))}` +
        `${theme.fg(actionColor(it.action), padRight(it.action, 16))}` +
        `${theme.fg("accent", padRight(it.commit || "-", 9))}` +
        `${theme.fg(it.action === "kept" || it.action === "kept_dry_run" ? "success" : "warning", padRight(gateStr, 14))}` +
        `${theme.fg("muted", it.description)}`;
      lines.push(truncateAnsi(row, width));
    }
  }

  // Optional frozen files section (shown in fullscreen dashboard)
  if (options.showFrozen) {
    const frozen = Object.values(state.frozenFiles);
    lines.push("");
    lines.push(truncateAnsi(`  ${theme.fg("accent", theme.bold("Pinned Frozen Files (SHA-256)"))}`, width));
    lines.push(truncateAnsi(`  ${theme.fg("borderMuted", "─".repeat(sepWidth))}`, width));
    if (frozen.length === 0) {
      lines.push(truncateAnsi(`  ${theme.fg("dim", "None pinned yet.")}`, width));
    } else {
      for (const rec of frozen) {
        lines.push(
          truncateAnsi(
            `  ${theme.fg("muted", padRight(rec.kind, 16))}` +
              `${theme.fg("dim", padRight(rec.sha256.slice(0, 12), 14))}` +
              `${theme.fg("text", rec.key)}`,
            width,
          ),
        );
      }
    }
  }

  return lines;
}

/**
 * Creates a width-caching Pi Component backed by a pure line-rendering function.
 */
export function createLinesComponent(renderFn: (width: number) => string[]): PiComponent {
  let cachedWidth: number | undefined;
  let cachedLines: string[] | undefined;
  return {
    render(width: number): readonly string[] {
      const w = Math.max(10, width);
      if (cachedLines && cachedWidth === w) return cachedLines;
      cachedWidth = w;
      cachedLines = renderFn(w).map((l) => truncateAnsi(l, w));
      return cachedLines;
    },
    invalidate(): void {
      cachedWidth = undefined;
      cachedLines = undefined;
    },
  };
}

/**
 * Fullscreen scrollable dashboard overlay for `/deeprel dashboard` and `ctrl+shift+alt+r`.
 */
export function createDashboardOverlay(
  getState: () => CampaignState,
  getRunningOp: () => string | null,
  tui: PiTUI,
  theme: PiTheme,
  keybindings: PiKeybindingsManager,
  done: (result: undefined) => void,
): PiComponent {
  let scrollOffset = 0;

  return {
    render(width: number): readonly string[] {
      const w = Math.max(24, width);
      const termH = process.stdout.rows || 36;
      const viewportRows = Math.max(6, termH - 4);
      const state = getState();
      const content = renderDashboardLines(state, w, theme, {
        maxHistoryRows: 0,
        showFrozen: true,
        runningOp: getRunningOp(),
      });

      const maxScroll = Math.max(0, content.length - viewportRows);
      if (scrollOffset > maxScroll) scrollOffset = maxScroll;
      if (scrollOffset < 0) scrollOffset = 0;

      const out: string[] = [];
      const title = state.config ? `deeprel: ${state.config.name}` : "deeprel dashboard";
      const fillLen = Math.max(0, w - 5 - visibleWidth(title));
      out.push(
        truncateAnsi(
          theme.fg("borderMuted", "───") +
            theme.fg("accent", ` ${title} `) +
            theme.fg("borderMuted", "─".repeat(fillLen)),
          w,
        ),
      );

      const visible = content.slice(scrollOffset, scrollOffset + viewportRows);
      for (const line of visible) {
        out.push(truncateAnsi(line, w));
      }
      for (let i = visible.length; i < viewportRows; i++) {
        out.push("");
      }

      const scrollInfo =
        content.length > viewportRows
          ? ` ${scrollOffset + 1}-${Math.min(scrollOffset + viewportRows, content.length)}/${content.length}`
          : "";
      const help = ` up/down/j/k scroll • esc/q close${scrollInfo} `;
      const footFill = Math.max(0, w - visibleWidth(help));
      out.push(
        truncateAnsi(
          theme.fg("borderMuted", "─".repeat(footFill)) + theme.fg("dim", help),
          w,
        ),
      );
      return out;
    },

    handleInput(data: string): void {
      const termH = process.stdout.rows || 36;
      const viewportRows = Math.max(6, termH - 4);
      if (keybindings.matches(data, "tui.select.cancel") || data === "q" || data === "\x1b") {
        done(undefined);
        return;
      }
      if (keybindings.matches(data, "tui.select.up") || data === "k") {
        scrollOffset = Math.max(0, scrollOffset - 1);
      } else if (keybindings.matches(data, "tui.select.down") || data === "j") {
        scrollOffset += 1;
      } else if (data === "u") {
        scrollOffset = Math.max(0, scrollOffset - viewportRows);
      } else if (data === "d") {
        scrollOffset += viewportRows;
      } else if (data === "g") {
        scrollOffset = 0;
      } else if (data === "G") {
        scrollOffset = Number.MAX_SAFE_INTEGER;
      } else {
        return;
      }
      tui.requestRender();
    },

    invalidate(): void {},
  };
}

/**
 * Concise tool-call renderer returning a Pi Component.
 */
export function renderToolCallComponent(
  toolName: string,
  args: Record<string, unknown> | undefined,
  theme: PiTheme,
): PiComponent {
  return createLinesComponent((width) => {
    const label = theme.fg("toolTitle", theme.bold(toolName));
    const summaryParts: string[] = [];
    if (args) {
      if (typeof args.name === "string" && args.name) summaryParts.push(args.name);
      if (typeof args.target === "string" && args.target) summaryParts.push(`target=${args.target}`);
      if (typeof args.cassette === "string" && args.cassette) summaryParts.push(`cassette=${args.cassette}`);
      if (typeof args.candidate === "string" && args.candidate) summaryParts.push(`candidate=${args.candidate}`);
      if (typeof args.kind === "string" && args.kind) summaryParts.push(`kind=${args.kind}`);
      if (typeof args.description === "string" && args.description) {
        summaryParts.push(args.description.slice(0, 60));
      }
      if (typeof args.max_iterations === "number") summaryParts.push(`max_iter=${args.max_iterations}`);
    }
    const suffix = summaryParts.length > 0 ? ` ${theme.fg("muted", summaryParts.join(" "))}` : "";
    return [truncateAnsi(label + suffix, width)];
  });
}

/**
 * Concise tool-result renderer returning a Pi Component (handles partial & expanded states).
 */
export function renderToolResultComponent(
  toolName: string,
  result: PiToolResult<Record<string, unknown>>,
  options: PiToolRenderOptions,
  theme: PiTheme,
  context?: PiToolRenderContext,
): PiComponent {
  return createLinesComponent((width) => {
    if (options.isPartial) {
      return [truncateAnsi(theme.fg("warning", `Running ${toolName}...`), width)];
    }
    const text = result.content[0]?.text ?? "";
    const firstLine = text.split("\n")[0] || `${toolName} complete`;
    const isErr = context?.isError ?? result.isError ?? false;
    const color: PiThemeColor = isErr ? "error" : "success";
    if (!options.expanded) {
      return [truncateAnsi(theme.fg(color, firstLine), width)];
    }
    const lines = text.split("\n").slice(0, 40);
    return lines.map((l, idx) =>
      truncateAnsi(idx === 0 ? theme.fg(color, l) : theme.fg("dim", l), width),
    );
  });
}

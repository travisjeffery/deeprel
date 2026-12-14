/**
 * Structural types for Pi extension APIs, deeprel CLI JSON schemas, and bounded
 * reliability campaign state. Kept dependency-free so this package remains
 * decoupled from the Go core and runnable directly under Node's TypeScript
 * loader as well as Pi's extension runtime.
 */

// ---------------------------------------------------------------------------
// Pi Extension Structural Types (compatible with @earendil-works/pi-coding-agent
// and @earendil-works/pi-tui without requiring runtime imports)
// ---------------------------------------------------------------------------

export type PiThemeColor =
  | "accent"
  | "border"
  | "borderAccent"
  | "borderMuted"
  | "success"
  | "error"
  | "warning"
  | "muted"
  | "dim"
  | "text"
  | "toolTitle"
  | "toolOutput";

export interface PiTheme {
  fg(color: PiThemeColor, text: string): string;
  bold(text: string): string;
}

export interface PiTUI {
  requestRender(): void;
}

export interface PiComponent {
  render(width: number): readonly string[];
  handleInput?(data: string): void;
  invalidate(): void;
  dispose?(): void;
}

export interface PiKeybindingsManager {
  matches(data: string, action: string): boolean;
}

export interface PiTextContent {
  type: "text";
  text: string;
}

export interface PiToolResult<TDetails = unknown> {
  content: PiTextContent[];
  details: TDetails;
  isError?: boolean;
}

export interface PiToolRenderOptions {
  expanded: boolean;
  isPartial: boolean;
}

export interface PiToolRenderContext {
  expanded?: boolean;
  isPartial?: boolean;
  isError?: boolean;
  durationMs?: number;
  keyHint?(keybinding: string, description: string): string;
}

export interface PiToolDefinition<TParams = Record<string, unknown>, TDetails = unknown> {
  name: string;
  label: string;
  description: string;
  promptSnippet?: string;
  promptGuidelines?: string[];
  parameters: Record<string, unknown>;
  executionMode?: "parallel" | "sequential";
  execute(
    toolCallId: string,
    params: TParams,
    signal: AbortSignal | undefined,
    onUpdate: ((partial: PiToolResult<TDetails>) => void) | undefined,
    ctx: PiExtensionContext,
  ): Promise<PiToolResult<TDetails>>;
  renderCall?(args: TParams, theme: PiTheme, context?: PiToolRenderContext): PiComponent;
  renderResult?(
    result: PiToolResult<TDetails>,
    options: PiToolRenderOptions,
    theme: PiTheme,
    context?: PiToolRenderContext,
  ): PiComponent;
}

export interface PiSessionEntry {
  type: string;
  customType?: string;
  data?: unknown;
  message?: {
    role?: string;
    toolName?: string;
    details?: unknown;
  };
}

export interface PiSessionManager {
  getBranch(): PiSessionEntry[];
  getEntries?(): PiSessionEntry[];
}

export interface PiOverlayOptions {
  width?: string | number;
  maxHeight?: string | number;
  anchor?: string;
}

export interface PiExtensionUIContext {
  notify(message: string, level?: "info" | "warning" | "error" | "success"): void;
  confirm(title: string, message: string): Promise<boolean>;
  setStatus(key: string, text: string | undefined): void;
  setWidget(
    key: string,
    content: string[] | ((tui: PiTUI, theme: PiTheme) => PiComponent) | undefined,
    options?: { placement?: "aboveEditor" | "belowEditor" },
  ): void;
  custom<T>(
    factory: (
      tui: PiTUI,
      theme: PiTheme,
      keybindings: PiKeybindingsManager,
      done: (result: T) => void,
    ) => PiComponent | Promise<PiComponent>,
    options?: { overlay?: boolean; overlayOptions?: PiOverlayOptions },
  ): Promise<T>;
}

export interface PiExtensionContext {
  cwd: string;
  hasUI: boolean;
  mode?: string;
  ui: PiExtensionUIContext;
  sessionManager: PiSessionManager;
}

export interface PiToolCallEvent {
  toolName: string;
  toolCallId?: string;
  input: Record<string, unknown>;
}

export interface PiToolCallBlockResult {
  block: true;
  reason?: string;
  terminate?: boolean;
}

export interface PiBeforeAgentStartEvent {
  systemPrompt: string;
}

export interface PiBeforeAgentStartResult {
  systemPrompt?: string;
}

export interface PiAutocompleteItem {
  value: string;
  label: string;
  description?: string;
}

export interface PiExtensionAPI {
  on(
    event: "session_start" | "session_tree" | "session_shutdown",
    handler: (event: Record<string, unknown>, ctx: PiExtensionContext) => Promise<void> | void,
  ): () => void;
  on(
    event: "tool_call",
    handler: (
      event: PiToolCallEvent,
      ctx: PiExtensionContext,
    ) => Promise<PiToolCallBlockResult | undefined> | PiToolCallBlockResult | undefined,
  ): () => void;
  on(
    event: "before_agent_start",
    handler: (
      event: PiBeforeAgentStartEvent,
      ctx: PiExtensionContext,
    ) => Promise<PiBeforeAgentStartResult | undefined> | PiBeforeAgentStartResult | undefined,
  ): () => void;
  registerTool<TParams = Record<string, unknown>, TDetails = unknown>(
    tool: PiToolDefinition<TParams, TDetails>,
  ): void;
  registerCommand(
    name: string,
    options: {
      description: string;
      getArgumentCompletions?: (prefix: string) => PiAutocompleteItem[] | null;
      handler: (args: string, ctx: PiExtensionContext) => Promise<void> | void;
    },
  ): void;
  registerShortcut(
    shortcut: string,
    options: {
      description?: string;
      handler: (ctx: PiExtensionContext) => Promise<void> | void;
    },
  ): void;
  appendEntry<T = unknown>(customType: string, data?: T): void;
}

// ---------------------------------------------------------------------------
// deeprel CLI Contract Types (mirrors internal/schema/*.go)
// ---------------------------------------------------------------------------

export const DEEPREL_EXIT = {
  PASS: 0,
  CONFIRMED: 1,
  ERROR: 2,
  INCONCLUSIVE: 3,
} as const;

export type VerdictStatus = "confirmed" | "refuted" | "inconclusive" | "error";

export interface ScanLocation {
  file: string;
  line: number;
  symbol?: string;
  snippet?: string;
}

export interface CassetteStep {
  op: string;
  key?: string;
  value?: string;
  kind?: string;
  at?: string;
  path?: string;
  bytes?: number;
  count?: number;
  timeout_ms?: number;
  generation?: number;
  args?: Record<string, string>;
}

export interface ScanCandidate {
  id: string;
  class: string;
  title: string;
  summary: string;
  severity: string;
  confidence: number;
  locations: ScanLocation[];
  sources: string[];
  invariant?: string;
  suggested_schedule?: CassetteStep[];
  evidence?: string[];
}

export interface ScanStats {
  files_scanned: number;
  go_files_parsed: number;
  js_files_scanned?: number;
  ts_files_scanned?: number;
  systemd_files_scanned?: number;
  config_files_scanned?: number;
  raw_findings: number;
  clustered_count: number;
  skipped_files?: number;
}

export interface ScanReport {
  schema: 1;
  kind: "reliability-scan";
  target: string;
  provider: string;
  includes?: string[];
  candidates: ScanCandidate[];
  stats: ScanStats;
}

export interface InitTargetReport {
  schema: 1;
  kind: "deeprel-init-target";
  name: string;
  adapter: string;
  detected_from?: string;
  repo: string;
  out_dir: string;
  manifest_path: string;
  cassettes: string[];
  readme_path?: string;
  commands?: Record<string, string>;
}

export interface ShrinkStats {
  original_steps: number;
  shrunk_steps: number;
  evaluations: number;
  reductions: number;
  one_minimal: boolean;
}

export interface FaultEvent {
  step_index: number;
  kind: string;
  at?: string;
  path?: string;
  triggered: boolean;
  detail?: string;
}

export interface Observation {
  schema: 1;
  kind: "deeprel-observation";
  fixture?: string;
  invariant?: string;
  exercised: boolean;
  metrics?: Record<string, number>;
  facts?: Record<string, unknown>;
}

export interface Violation {
  invariant: string;
  rule: string;
  expected: string;
  actual: string;
  message: string;
}

export interface Verdict {
  schema: 1;
  kind: "reliability-verdict";
  status: VerdictStatus;
  exit_code: number;
  fixture?: string;
  candidate_id?: string;
  cassette_id?: string;
  invariant?: string;
  summary: string;
  violations?: Violation[];
  observation?: Observation;
  shrink?: ShrinkStats;
  faults_applied?: FaultEvent[];
  error_detail?: string;
  duration_ms: number;
}

export interface FixIteration {
  iteration: number;
  patch_summary: string;
  action: string;
  tests_passed: boolean;
  test_detail?: string;
  verdicts?: Verdict[];
  reason: string;
}

export interface FixReport {
  schema: 1;
  kind: "reliability-fix-report";
  target: string;
  provider: string;
  dry_run: boolean;
  applied: boolean;
  succeeded: boolean;
  exit_code: number;
  max_iters: number;
  iterations: FixIteration[];
  summary: string;
}

export interface SummaryReport {
  schema: 1;
  kind: "reliability-report";
  scan?: ScanReport;
  verdicts?: Verdict[];
  fix?: FixReport;
  confirmed_count: number;
  refuted_count: number;
  inconclusive_count: number;
  error_count: number;
  exit_code: number;
  summary: string;
}

export interface CassetteDocument {
  schema: 1;
  steps: CassetteStep[];
  id?: string;
  seed?: number;
  candidate_id?: string;
  fixture?: string;
  target?: {
    path?: string;
    mode?: string;
    args?: string[];
  };
  oracle?: {
    invariant: string;
    require_fault_triggered?: boolean;
    assertions?: Array<Record<string, unknown>>;
  };
  shrink?: ShrinkStats;
  metadata?: Record<string, string>;
}

// ---------------------------------------------------------------------------
// Bounded Reliability Campaign State & Ledger Types
// ---------------------------------------------------------------------------

export type CampaignPhase =
  | "idle"
  | "initialized"
  | "scanned"
  | "verified"
  | "shrunk"
  | "hardening"
  | "completed"
  | "budget_exhausted"
  | "stopped";

export interface GitBaseline {
  isGitRepo: boolean;
  repoRoot?: string;
  cwdPrefixInGit?: string;
  branch?: string;
  headSha?: string;
  hasCommits: boolean;
  cleanAtInit: boolean;
  dirtyPathsAtInit: string[];
  preExistingUntracked: string[];
  canCommit: boolean;
  canRevert: boolean;
}

export interface CampaignConfig {
  name: string;
  target: string;
  mode?: string;
  maxIterations: number;
  maxSteps: number;
  stepTimeoutSeconds: number;
  deeprelBin: string;
  testCmd?: string[];
  allowDirty: boolean;
  autoCommit: boolean;
  frozenPaths: string[];
  stateDir: string;
  createdAt: string;
}

export type FrozenFileKind =
  | "manifest"
  | "cassette"
  | "shrunk_cassette"
  | "schema1"
  | "frozen_path";

export interface FrozenFileRecord {
  /** Workspace-relative POSIX path when inside workspace, else canonical abs path. */
  key: string;
  absPath: string;
  insideWorkspace: boolean;
  sha256: string;
  kind: FrozenFileKind;
  pinnedAt: string;
}

export type FindingStatus = "confirmed" | "refuted" | "inconclusive" | "error" | "fixed";

export interface FindingRecord {
  id: string;
  candidateId?: string;
  cassettePath: string;
  shrunkCassettePath?: string;
  schema1Path?: string;
  invariant?: string;
  fixture?: string;
  status: FindingStatus;
  originalSteps?: number;
  shrunkSteps?: number;
  oneMinimal?: boolean;
  lastVerdictPath?: string;
  lastSummary: string;
  violations: Violation[];
  updatedAt: string;
}

export type IterationAction =
  | "kept"
  | "kept_dry_run"
  | "reverted"
  | "failed_no_revert"
  | "blocked_tamper"
  | "fix_cli";

export interface IterationVerdictSummary {
  findingId: string;
  cassettePath: string;
  status: VerdictStatus;
  exitCode: number;
  summary: string;
}

export interface IterationRecord {
  iteration: number;
  description: string;
  action: IterationAction;
  commit?: string;
  appliedUncommitted?: boolean;
  changedFiles: string[];
  testsPassed?: boolean;
  testExitCode?: number | null;
  cassettesChecked: number;
  cassettesPassed: number;
  verdicts: IterationVerdictSummary[];
  reason: string;
  durationMs: number;
  timestamp: string;
}

export interface CampaignState {
  version: 1;
  phase: CampaignPhase;
  config: CampaignConfig | null;
  git: GitBaseline | null;
  stepsUsed: number;
  iterationsUsed: number;
  scanReportPath?: string;
  scanCandidateCount: number;
  initTargetReport?: InitTargetReport;
  protectedUntracked: string[];
  findings: Record<string, FindingRecord>;
  frozenFiles: Record<string, FrozenFileRecord>;
  verdictPaths: string[];
  fixReportPath?: string;
  lastReportPath?: string;
  iterations: IterationRecord[];
  lastError?: string;
  stoppedReason?: string;
}

export type CampaignLedgerEntry =
  | {
      type: "config";
      timestamp: string;
      config: CampaignConfig;
      git: GitBaseline;
      frozenFiles: FrozenFileRecord[];
    }
  | {
      type: "scan";
      timestamp: string;
      reportPath: string;
      candidateCount: number;
      filesScanned: number;
    }
  | {
      type: "init_target";
      timestamp: string;
      report: InitTargetReport;
      updatedTarget?: string;
      frozenFiles: FrozenFileRecord[];
      protectedUntracked: string[];
    }
  | {
      type: "verify";
      timestamp: string;
      finding: FindingRecord;
      verdictPath: string;
      frozenFiles: FrozenFileRecord[];
    }
  | {
      type: "shrink";
      timestamp: string;
      finding: FindingRecord;
      frozenFiles: FrozenFileRecord[];
    }
  | {
      type: "replay";
      timestamp: string;
      cassettePath: string;
      verdictPath: string;
      status: VerdictStatus;
      exitCode: number;
      summary: string;
      emittedTestPath?: string;
    }
  | {
      type: "iteration";
      timestamp: string;
      record: IterationRecord;
      fixedFindingIds: string[];
      verdictPaths: string[];
      frozenFiles: FrozenFileRecord[];
      protectedUntracked?: string[];
      nextPhase: CampaignPhase;
    }
  | {
      type: "fix";
      timestamp: string;
      reportPath: string;
      record: IterationRecord;
      iterationsConsumed: number;
      fixedFindingIds: string[];
      nextPhase: CampaignPhase;
    }
  | {
      type: "report";
      timestamp: string;
      reportPath: string;
      summary: string;
    }
  | {
      type: "stop";
      timestamp: string;
      reason: string;
    };

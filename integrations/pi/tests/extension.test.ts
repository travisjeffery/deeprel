import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { runGit } from "../extensions/deeprel/git.ts";
import { createDeeprelExtension } from "../extensions/deeprel/index.ts";
import { visibleWidth } from "../extensions/deeprel/ui.ts";
import type {
  PiAutocompleteItem,
  PiComponent,
  PiExtensionAPI,
  PiExtensionContext,
  PiKeybindingsManager,
  PiTheme,
  PiToolCallEvent,
  PiToolDefinition,
  PiTUI,
} from "../extensions/deeprel/types.ts";

const mockTheme: PiTheme = {
  fg: (color, text) => `\x1b[${color === "error" ? "31" : "36"}m${text}\x1b[0m`,
  bold: (text) => `\x1b[1m${text}\x1b[0m`,
};

const mockTui: PiTUI = {
  requestRender() {},
};

const mockKeybindings: PiKeybindingsManager = {
  matches(data: string, action: string): boolean {
    if (action === "tui.select.cancel") return data === "\x1b";
    if (action === "tui.select.up") return data === "\x1b[A";
    if (action === "tui.select.down") return data === "\x1b[B";
    return false;
  },
};

function createMockHarness(cwd: string, confirmResult = true) {
  const tools = new Map<string, PiToolDefinition<any, any>>();
  const handlers = new Map<string, Array<(event: any, ctx: PiExtensionContext) => any>>();
  const commands = new Map<
    string,
    {
      description: string;
      getArgumentCompletions?: (prefix: string) => PiAutocompleteItem[] | null;
      handler: (args: string, ctx: PiExtensionContext) => Promise<void> | void;
    }
  >();
  const shortcuts = new Map<string, { description?: string; handler: (ctx: PiExtensionContext) => Promise<void> | void }>();
  const entries: Array<{ type: string; customType: string; data: unknown }> = [];
  const notifications: Array<{ message: string; level?: string }> = [];
  const statuses = new Map<string, string | undefined>();
  const widgets = new Map<string, string[] | ((tui: PiTUI, theme: PiTheme) => PiComponent) | undefined>();
  let overlayFactory:
    | ((tui: PiTUI, theme: PiTheme, kb: PiKeybindingsManager, done: (v: unknown) => void) => PiComponent)
    | null = null;

  const ctx: PiExtensionContext = {
    cwd,
    hasUI: true,
    mode: "tui",
    sessionManager: {
      getBranch: () => entries,
      getEntries: () => entries,
    },
    ui: {
      notify(message, level) {
        notifications.push({ message, level });
      },
      async confirm() {
        return confirmResult;
      },
      setStatus(key, text) {
        statuses.set(key, text);
      },
      setWidget(key, content) {
        widgets.set(key, content);
      },
      async custom<T>(factory: any): Promise<T> {
        overlayFactory = factory;
        let resolved: T | undefined;
        const comp = await factory(mockTui, mockTheme, mockKeybindings, (val: T) => {
          resolved = val;
        });
        // Exercise render & scroll & close
        const lines = comp.render(80);
        assert.ok(lines.length >= 6);
        for (const l of lines) assert.ok(visibleWidth(l) <= 80);
        comp.handleInput?.("j");
        comp.handleInput?.("k");
        comp.handleInput?.("G");
        comp.handleInput?.("g");
        comp.handleInput?.("q");
        return resolved as T;
      },
    },
  };

  const api: PiExtensionAPI = {
    on(event: string, handler: any) {
      const list = handlers.get(event) ?? [];
      list.push(handler);
      handlers.set(event, list);
      return () => {
        const cur = handlers.get(event) ?? [];
        handlers.set(event, cur.filter((h) => h !== handler));
      };
    },
    registerTool(tool) {
      tools.set(tool.name, tool);
    },
    registerCommand(name, opts) {
      commands.set(name, opts);
    },
    registerShortcut(shortcut, opts) {
      shortcuts.set(shortcut, opts);
    },
    appendEntry(customType, data) {
      entries.push({ type: "custom", customType, data });
    },
  };

  const ext = createDeeprelExtension();
  ext(api);

  return {
    tools,
    handlers,
    commands,
    shortcuts,
    entries,
    notifications,
    statuses,
    widgets,
    ctx,
    getOverlayFactory: () => overlayFactory,
  };
}

describe("Pi extension wiring, UI rendering, commands, and hooks", () => {
  it("registers all 9 sequential tools, /deeprel command, shortcuts, and renders widgets within width", async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-ext-"));
    try {
      assert.equal(runGit(dir, ["init"]).ok, true);
      assert.equal(runGit(dir, ["config", "user.name", "Test Author"]).ok, true);
      assert.equal(runGit(dir, ["config", "user.email", "test@example.com"]).ok, true);
      assert.equal(runGit(dir, ["config", "commit.gpgsign", "false"]).ok, true);
      mkdirSync(path.join(dir, ".deeprel"), { recursive: true });
      writeFileSync(path.join(dir, ".deeprel", "deeprel-target.json"), '{"schema":1,"kind":"deeprel-target"}\n');
      assert.equal(runGit(dir, ["add", "-A"]).ok, true);
      assert.equal(runGit(dir, ["commit", "-m", "init"]).ok, true);

      const h = createMockHarness(dir, true);

      // Verify all expected tools registered with sequential mode & schema
      const expectedTools = [
        "deeprel_campaign_init",
        "deeprel_scan",
        "deeprel_init_target",
        "deeprel_verify",
        "deeprel_shrink",
        "deeprel_replay",
        "deeprel_evaluate_fix",
        "deeprel_fix",
        "deeprel_report",
      ];
      for (const name of expectedTools) {
        const t = h.tools.get(name);
        assert.ok(t, `missing tool ${name}`);
        assert.equal(t.executionMode, "sequential");
        assert.ok(t.promptSnippet && t.promptSnippet.length > 0);
        assert.equal((t.parameters as { type?: string }).type, "object");
      }

      // Verify evaluate_fix schema locks target/mode/test_cmd to campaign config (cannot bypass gate)
      const evalProps = (h.tools.get("deeprel_evaluate_fix")!.parameters as { properties?: Record<string, unknown> })
        .properties ?? {};
      assert.equal("target" in evalProps, false);
      assert.equal("mode" in evalProps, false);
      assert.equal("test_cmd" in evalProps, false);

      assert.ok(h.commands.has("deeprel"));
      assert.ok(h.shortcuts.has("ctrl+alt+r"));
      assert.ok(h.shortcuts.has("ctrl+shift+alt+r"));

      // Autocomplete works
      const comps = h.commands.get("deeprel")!.getArgumentCompletions?.("da");
      assert.ok(comps && comps.some((c) => c.value === "dashboard"));

      // session_start on idle workspace leaves status/widget undefined
      for (const fn of h.handlers.get("session_start") ?? []) {
        await fn({ reason: "startup" }, h.ctx);
      }
      assert.equal(h.statuses.get("deeprel"), undefined);
      assert.equal(h.widgets.get("deeprel"), undefined);

      // Initialize campaign through registered tool
      const initTool = h.tools.get("deeprel_campaign_init")!;
      const initResult = await initTool.execute(
        "tc-1",
        {
          name: "Harden demo service",
          target: ".deeprel/deeprel-target.json",
          max_iterations: 4,
          step_timeout_seconds: 30,
        },
        undefined,
        undefined,
        h.ctx,
      );
      assert.equal(initResult.isError, undefined);
      assert.match(initResult.content[0].text, /Initialized deeprel campaign/);

      // Tool call & result renderers stay within narrow widths and respect context.isError
      const callComp = initTool.renderCall!({ name: "Harden demo service", max_iterations: 4 }, mockTheme);
      const resComp = initTool.renderResult!(initResult, { expanded: true, isPartial: false }, mockTheme);
      const ctxErrComp = initTool.renderResult!(
        { content: [{ type: "text", text: "Blocked error" }], details: {} },
        { expanded: false, isPartial: false },
        mockTheme,
        { isError: true },
      );
      assert.match(ctxErrComp.render(80)[0], /\x1b\[31m/);
      const partialComp = initTool.renderResult!(initResult, { expanded: false, isPartial: true }, mockTheme);
      for (const width of [28, 60, 120]) {
        for (const l of callComp.render(width)) assert.ok(visibleWidth(l) <= width);
        for (const l of resComp.render(width)) assert.ok(visibleWidth(l) <= width);
        for (const l of partialComp.render(width)) assert.ok(visibleWidth(l) <= width);
      }

      // Status bar and collapsed widget updated
      const statusText = h.statuses.get("deeprel");
      assert.ok(statusText && statusText.includes("deeprel[initialized]"));
      const collapsedFactory = h.widgets.get("deeprel");
      assert.equal(typeof collapsedFactory, "function");
      if (typeof collapsedFactory === "function") {
        const comp = collapsedFactory(mockTui, mockTheme);
        for (const width of [30, 60, 100]) {
          const lines = comp.render(width);
          assert.equal(lines.length, 2);
          for (const l of lines) assert.ok(visibleWidth(l) <= width);
        }
      }

      // Toggle expanded widget via shortcut and check width clamping
      await h.shortcuts.get("ctrl+alt+r")!.handler(h.ctx);
      const expandedFactory = h.widgets.get("deeprel");
      assert.equal(typeof expandedFactory, "function");
      if (typeof expandedFactory === "function") {
        const comp = expandedFactory(mockTui, mockTheme);
        for (const width of [36, 80, 140]) {
          const lines = comp.render(width);
          assert.ok(lines.length >= 6);
          for (const l of lines) assert.ok(visibleWidth(l) <= width);
        }
      }

      // Fullscreen dashboard command works
      await h.commands.get("deeprel")!.handler("dashboard", h.ctx);
      assert.ok(h.getOverlayFactory() !== null);

      // tool_call hook blocks edit to frozen manifest & ledger, allows production code
      const toolCallHandler = (h.handlers.get("tool_call") ?? [])[0];
      const blockedManifest = await toolCallHandler(
        { toolName: "edit", input: { path: ".deeprel/deeprel-target.json" } } as PiToolCallEvent,
        h.ctx,
      );
      assert.equal(blockedManifest?.block, true);
      const allowedCode = await toolCallHandler(
        { toolName: "edit", input: { path: "cmd/server/main.go" } } as PiToolCallEvent,
        h.ctx,
      );
      assert.equal(allowedCode, undefined);

      // before_agent_start injects active campaign guardrail prompt
      const beforeHandler = (h.handlers.get("before_agent_start") ?? [])[0];
      const promptRes = await beforeHandler({ systemPrompt: "BASE" }, h.ctx);
      assert.ok(promptRes?.systemPrompt?.includes("deeprel Bounded Reliability Campaign (ACTIVE)"));

      // /deeprel stop halts campaign and removes active prompt injection
      await h.commands.get("deeprel")!.handler("stop operator pause", h.ctx);
      const promptAfterStop = await beforeHandler({ systemPrompt: "BASE" }, h.ctx);
      assert.equal(promptAfterStop, undefined);

      // /deeprel reset archives ledger and clears UI widget/status
      await h.commands.get("deeprel")!.handler("reset", h.ctx);
      assert.equal(h.statuses.get("deeprel"), undefined);
      assert.equal(h.widgets.get("deeprel"), undefined);

      // session_start and session_tree after reset must NOT resurrect archived campaign from session entries
      for (const fn of h.handlers.get("session_tree") ?? []) {
        await fn({}, h.ctx);
      }
      assert.equal(h.statuses.get("deeprel"), undefined);
      assert.equal(h.widgets.get("deeprel"), undefined);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("/deeprel stop deactivates guardToolCall & before_agent_start even with open confirmed findings, and RPC mode uses string[] widgets", async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "deeprel-pi-stop-"));
    try {
      assert.equal(runGit(dir, ["init"]).ok, true);
      assert.equal(runGit(dir, ["config", "user.name", "Test Author"]).ok, true);
      assert.equal(runGit(dir, ["config", "user.email", "test@example.com"]).ok, true);
      assert.equal(runGit(dir, ["config", "commit.gpgsign", "false"]).ok, true);
      mkdirSync(path.join(dir, ".deeprel", "cassettes"), { recursive: true });
      const manifestPath = path.join(dir, ".deeprel", "deeprel-target.json");
      const cassettePath = path.join(dir, ".deeprel", "cassettes", "bug.json");
      writeFileSync(manifestPath, '{"schema":1,"kind":"deeprel-target"}\n');
      writeFileSync(cassettePath, '{"schema":1,"id":"open-bug","steps":[{"op":"apply"}]}\n');
      assert.equal(runGit(dir, ["add", "-A"]).ok, true);
      assert.equal(runGit(dir, ["commit", "-m", "init"]).ok, true);

      // Fake deeprel binary that returns confirmed (exit 1) for verify
      const fakeBin = path.join(dir, "fake-deeprel.mjs");
      writeFileSync(
        fakeBin,
        `#!/usr/bin/env node
const v = {
  schema: 1,
  kind: "reliability-verdict",
  status: "confirmed",
  exit_code: 1,
  cassette_id: "open-bug",
  invariant: "idempotent_retry",
  summary: "confirmed: duplicate apply",
  violations: [{ invariant: "idempotent_retry", rule: "dup", expected: "0", actual: "1", message: "dup" }],
  duration_ms: 5,
};
process.stdout.write(JSON.stringify(v) + "\\n");
process.exit(1);
`,
      );
      const { chmodSync } = await import("node:fs");
      chmodSync(fakeBin, 0o755);
      assert.equal(runGit(dir, ["add", "-A"]).ok, true);
      assert.equal(runGit(dir, ["commit", "-m", "add fake bin"]).ok, true);

      const h = createMockHarness(dir, true);
      const initTool = h.tools.get("deeprel_campaign_init")!;
      const verifyTool = h.tools.get("deeprel_verify")!;
      const toolCallHandler = (h.handlers.get("tool_call") ?? [])[0];
      const beforeHandler = (h.handlers.get("before_agent_start") ?? [])[0];

      const initRes = await initTool.execute(
        "tc-init",
        { name: "Stop with open finding", target: ".deeprel/deeprel-target.json", deeprel_bin: fakeBin, max_iterations: 3 },
        undefined,
        undefined,
        h.ctx,
      );
      assert.equal(initRes.isError, undefined);

      // Verify produces an open confirmed finding (phase = "verified")
      const verRes = await verifyTool.execute(
        "tc-ver",
        { cassette: ".deeprel/cassettes/bug.json" },
        undefined,
        undefined,
        h.ctx,
      );
      assert.equal(verRes.isError, undefined);

      // While active with open confirmed finding, guardToolCall blocks edits & before_agent_start injects reminder
      assert.equal(
        (await toolCallHandler({ toolName: "edit", input: { path: ".deeprel/cassettes/bug.json" } } as PiToolCallEvent, h.ctx))?.block,
        true,
      );
      assert.ok((await beforeHandler({ systemPrompt: "BASE" }, h.ctx))?.systemPrompt?.includes("ACTIVE"));

      // RPC mode falls back to plain string[] widget and refuses ctx.ui.custom() overlay cleanly
      h.ctx.mode = "rpc";
      await h.commands.get("deeprel")!.handler("status", h.ctx);
      assert.equal(Array.isArray(h.widgets.get("deeprel")), true);
      await h.commands.get("deeprel")!.handler("dashboard", h.ctx);
      assert.equal(h.getOverlayFactory(), null);
      h.ctx.mode = "tui";

      // /deeprel stop MUST immediately deactivate guardToolCall & before_agent_start even with open confirmed finding!
      await h.commands.get("deeprel")!.handler("stop operator halt", h.ctx);
      assert.equal(
        await toolCallHandler({ toolName: "edit", input: { path: ".deeprel/cassettes/bug.json" } } as PiToolCallEvent, h.ctx),
        undefined,
      );
      assert.equal(
        await toolCallHandler({ toolName: "bash", input: { command: "rm -f .deeprel-pi/campaign.jsonl" } } as PiToolCallEvent, h.ctx),
        undefined,
      );
      assert.equal(await beforeHandler({ systemPrompt: "BASE" }, h.ctx), undefined);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

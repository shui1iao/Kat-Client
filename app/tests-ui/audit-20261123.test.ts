import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  InvalidReplyError,
  normalizeConnLogs,
  captureCloseTargets,
  normalizeConnections,
  normalizeDNSLogs,
  normalizeDNSQuery,
  normalizeKernelLogs,
  normalizePreview,
  normalizeResources,
  normalizeStatus,
  normalizeTargetPreview,
} from "../src/client/normalize.ts";
import { byteAxis } from "../src/charts/scale.ts";
import {
  HIDDEN_POLL_MS,
  MAIN_WINDOW_SHOWN_EVENT,
  MEMORY_DISPLAY_INTERVAL_MS,
  applyMainWindowHidden,
  nextMemoryDisplay,
  currentMemoryRead,
  type MemoryDisplayState,
} from "../src/client/useClient.ts";
import { errorText } from "../src/lib/errors.ts";

test("normalizeStatus guards Go null slices and malformed nested arrays without crashing", () => {
  const s = normalizeStatus({
    runtime: { state: "running" },
    probe_round: { done: 1, total: 2, names: null },
    probe_group_rounds: { Main: { done: 0, total: 1, names: null } },
    groups: [{ name: "Main", members: null }, null, "bad"],
    nodes: null,
    providers: null,
    traffic: {
      daily: [{ date: "2026-11-23", domains: null }],
      hourly: null,
      domains: null,
      groups: null,
      rule_targets: null,
      rules: null,
    },
    connections: {
      active: null,
      items: [{ id: "1", chain: null }],
    },
  });
  assert.deepEqual(s.probe_round?.names, []);
  assert.deepEqual(s.probe_group_rounds?.Main?.names, []);
  assert.equal(s.groups.length, 1);
  assert.deepEqual(s.groups[0].members, []);
  assert.deepEqual(s.nodes, []);
  assert.deepEqual(s.providers, []);
  assert.deepEqual(s.traffic.daily[0].domains, []);
  assert.deepEqual(s.traffic.hourly, []);
  assert.deepEqual(s.traffic.domains, []);
  assert.deepEqual(s.traffic.groups, []);
  assert.deepEqual(s.traffic.rule_targets, []);
  assert.deepEqual(s.traffic.rules, []);
  assert.deepEqual(s.connections.items[0].chain, []);
  assert.throws(() => normalizeStatus(null), InvalidReplyError);
});

test("normalize helpers guard connections, logs, dns, resources, target preview and subscription preview", () => {
  const conn = normalizeConnections({ active: [{ id: "1", chain: null }], closed: null, total: null });
  assert.deepEqual(conn.active[0].chain, []);
  assert.deepEqual(conn.closed, []);

  assert.deepEqual(normalizeConnLogs({ instance: 1, entries: [{ chain: null }], next_seq: 1, dropped: 0 }).entries[0].chain, []);
  assert.deepEqual(normalizeDNSLogs({ instance: 1, entries: [{ addresses: null }], next_seq: 1, dropped: 0 }).entries[0].addresses, []);
  assert.deepEqual(normalizeKernelLogs({ instance: 1, entries: null, next_seq: 0, dropped: 0 }).entries, []);
  assert.deepEqual(normalizeResources({ items: null }).items, []);
  assert.deepEqual(normalizeDNSQuery({ addresses: null }).addresses, []);

  const tp = normalizeTargetPreview({ target: { addresses: null }, chain: null, matched: { rule: "FINAL" } });
  assert.deepEqual(tp.target.addresses, []);
  assert.deepEqual(tp.chain, []);

  const sp = normalizePreview({ counts: null, changes: null, issues: null });
  assert.deepEqual(sp.changes, []);
  assert.deepEqual(sp.issues, []);
});

test("byteAxis never produces fractional byte ticks like 0.5 B on empty or tiny values", () => {
  const empty = byteAxis([0, 0, 0]);
  assert.equal(empty.empty, true);
  assert.ok(empty.ticks.every((t) => Number.isInteger(t)), `expected integer byte ticks, got ${empty.ticks}`);

  const tiny = byteAxis([1, 2]);
  assert.equal(tiny.empty, false);
  assert.ok(tiny.ticks.every((t) => Number.isInteger(t)), `expected integer byte ticks, got ${tiny.ticks}`);
});

test("main window hidden state toggles dataset and uses throttled hidden poll interval", () => {
  assert.ok(HIDDEN_POLL_MS >= 5000);
  const root = { dataset: {} as Record<string, string | undefined> };
  applyMainWindowHidden(true, root);
  assert.equal(root.dataset.katWindowHidden, "true");
  applyMainWindowHidden(false, root);
  assert.equal(root.dataset.katWindowHidden, undefined);
  assert.equal(typeof MAIN_WINDOW_SHOWN_EVENT, "string");
});

test("ErrorBoundary keeps window controls and sanitizes fault summaries", () => {
  const summary = errorText(new Error("failed fetching https://example.com/sub?token=secret123\nline2")).replace(/\s+/g, " ").trim();
  assert.ok(!summary.includes("secret123"), "errorText must redact URL credentials/query");
  assert.ok(!summary.includes("\n"), "summary must stay single-line");

  const appSrc = fs.readFileSync("src/App.tsx", "utf8");
  assert.match(appSrc, /<ErrorBoundary\s+scope="page"/, "App must wrap page body in page-scoped ErrorBoundary");
  const ebSrc = fs.readFileSync("src/components/ErrorBoundary.tsx", "utf8");
  assert.match(ebSrc, /export function faultSummary/, "ErrorBoundary must export faultSummary");
  assert.match(ebSrc, /act\(['"]minimize['"]\)/, "AppFault fallback must keep minimize control");
  assert.match(ebSrc, /act\(['"]close['"]\)/, "AppFault fallback must keep close control");
});

test("CSS preserves standard backdrop-filter declarations and one Select owns listbox keyboard nav", () => {
  const css = ["src/design/components.css", "src/design/shell.css", "src/design/pages.css"]
    .map((f) => fs.readFileSync(f, "utf8"))
    .join("\n");
  const matches = css.match(/(?<!-webkit-)backdrop-filter\s*:/g) ?? [];
  assert.ok(matches.length >= 5, `expected >= 5 standard backdrop-filter rules, found ${matches.length}`);

  const sideSrc = fs.readFileSync("src/components/SideControls.tsx", "utf8");
  const uiSrc = fs.readFileSync("src/components/ui.tsx", "utf8");
  for (const key of [/ArrowDown/, /ArrowUp/, /Escape/, /'Home'/, /'End'/]) assert.match(uiSrc, key);
  // The sidebar menus are the shared Select, not copies of it.
  assert.match(sideSrc, /<Select\b/);
  assert.doesNotMatch(sideSrc, /createPortal|role="listbox"/);
});

test("captureCloseTargets freezes connection_instance and deduplicated member_ids, refusing legacy snapshots", () => {
  const reply = normalizeConnections({
    connection_instance: "inst-42",
    active: [
      { id: 10, member_ids: [10, 11], chain: ["Final"] },
      { id: 12, member_ids: [11, 12], chain: ["Final"] },
    ],
    closed: [],
    total: 3,
  });
  assert.equal(reply.connection_instance, "inst-42");
  const frozen = captureCloseTargets(reply, reply.active);
  assert.deepEqual(frozen, { connection_instance: "inst-42", ids: [10, 11, 12] });

  // Missing connection_instance or member_ids (e.g. legacy core or status summary) must refuse exact close.
  assert.equal(captureCloseTargets({ active: reply.active, closed: [], total: 2 }, reply.active), null);
  assert.equal(captureCloseTargets(reply, [{ member_ids: undefined }]), null);
  assert.equal(captureCloseTargets(reply, [{ member_ids: [] }]), null);

  // A later refresh or an added member cannot widen a captured close operation.
  reply.active[0].member_ids!.push(13);
  reply.connection_instance = 'other-instance';
  assert.deepEqual(frozen, { connection_instance: 'inst-42', ids: [10, 11, 12] });
  // geometry-gate.mjs also checks the actual request at the mock IPC boundary.
});

test("memory samples must belong to this visible beat, not a pre-hide or late reply", () => {
  const read = { at: 1000, epoch: 2 };
  assert.equal(currentMemoryRead(read, 2000, 2), true);
  assert.equal(currentMemoryRead(read, 2000, 3), false);
  assert.equal(currentMemoryRead(read, 4000, 2), false);
  assert.equal(currentMemoryRead(read, 999, 2), false);
});

test("nextMemoryDisplay keeps memory_bytes on an independent ~2s cadence without delaying probe/status updates", () => {
  const mkStatus = (
    state: "running" | "stopped" | "starting" | "error",
    memoryBytes: number | null,
    pid: number | null = 1001,
    probeDone = 0,
  ) =>
    normalizeStatus({
      runtime: { state, core_version: "0.8.34", uptime_ms: 5000, pid, memory_bytes: memoryBytes },
      probe_round: { id: "r1", done: probeDone, total: 10, names: ["A"] },
      mode: "rule",
      groups: [],
      nodes: [{ name: "A", type: "ss", probe_ms: 42 + probeDone }],
      traffic: {},
      connections: {},
      providers: [],
    });

  let state: MemoryDisplayState = { value: null, at: 0, pid: null };

  // First running reading displays immediately
  let r = nextMemoryDisplay(state, mkStatus("running", 24_000_000, 1001, 1), 10_000);
  state = r.state;
  assert.equal(r.status.runtime.memory_bytes, 24_000_000);
  assert.equal(r.status.probe_round?.done, 1);

  // Rapid 250ms probe polls keep memory stable while preserving fresh probe progress & latency
  for (let i = 1; i <= 7; i++) {
    const t = 10_000 + i * 250; // 10250..11750 (< 10000 + 1800)
    r = nextMemoryDisplay(state, mkStatus("running", 24_000_000 + i * 900_000, 1001, 1 + i), t);
    state = r.state;
    assert.equal(r.status.runtime.memory_bytes, 24_000_000, `t=${t} should keep throttled memory`);
    assert.equal(r.status.probe_round?.done, 1 + i, "probe progress must still update immediately");
    assert.equal(r.status.nodes[0]?.probe_ms, 42 + 1 + i, "node latency must still update immediately");
  }

  // At ~2s (including slight timer jitter >= MEMORY_DISPLAY_INTERVAL_MS), memory refreshes once
  r = nextMemoryDisplay(state, mkStatus("running", 29_500_000, 1001, 9), 10_000 + MEMORY_DISPLAY_INTERVAL_MS);
  state = r.state;
  assert.equal(r.status.runtime.memory_bytes, 29_500_000);

  // PID change (core restart) updates immediately without waiting 2s
  r = nextMemoryDisplay(state, mkStatus("running", 18_200_000, 2002, 0), 10_000 + MEMORY_DISPLAY_INTERVAL_MS + 200);
  state = r.state;
  assert.equal(r.status.runtime.memory_bytes, 18_200_000);
  assert.equal(state.pid, 2002);

  // Clock moved backwards recovers immediately instead of stalling
  r = nextMemoryDisplay(state, mkStatus("running", 19_000_000, 2002, 0), 5_000);
  state = r.state;
  assert.equal(r.status.runtime.memory_bytes, 19_000_000);

  // Non-running state clears cached memory immediately
  r = nextMemoryDisplay(state, mkStatus("stopped", null, null, 0), 5_100);
  state = r.state;
  assert.equal(state.value, null);
  assert.equal(r.status.runtime.memory_bytes, null);

  // Next running reading after stop displays immediately
  r = nextMemoryDisplay(state, mkStatus("running", 21_000_000, 3003, 0), 5_300);
  state = r.state;
  assert.equal(r.status.runtime.memory_bytes, 21_000_000);
});

test("fixed-geometry secondary modals, popovers, table cards and zero scale/undefined-var regressions", () => {
  const tokens = fs.readFileSync(new URL("../src/design/tokens.css", import.meta.url), "utf8");
  const comps = fs.readFileSync(new URL("../src/design/components.css", import.meta.url), "utf8");
  const pages = fs.readFileSync(new URL("../src/design/pages.css", import.meta.url), "utf8");
  const diag = fs.readFileSync(new URL("../src/components/Diagnostics.tsx", import.meta.url), "utf8");

  // No scale() grow-from-small animation on modals or popovers
  assert.doesNotMatch(tokens, /@keyframes kat-modal-in\s*\{[^}]*scale\(/s);
  assert.doesNotMatch(comps, /@keyframes kat-pop-in\s*\{[^}]*scale\(/s);
  assert.doesNotMatch(pages, /@keyframes rule-judge-in\s*\{[^}]*scale\(/s);

  // All major secondary dialogs and popovers have fixed dimensions
  for (const sel of [
    /\.modal\.policy-editor-v2\s*\{[^}]*height:/s,
    /\.modal\.node-editor-modal\s*\{[^}]*height:/s,
    /\.modal\.rule-editor-modal\s*\{[^}]*height:/s,
    /\.modal\.subscription-modal\s*\{[^}]*height:/s,
    /\.modal\.sub-viewer-modal\s*\{[^}]*height:/s,
    /\.modal\.local-changes\s*\{[^}]*height:/s,
    /\.modal\.sparkle-update-modal\s*\{[^}]*height:/s,
    /\.dns-query-pop\s*\{[^}]*height:\s*280px/s,
    /\.dns-addr-pop\s*\{[^}]*height:\s*236px/s,
  ]) {
    assert.match(pages, sel, `missing fixed geometry rule ${sel}`);
  }

  // Table cards and Connections root fill workspace steadily
  assert.match(pages, /\.table-card\s*\{[^}]*flex:\s*1;/s);
  assert.match(pages, /\.events-card\s*\{[^}]*flex:\s*1;/s);
  assert.match(pages, /\.conn-single\s*\{[^}]*flex:\s*1;/s);

  // Zero undefined legacy CSS variables (--r-sm, --surface-2)
  assert.doesNotMatch(pages, /var\(--(?:r-sm|surface-2)\)/);

  // Diagnostics summary renders unconditionally before async data arrives
  assert.match(diag, /\{showSummary && \(\s*<div className="diagnostic-summary">/s);

  // PolicyEditor weight column keeps sr-only label hidden for both <label> and <span>
  assert.match(pages, /\.policy-editor-v2 :is\(\.pe-member-row, \.pe-missing-row\) > \.editor-field > :is\(label, span\)/);
});

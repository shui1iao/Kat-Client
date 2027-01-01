import { metric } from '../components/metric';
import { Fragment, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { toast } from '../lib/toast';
import { latestRead } from '../lib/epochGuard';
import { detachedSaveError } from '../lib/formDraft';
import { ruleValueParts } from '../lib/ruleSetValue';
import { useVirtualRows } from '../lib/virtualRows';
import { useEntityRawToggle } from '../client/entityRawToggle';
import { attachRawEntityJson, extractEntityRawJson } from '../client/document';
import { flowRuleValues, type FlowRuleSource } from '../client/flowRule';
import { Checkbox, Empty, SearchInput, Segmented, Select, StableText, Swap, IconButton, MenuItem, CopyButton } from '../components/ui';
import { localChanges } from '../client/localChanges';
import { useContextMenu } from '../components/Menu';
import { GroupEditor } from './Policies';
import { LocalChanges, LocalChangesTool } from '../components/LocalChanges';
import { ToolPopover } from '../components/ToolPopover';
import { subscriptionRule } from '../client/subscription';
import { policyColor, ruleType, ruleKeys, reorderRule, ruleKindLabel } from '../client/presentation';
import { KState, PolicyPill, RuleTag } from '../components/labels';
import { BarTool, PageBar, filterClass } from '../components/PageBar';
import { Icon } from '../components/Icon';
import { tip } from '../components/Tooltip';
import { Field, LocalError, Modal, RawJsonField, RawJsonToggle } from '../components/Editors';
import { names } from '../client/operations';
import { editRule, isRuleObject, MATCH_FIELDS, parseRawRule, ruleSearchText, simpleMatch, supportsNoResolve, targetOf, validateRuleValue } from '../client/rules';
import { core } from '../client/ipc';
import { normalizeResourceRead, normalizeResources, normalizeTargetPreview } from '../client/normalize';
import { errorText, resourceRefreshError, resourceStateReason } from '../lib/errors';
import { countStr, SERIES_COLORS, shortDateTimeStr, showBytes } from '../client/display';
import { updateResources } from '../client/resources';
import type { Client } from '../client/useClient';
import type { DocumentReply, Group, ResourceItem, ResourceReadReply, SourceObject } from '../client/types';

const previewReads = latestRead();

// Placeholder examples for the single-field rule editor (purely a typing hint).
const RULE_EXAMPLE: Record<string, string> = {
  domain: '例如 www.example.com',
  domain_suffix: '例如 example.com',
  domain_keyword: '例如 google',
  domain_regex: '例如 ^ads?\\.',
  domain_wildcard: '例如 *.example.com',
  geosite: '例如 google',
  geoip: '例如 cn 或 private',
  ip_cidr: '例如 1.1.1.0/24',
  src_ip_cidr: '例如 192.168.1.0/24',
  ip_suffix: '例如 0.0.0.1/8',
  ip_asn: '例如 13335',
  src_ip_asn: '例如 4134',
  src_geoip: '例如 cn 或 private',
  dst_port: '例如 443 或 8000-9000',
  src_port: '例如 53',
  in_port: '例如 7890',
  in_name: '例如 kat-client',
  in_type: 'shadowsocks / anytls / trojan / socks5',
  process_name: '例如 chrome.exe',
  network: 'tcp 或 udp',
  rule_set: '规则集名称',
  protocol: 'tls / http / quic',
};

export interface RuleDraft {
  index: number | null;
  value: SourceObject;
  flow?: FlowRuleSource;
  /** The local change being edited. */
  patch?: number;
}

interface TargetPreview {
  target: { input: string; host: string; kind: 'domain' | 'ip'; addresses: string[] };
  matched: { source: 'rule' | 'final'; index: number | null; type: string; payload: string; policy: string };
  chain: string[];
  resolved: boolean;
  scope: 'target-only';
}

const RES_KIND: Record<ResourceItem['kind'], string> = { rule_set: '规则集', geoip: 'GeoIP', asn: 'ASN' };

export function Rules({
  c,
  view,
  onView,
}: {
  c: Client;
  view?: 'rules' | 'resources';
  onView?: (v: 'rules' | 'resources') => void;
}) {
  const [localView, setLocalView] = useState<'rules' | 'resources'>('rules');
  const activeView = view ?? localView;
  const switchView = (next: 'rules' | 'resources') => {
    if (next !== 'rules') closeJudge();
    setLocalView(next);
    onView?.(next);
  };

  const rules = c.source?.kernel.routing?.rules ?? [];
  const final = c.source?.kernel.routing?.final ?? 'direct';

  const [q, setQ] = useState('');
  const [picked, setFt] = useState('全部');
  // A rule in the hand is held by its number, which means something only in the list it was taken from.
  const [held, setHeld] = useState<{ i: number; rules: SourceObject[] } | null>(null);
  const dragging = held?.rules === rules ? held.i : null;
  const setDragging = (i: number | null) => setHeld(i === null ? null : { i, rules });
  /** Whether the list on screen is still the one in the configuration. */
  const unmoved = () => c.doc.source?.kernel.routing?.rules === rules;
  const [draft, setDraft] = useState<RuleDraft | null>(null);
  const [editingFinal, setEditingFinal] = useState(false);
  const [showOverlay, setShowOverlay] = useState(false);
  const [editingGroup, setEditingGroup] = useState<Group | null>(null);

  // Floating Fixed-Geometry Rule Judge State (closed by default)
  const [judgeOpen, setJudgeOpen] = useState(false);
  const [judgeTarget, setJudgeTarget] = useState('');
  const [judgeBusy, setJudgeBusy] = useState(false);
  const [judgeResult, setJudgeResult] = useState<TargetPreview | null>(null);
  const [judgeError, setJudgeError] = useState('');
  const judgeReq = useRef(0);
  const judgePending = useRef(false);
  const judgeInputRef = useRef<HTMLInputElement>(null);
  const judgeBtnRef = useRef<HTMLButtonElement>(null);
  const ruleScrollRef = useRef<HTMLDivElement>(null);


  // External Resources State (read-only on mount, reconciled on refresh)
  const [resItems, setResItems] = useState<ResourceItem[] | null>(null);
  const [resErrors, setResErrors] = useState<string[]>([]);
  const [resLoading, setResLoading] = useState(false);
  const [resUpdating, setResUpdating] = useState(false);
  const [readName, setReadName] = useState<string | null>(null);
  const resGen = useRef(0);
  const resLocked = useRef(false);

  const setJudgePending = (value: boolean) => {
    judgePending.current = value;
    setJudgeBusy(value);
  };
  const resetJudge = () => {
    previewReads.discard();
    judgeReq.current++;
    setJudgePending(false);
    setJudgeResult(null);
    setJudgeError('');
  };
  const closeJudge = () => {
    resetJudge();
    setJudgeOpen(false);
  };
  useLayoutEffect(() => {
    if (activeView !== 'rules') closeJudge();
    else resetJudge();
    return () => { judgeReq.current++; previewReads.discard(); };
  }, [activeView, c.source, c.connected, c.hasHost]);

  // An index cannot survive a document refresh, even when the visible rows look identical.
  useLayoutEffect(() => {
    if (!held || held.rules === rules) return;
    setHeld(null);
    toast.note('配置已刷新，请重新拖动');
  }, [held, rules]);

  useEffect(() => {
    if (dragging === null) return;
    const clear = () => setDragging(null);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDragging(null);
    };
    window.addEventListener('dragend', clear);
    window.addEventListener('drop', clear);
    window.addEventListener('blur', clear);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('dragend', clear);
      window.removeEventListener('drop', clear);
      window.removeEventListener('blur', clear);
      window.removeEventListener('keydown', onKey);
    };
  }, [dragging]);

  useEffect(() => {
    const epoch = ++resGen.current;
    const active = () => resGen.current === epoch;
    if (c.hasHost && c.connected) {
      setResLoading(true);
      setResErrors([]);
      void core<unknown>('resources.list')
        .then(normalizeResources)
        .then((r) => {
          if (active()) setResItems(r.items.filter((x) => x.kind === 'rule_set'));
        })
        .catch((e) => {
          if (active()) setResErrors([resourceRefreshError(e, false)]);
        })
        .finally(() => {
          if (active()) setResLoading(false);
        });
    } else {
      setResItems(null);
      setResLoading(false);
    }
    return () => {
      resGen.current++;
    };
  }, [c.hasHost, c.connected]);

  const resUnavailable = !c.hasHost || !c.connected || c.status?.runtime.state !== 'running';
  const resBusy =
    resLoading ||
    resUpdating ||
    c.busy.size > 0 ||
    c.doc.saving ||
    c.doc.installing ||
    c.doc.uncertain ||
    c.kernelRestarting;

  useEffect(() => {
    if (resUnavailable) setReadName(null);
  }, [resUnavailable]);

  const refreshResources = async (selected: ResourceItem[]) => {
    if (resUnavailable || c.checkingStatus || resBusy || resLocked.current || !selected.length) return;
    resLocked.current = true;
    setResUpdating(true);
    setResErrors([]);
    const epoch = resGen.current;
    const active = () => resGen.current === epoch;
    try {
      await c.run(
        'resources.update',
        async () => {
          const revision = c.doc.revision;
          const failures = await updateResources(
            selected,
            (x) => core('resources.refresh', { kind: x.kind, name: x.name }),
            (e) => resourceRefreshError(e),
          );
          const messages = failures.map((f) => `${RES_KIND[f.item.kind]} · ${f.item.name}：${f.message}`);
          c.doc.markUncertain(revision);
          try {
            const reply = await core<DocumentReply>('document.get');
            if (!c.doc.reconcileAccepted(reply)) throw new Error('CORE_MUTATION_UNCERTAIN');
          } catch (e) {
            messages.push(resourceRefreshError(e));
          }
          try {
            const r = normalizeResources(await core<unknown>('resources.list'));
            if (active()) setResItems(r.items.filter((x) => x.kind === 'rule_set'));
          } catch (e) {
            messages.push(resourceRefreshError(e, false));
          }
          if (active()) setResErrors(messages);
        },
        (e) => {
          if (active()) setResErrors([resourceRefreshError(e, false)]);
        },
      );
    } finally {
      resLocked.current = false;
      if (active()) setResUpdating(false);
    }
  };

  const visibleRef = useRef<{ i: number }[]>([]);
  const indexedRulesRef = useRef<{ i: number }[]>([]);

  const scrollToHitRow = (res: TargetPreview) => {
    const selector =
      res.matched.source === 'final'
        ? '[data-rule="final"]'
        : res.matched.index != null
          ? `[data-rule="${res.matched.index - 1}"]`
          : '';
    if (!selector) return;
    const id = judgeReq.current;
    const final = res.matched.source === 'final';
    const target = (res.matched.index ?? 0) - 1;
    let row = final ? -1 : visibleRef.current.findIndex(item => item.i === target);
    if (!final && row < 0) {
      row = indexedRulesRef.current.findIndex(item => item.i === target);
      if (row < 0) return;
      setQ('');
      setFt('全部');
    }
    // Virtual rows may need a scroll and another frame before the hit exists.
    const reveal = (attempt: number) => {
      const sc = ruleScrollRef.current;
      if (id !== judgeReq.current || !sc) return;
      const hit = sc.querySelector<HTMLElement>(selector);
      if (hit) { hit.scrollIntoView({ block: 'center' }); return; }
      if (!attempt) sc.scrollTop = final ? sc.scrollHeight : Math.max(0, row * 44 - (sc.clientHeight - 44) / 2);
      if (attempt < 2) requestAnimationFrame(() => reveal(attempt + 1));
    };
    requestAnimationFrame(() => reveal(0));
  };

  const runPreview = () => {
    const input = judgeTarget.trim();
    if (!judgeOpen || !input || judgeBusy || judgePending.current || !c.hasHost || !c.connected) return;
    const id = ++judgeReq.current;
    setJudgePending(true);
    setJudgeError('');
    setJudgeResult(null);
    void previewReads.run(async () => {
      if (judgeReq.current !== id) return;
      try {
        const reply = normalizeTargetPreview<TargetPreview>(await core<unknown>('routing.previewTarget', { target: input }));
        if (judgeReq.current === id) {
          setJudgeResult(reply);
          scrollToHitRow(reply);
        }
      } catch (e) {
        if (judgeReq.current === id) setJudgeError(errorText(e));
      } finally {
        if (judgeReq.current === id) setJudgePending(false);
      }
    });
  };

  // document.apply releases doc.saving before the save lane finishes readback.
  const sortingLocked = c.doc.saving || c.busy.has('save') || c.doc.uncertain;
  const sortingHint = c.doc.uncertain ? '正在重新核对配置，请稍后重试' : '正在保存，请稍后重试';
  const move = async (from: number, to: number) => {
    if (to < 0 || to >= rules.length || from === to) return;
    if (!unmoved()) return void toast.note('规则刚刚有变化，请重试');
    if (sortingLocked || c.doc.saving || c.doc.uncertain) return void toast.note(sortingHint);
    let reported = false;
    const ok = await c.edit((d) => {
      if (!unmoved() || !d.kernel.routing?.rules) throw Error('规则刚刚有变化，请重试');
      reorderRule(d.kernel.routing.rules, from, to);
    }, e => {
      reported = true;
      c.reportOperationError(detachedSaveError(e));
    });
    if (!ok && !reported) toast.note('正在保存，请稍后重试');
  };

  const menu = useContextMenu(c.source);
  const removeRule = (i: number) => {
    // A move can already own the save lane while waiting for a node choice.
    // Never enqueue an index-based deletion behind that pending move.
    if (sortingLocked || c.doc.saving || c.doc.uncertain) return void toast.note(sortingHint);
    if (!unmoved()) return void toast.note('规则刚刚有变化，请重试');
    void c.undoable('规则已删除', (commits) =>
      c.edit((d) => { d.kernel.routing!.rules!.splice(i, 1); }, c.reportOperationError, commits));
  };
  const { types, keys, indexedRules } = useMemo(() => {
    const rTypes = rules.map(ruleType);
    const uniqTypes = [...new Set(rTypes)];
    const rKeys = ruleKeys(rules);
    // Keep the focused DOM node (including a dialog's opener) with the rule
    // actually accepted, even if apply failed and only a later get reordered it.
    // Statistics keys omit some fields. Count full duplicates before filtering.
    const occurrences = new Map<string, number>();
    const indexed = rules.map((r, i) => {
      const identity = JSON.stringify(r);
      const occurrence = occurrences.get(identity) ?? 0;
      occurrences.set(identity, occurrence + 1);
      return { r, i, rowKey: `${occurrence}:${identity}`, type: rTypes[i], tgt: targetOf(r), searchText: ruleSearchText(r, rTypes[i]) };
    });
    return { types: uniqTypes, keys: rKeys, indexedRules: indexed };
  }, [rules]);
  // A type that has left the list no longer filters it, and does not come back by itself.
  useEffect(() => {
    if (c.source && !types.includes(picked)) setFt('全部');
  }, [c.source, types, picked]);
  const ft = types.includes(picked) ? picked : '全部';
  const hits = useMemo(() => new Map(c.status?.traffic.rules?.map((r) => [r.name, r.hits]) ?? []), [c.status?.traffic.rules]);
  const qLower = q.trim().toLowerCase();
  const visible = useMemo(
    () =>
      indexedRules.filter(
        (item) =>
          (ft === '全部' || item.type === ft) &&
          (!qLower || item.searchText.includes(qLower) || c.label(item.tgt).toLowerCase().includes(qLower)),
      ),
    [indexedRules, ft, qLower, c.label],
  );
  visibleRef.current = visible;
  indexedRulesRef.current = indexedRules;
  const vRules = useVirtualRows(ruleScrollRef, visible.length, 44);
  // Moving a keyed row keeps its focus but doesn't scroll the browser.
  // Follow only the live handle; don't refocus an index or a dismissed dialog.
  useLayoutEffect(() => {
    const sc = ruleScrollRef.current, grip = document.activeElement;
    if (!sc || !grip?.matches('.rule-grip') || !sc.contains(grip)) return;
    const row = grip.closest('[data-rule]');
    if (!row) return;
    const bounds = sc.getBoundingClientRect(), rect = row.getBoundingClientRect();
    const top = sc.querySelector(':scope > .flow-head')?.getBoundingClientRect().bottom ?? bounds.top;
    if (rect.top < top) sc.scrollTop += Math.floor(rect.top - top);
    else if (rect.bottom > bounds.bottom) sc.scrollTop += Math.ceil(rect.bottom - bounds.bottom);
  }, [rules]);
  const dragVisIdx = dragging !== null ? visible.findIndex((item) => item.i === dragging) : -1;
  const pinnedBefore = vRules.virtual && dragVisIdx >= 0 && dragVisIdx < vRules.start ? visible[dragVisIdx] : null;
  const pinnedAfter = vRules.virtual && dragVisIdx >= vRules.end ? visible[dragVisIdx] : null;
  const effectiveTopPad = pinnedBefore ? Math.max(0, (vRules.start - 1) * 44) : vRules.topPad;
  const effectiveBottomPad = pinnedAfter ? Math.max(0, (visible.length - vRules.end - 1) * 44) : vRules.bottomPad;
  const isRuleDrag = (dt: DataTransfer | null) => !!dt && Array.from(dt.types).includes('application/x-kat-rule');

  const finalChanged = !!localChanges(c.source).final;
  const policy = (target: string) => (
    <PolicyPill label={c.label(target)} color={policyColor(target, c.status, c.label)} />
  );

  const hitRuleIdx =
    judgeOpen && judgeResult?.matched.source === 'rule' && judgeResult.matched.index != null
      ? judgeResult.matched.index - 1
      : null;
  const hitIsFinal = judgeOpen && judgeResult?.matched.source === 'final';
  const judgeChainText = judgeResult
    ? (judgeResult.chain.length ? judgeResult.chain : [judgeResult.matched.policy]).map(c.label).join(' → ')
    : '';

  return (
    <div className="rules-page">
      <section className="card table-card rules-card">
        <PageBar
          tabs={
            <>
              <Segmented
                value={activeView}
                onChange={switchView}
                options={[
                  { value: 'rules', label: `规则 ${rules.length + 1}` },
                  { value: 'resources', label: `规则集 ${resItems ? resItems.length : 0}` },
                ]}
              />
            </>
          }
          search={activeView === 'rules' ? <SearchInput value={q} onChange={value => { if (judgeOpen) closeJudge(); setQ(value); }} ariaLabel="搜索规则" /> : undefined}
          filters={
            activeView === 'rules' ? (
              <>
                <Select
                  ariaLabel="规则类型筛选"
                  className={filterClass(ft !== '全部')}
                  value={ft}
                  onChange={v => { if (judgeOpen) closeJudge(); setFt(v); }}
                  options={[{ value: '全部', label: '全部类型' }, ...types.map((t) => ({ value: t, label: t }))]}
                />
                <BarTool
                  ref={judgeBtnRef}
                  icon="target"
                  label="规则测试"
                  hint="查看网址匹配哪条规则"
                  text="规则测试"
                  on={judgeOpen}
                  className="judge-trigger"
                  aria-haspopup="dialog"
                  aria-expanded={judgeOpen}
                  disabled={!c.connected}
                  onClick={() => judgeOpen ? closeJudge() : setJudgeOpen(true)}
                />
              </>
            ) : undefined
          }
          action={
            activeView === 'rules' ? (
              <>
              <LocalChangesTool c={c} tab="rules" onOpen={() => setShowOverlay(true)} />
              <button
                type="button"
                className="btn primary"
                disabled={!c.connected || c.doc.saving}
                onClick={() => setDraft({ index: null, value: { domain_suffix: '', action: 'direct' } })}
                data-action="add-rule"
              >
                <Icon name="plus" size={14} />
                添加
              </button>
              </>
            ) : (
              <button
                type="button"
                className={'btn' + (resUpdating ? ' spin' : '')}
                disabled={resUnavailable || c.checkingStatus || resBusy || !resItems?.length}
                onClick={() => void refreshResources(resItems ?? [])}
              >
                <Icon name="refresh" size={14} />
                {resUpdating ? '更新中…' : '全部更新'}
              </button>
            )
          }
        />
        <Swap id={activeView} order={activeView === 'rules' ? 0 : 1}>

        {activeView === 'rules' ? (
          <>


            <div className="rule-table-scroll" ref={ruleScrollRef}>
              <div className="flow-head is-cols is-rules">
                <span className="flow-subject">匹配内容</span>
                <span>类型</span>
                <span>策略</span>
                <span className="col-src">来源</span>
                <span />
                <span className="r">命中</span>
              </div>
              <div className="live-rules-body">
                {(() => {
                  const renderRuleRow = ({ r, i, rowKey }: typeof indexedRules[number]) => {
                    const match = simpleMatch(r);
                    const isHit = hitRuleIdx === i;
                    const subOwn = subscriptionRule(c.source, r, i);
                    const srcLabel = subOwn ? (subOwn.patch >= 0 ? '本地修改' : subOwn.owner.name) : '手动';
                    return (
                      <div
                        className={'row flow-row is-cols is-rules' + (isHit ? ' on' : '')}
                        key={rowKey}
                        data-rule={i}
                        onContextMenu={menu.on(String(i), `第 ${i + 1} 条规则`, () => (
                            <>
                              <MenuItem icon="edit" disabled={c.doc.saving} onClick={() => setDraft({ index: i, value: r })}>编辑</MenuItem>
                              <MenuItem icon="chevUp" disabled={sortingLocked || i === 0} onClick={() => void move(i, i - 1)}>上移</MenuItem>
                              <MenuItem icon="chevDown" disabled={sortingLocked || i === rules.length - 1} onClick={() => void move(i, i + 1)}>下移</MenuItem>
                              <CopyButton variant="menu" text={match ? String(r[match]) : JSON.stringify(r)} label="复制匹配内容" />
                              <MenuItem icon="trash" disabled={sortingLocked} onClick={() => removeRule(i)}>删除</MenuItem>
                            </>
                        ))}
                        onDragOver={(e) => {
                          if (dragging !== null && isRuleDrag(e.dataTransfer)) {
                            e.preventDefault();
                            e.dataTransfer.dropEffect = 'move';
                          }
                        }}
                        onDrop={(e) => {
                          if (dragging !== null && isRuleDrag(e.dataTransfer)) {
                            e.preventDefault();
                            if (!unmoved()) toast.note('配置已刷新，请重新拖动');
                            else void move(dragging, i);
                            setDragging(null);
                          }
                        }}
                      >
                        <span className="rule-idx-cell">
                          <span
                            className="rule-grip"
                            role="button"
                            tabIndex={0}
                            aria-label={`调整第 ${i + 1} 条规则的顺序`}
                            draggable={!sortingLocked}
                            aria-disabled={sortingLocked}
                            {...tip(sortingLocked ? sortingHint : '拖动排序，或按 ↑ ↓ 移动')}
                            onKeyDown={(e) => {
                              const dir = e.key === 'ArrowUp' ? -1 : e.key === 'ArrowDown' ? 1 : 0;
                              if (!dir) return;
                              e.preventDefault();
                              void move(i, i + dir);
                            }}
                            onDragStart={(e) => {
                              if (sortingLocked || c.doc.saving || c.doc.uncertain) {
                                e.preventDefault();
                                toast.note(sortingHint);
                                return;
                              }
                              setDragging(i);
                              e.dataTransfer.effectAllowed = 'move';
                              e.dataTransfer.setData('application/x-kat-rule', String(i));
                              e.dataTransfer.setData('text/plain', String(i));
                            }}
                            onDragEnd={() => setDragging(null)}
                          >
                            <Icon name="grip" size={14} />
                          </span>
                          <span className="muted num">{i + 1}</span>
                        </span>
                        <span className="rule-match">
                          <span className="row-t" {...tip(match ? String(r[match]) : JSON.stringify(r), !!match)}>
                            {match ? r[match] : '复杂条件'}
                          </span>
                          {r.no_resolve && <span className="ktag is-boxed">no-resolve</span>}
                        </span>
                        <RuleTag type={ruleType(r)} />
                        {policy(targetOf(r))}
                        <span className={'row-s col-src' + (subOwn && subOwn.patch >= 0 ? ' is-modified' : '')} {...tip(srcLabel, true)}>{srcLabel}</span>
                        <div className="row-actions">
                          <IconButton icon="edit" label="编辑规则" disabled={c.doc.saving} onClick={() => setDraft({ index: i, value: r })} />
                          <IconButton
                            icon="trash"
                            label="删除规则"
                            danger
                            disabled={sortingLocked}
                            onClick={() => removeRule(i)}
                          />
                        </div>
                        <span className="row-num num">{countStr(hits.get(keys[i]))}</span>
                      </div>
                    );
                  };
                  const items: React.ReactNode[] = [];
                  if (pinnedBefore) items.push(renderRuleRow(pinnedBefore));
                  if (effectiveTopPad > 0) items.push(<div key="__pad_top" style={{ height: effectiveTopPad }} aria-hidden="true" />);
                  for (const entry of vRules.virtual ? visible.slice(vRules.start, vRules.end) : visible) {
                    items.push(renderRuleRow(entry));
                  }
                  if (effectiveBottomPad > 0) items.push(<div key="__pad_bottom" style={{ height: effectiveBottomPad }} aria-hidden="true" />);
                  if (pinnedAfter) items.push(renderRuleRow(pinnedAfter));
                  return items;
                })()}
                {!visible.length && <Empty>{c.connected ? '没有匹配的规则' : '未连接'}</Empty>}
              </div>

              <div className={'row flow-row is-cols is-rules' + (hitIsFinal ? ' on' : '')} data-rule="final">
                <span className="rule-idx-cell">
                  <span className="muted num">{rules.length + 1}</span>
                </span>
                <span className="row-t">其他流量</span>
                <RuleTag type="FINAL" />
                {policy(final)}
                <span className="row-s col-src">{finalChanged ? '本地修改' : '—'}</span>
                <div className="row-actions">
                  <IconButton icon="edit" label="编辑 Final" disabled={!c.connected || c.doc.saving} onClick={() => setEditingFinal(true)} />
                  <span className="ib" aria-hidden="true" />
                </div>
                <span className="row-num num">{countStr(hits.get('final->' + final))}</span>
              </div>
            </div>
          </>
        ) : (
          <>
            {resErrors.length > 0 && (
              <div className="resource-errors" role="alert">
                {resErrors.map((message, i) => (
                  <p key={i}>{message}</p>
                ))}
              </div>
            )}
            {resItems && resItems.length > 0 && (
              <div className="res-list">
                <div className="flow-head has-acts">
                  <span className="flow-subject">规则集 · 更新时间</span>
                  <span>状态 · 缓存大小</span>
                  <span />
                  <span className="r">条目</span>
                </div>
                {resItems.map((x) => (
                  <div className="row flow-row has-acts" key={x.kind + ':' + x.name} data-resource={x.kind + ':' + x.name}>
                    <span className="lead">
                      <Icon name="layers" size={17} />
                    </span>
                    <span className="row-text">
                      <span className="row-t" {...tip(x.name, true)}>{x.name}</span>
                      {x.state === 'error' && resourceStateReason(x.code) ? (
                        <span className="row-s is-modified" {...tip(resourceStateReason(x.code), true)}>{resourceStateReason(x.code)}</span>
                      ) : (
                        <time className="row-s" {...tip(x.updated_at ?? '—')}>{shortDateTimeStr(x.updated_at)}</time>
                      )}
                    </span>
                    <span className="row-text">
                      <span className="row-t">
                      <KState
                        tone={x.state === 'ok' ? 'ok' : x.state === 'pending' ? 'warn' : 'bad'}
                        label={x.state === 'ok' ? '已就绪' : x.state === 'pending' ? '更新中' : x.state === 'missing' ? '未下载' : '异常'}
                        title={x.code}
                      />
                      </span>
                      <span className="row-s num">{metric(showBytes(x.size_bytes))}</span>
                    </span>
                    <div className="row-actions">
                      <IconButton icon="eye" label={'查看 ' + x.name} disabled={resUnavailable || resBusy} onClick={() => setReadName(x.name)} />
                      <IconButton
                        icon="refresh"
                        label={'更新 ' + x.name}
                        disabled={resUnavailable || c.checkingStatus || resBusy}
                        onClick={() => void refreshResources([x])}
                      />
                    </div>
                    <span className="row-num num">{countStr(x.entries)}</span>
                  </div>
                ))}
              </div>
            )}
            {resItems && !resItems.length && <Empty>没有外部规则资源</Empty>}
            {!resItems && !resErrors.length && <Empty>{c.hasHost && c.connected ? '加载中…' : '未连接'}</Empty>}
          </>
        )}
        </Swap>
      </section>

      <ToolPopover
        open={activeView === 'rules' && judgeOpen}
        btnRef={judgeBtnRef}
        estHeight={204}
        className="judge-at-button"
        focusRef={judgeInputRef}
        icon="target"
        title="规则测试"
        hint="域名 · IP · 网址"
        closeLabel="关闭规则测试"
        close={closeJudge}
      >

                <form
                  className="rule-judge-form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void runPreview();
                  }}
                >
                  <input
                    ref={judgeInputRef}
                    className="inp"
                    aria-label="规则测试输入"
                    placeholder="example.com / 1.1.1.1 / https://..."
                    autoComplete="off"
                    spellCheck={false}
                    value={judgeTarget}
                    disabled={!c.connected}
                    onChange={(e) => {
                      setJudgeTarget(e.target.value);
                      resetJudge();
                    }}
                  />
                  <button
                    type="submit"
                    className="btn sm primary rule-judge-submit"
                    disabled={judgeBusy || !judgeTarget.trim() || !c.hasHost || !c.connected}
                  >
                    <StableText current={judgeBusy ? '测试中…' : '测试'} items={['测试', '测试中…']} />
                  </button>
                </form>

                <div className="rule-judge-slot" role="status" aria-live="polite">
                  {judgeBusy ? (
                    <div className="rule-judge-empty">正在匹配规则和出口…</div>
                  ) : judgeError ? (
                    <div className="rule-judge-err">{judgeError}</div>
                  ) : judgeResult ? (
                    <div className="rule-judge-res-grid">
                      <div className="rule-judge-res-top">
                        <span className="rule-judge-hit-label">
                          {judgeResult.matched.source === 'final' ? (
                            <>未命中其他规则，使用 Final</>
                          ) : (
                            <>
                              命中第 <b className="num">#{judgeResult.matched.index}</b> 条
                            </>
                          )}
                        </span>
                        <RuleTag type={judgeResult.matched.source === 'final' ? 'FINAL' : judgeResult.matched.type} />
                        <span className="sp" />
                        <button
                          type="button"
                          className="link-btn"
                          onClick={() => scrollToHitRow(judgeResult)}
                        >
                          定位到行
                        </button>
                      </div>

                      <div className="rule-judge-kv">
                        <span className="rule-judge-k">匹配</span>
                        <span
                          className="rule-judge-v mono"
                          {...tip(
                            judgeResult.matched.source === 'final'
                              ? '其他流量'
                              : judgeResult.matched.payload || judgeResult.target.host,
                            true,
                          )}
                        >
                          {judgeResult.matched.source === 'final'
                            ? '其他流量'
                            : judgeResult.matched.payload || judgeResult.target.host}
                        </span>
                        {judgeResult.target.host &&
                          judgeResult.target.input.trim().toLowerCase() !== judgeResult.target.host.toLowerCase() && (
                            <span className="rule-judge-host-pill mono" {...tip('提取目标：' + judgeResult.target.host)}>
                              {judgeResult.target.host}
                            </span>
                          )}
                      </div>

                      <div className="rule-judge-kv">
                        <span className="rule-judge-k">出口</span>
                        <PolicyPill
                          className="rule-judge-v rule-judge-chain"
                          label={judgeChainText}
                          color={policyColor(judgeResult.matched.policy, c.status, c.label)}
                          bold
                        />
                        {judgeResult.resolved && judgeResult.target.addresses.length > 0 && (
                          <span
                            className="rule-judge-dns"
                            {...tip('DNS 解析：' + judgeResult.target.addresses.join(' · '))}
                          >
                            {judgeResult.target.addresses[0]}
                          </span>
                        )}
                      </div>
                    </div>
                  ) : (
                    <div className="rule-judge-empty">输入域名、IP 或网站链接，按回车查看首条命中规则与出口链路</div>
                  )}
                </div>
      </ToolPopover>

      {showOverlay && (
        <LocalChanges
          c={c}
          initial="rules"
          close={() => setShowOverlay(false)}
          onEditRule={(value, patch) => setDraft({ index: -1, value, patch })}
          onEditGroup={setEditingGroup}
        />
      )}
      {menu.element}
      {editingGroup && <GroupEditor c={c} value={editingGroup} previous={editingGroup.name} close={() => setEditingGroup(null)} onDelete={() => {}} />}
      {readName !== null && <RuleSetViewer key={readName} name={readName} close={() => setReadName(null)} />}
      {draft && <RuleEditor c={c} draft={draft} close={() => setDraft(null)} />}
      {editingFinal && <FinalEditor c={c} current={final} close={() => setEditingFinal(false)} />}
    </div>
  );
}

export function RuleEditor({ c, draft, close }: { c: Client; draft: RuleDraft; close: () => void }) {
  // Opened from the local changes, the patch is known. Rules can be alike; their text would not tell.
  const owned = draft.patch != null
    ? { owner: c.source!.subscriptions!.find((x) => x.active !== false)!, patch: draft.patch, remote: -1 }
    : draft.index === null ? undefined : subscriptionRule(c.source, draft.value, draft.index);
  // Added here: the subscription has nothing to go back to.
  const added = !!owned && owned.patch >= 0 && !owned.owner.overlay?.rules?.[owned.patch]?.original;
  const [disabled, setDisabled] = useState(false);
  const [base, setBase] = useState(draft.value);
  const initialField = simpleMatch(draft.value) ?? 'domain_suffix';
  const [field, setField] = useState(initialField);
  const [value, setValue] = useState(draft.value[initialField] ?? '');
  const [target, setTarget] = useState(targetOf(draft.value) || 'direct');
  const [noResolve, setNoResolve] = useState(!!draft.value.no_resolve && supportsNoResolve(initialField));
  const [position, setPosition] = useState(draft.flow ? 'top' : 'end');
  const positionField = (
    <Field label="位置">
      <Select
        className="inp"
        value={position}
        onChange={setPosition}
        options={[
          { value: 'top', label: '规则列表最前' },
          { value: 'end', label: 'FINAL 之前' },
        ]}
      />
    </Field>
  );
  const entityPath = draft.index !== null && !owned ? (['kernel', 'routing', 'rules', draft.index] as const) : undefined;
  const { raw, setRaw, error, setError, fieldErrors, setFieldErrors, prepareForSave, toggleRaw } = useEntityRawToggle<SourceObject>({
    initialRaw: simpleMatch(draft.value)
      ? null
      : (entityPath && c.doc.saved
          ? extractEntityRawJson(null, c.doc.saved, c.doc.savedFormat, entityPath)
          : null) ?? JSON.stringify(draft.value, null, 2),
    jsonLabel: '规则 JSON',
    invalidMessage: '复杂规则请用原文编辑',
    sourceText: c.doc.saved,
    sourceFormat: c.doc.savedFormat,
    entityPath,
    toFormValue: () => editRule(base, field, value, target, noResolve),
    fromFormValue: (r) => {
      if (!isRuleObject(r) || !simpleMatch(r) || !targetOf(r).trim()) throw new Error('complex');
      return r;
    },
    onExitRaw: (r) => {
      const f = simpleMatch(r)!;
      setBase(r);
      setField(f);
      setValue(r[f]);
      setTarget(targetOf(r));
      setNoResolve(!!r.no_resolve && supportsNoResolve(f));
    },
  });

  const switchEditor = () => {
    setError('');
    // A blank new form has nothing to serialize. Keep its controls in memory
    // for a round trip, without supplying a matching example or default rule.
    if (draft.index === null && !value.trim() && !raw?.trim()) {
      setFieldErrors({});
      setRaw(raw === null ? '' : null);
    } else {
      toggleRaw();
    }
  };

  const changeField = (nextField: string, nextValue?: string) => {
    setField(nextField);
    if (nextValue !== undefined) setValue(nextValue);
    if (!supportsNoResolve(nextField)) setNoResolve(false);
    setFieldErrors({});
    setError('');
  };

  const save = async () => {
    setError('');
    setFieldErrors({});
    if (raw === null) {
      const valueError = validateRuleValue(field, String(value), c.source);
      if (valueError) {
        setFieldErrors({ 匹配内容: valueError });
        return;
      }
    }
    try {
      const rule =
        raw === null
          ? prepareForSave(editRule(base, field, value, target, noResolve))
          : attachRawEntityJson(parseRawRule(raw), raw);
      const flowOwner = draft.flow ? c.source?.subscriptions?.find((s) => s.active !== false) : undefined;
      if (flowOwner) {
        if (
          await c.selectSubscription(
            flowOwner.id,
            { add_rule: rule, rule_position: position, edit_only: true },
            (e) => setError(errorText(e)),
          )
        )
          close();
        return;
      }
      if (owned) {
        const ok = await c.selectSubscription(
          owned.owner.id,
          {
            ...(owned.remote >= 0 ? { edit_rule: owned.remote } : { edit_local_rule: owned.patch }),
            rule_value: rule,
            disable_edited: disabled,
            edit_only: true,
          },
          (e) => setError(errorText(e)),
        );
        if (ok) close();
        return;
      }
      if (
        await c.edit(
          (d) => {
            d.kernel.routing ??= {};
            d.kernel.routing.rules ??= [];
            if (draft.index === null) d.kernel.routing.rules.splice(position === 'top' ? 0 : d.kernel.routing.rules.length, 0, rule);
            else d.kernel.routing.rules[draft.index] = rule;
          },
          (e) => setError(errorText(e)),
        )
      )
        close();
    } catch (e) {
      setFieldErrors({ [raw === null ? '匹配内容' : '规则 JSON']: errorText(e) });
    }
  };

  return (
    <Modal
      className="rule-editor-modal"
      fieldErrors={fieldErrors}
      title={draft.index === null ? '添加规则' : '编辑规则'}
      close={close}
      save={() => void save()}
      busy={c.doc.saving || c.busy.has('save')}
      headerExtra={
        !draft.flow && simpleMatch(draft.value) ? (
          <RawJsonToggle active={raw !== null} onToggle={switchEditor} />
        ) : undefined
      }
    >
      {draft.flow && c.source?.subscriptions?.some((s) => s.active !== false) && (
        <div className="subscription-overlay-note">仅修改当前订阅的本地规则。</div>
      )}
      {owned && (
        <div className="subscription-overlay-note">
          {owned.patch >= 0 && (
            <>
              <span className="ktag overlay-tag">{added ? '本地添加' : '已本地修改'}</span>
              <button
                type="button"
                className="btn sm"
                onClick={() =>
                  void c
                    .undoable(added ? '规则已删除' : '规则已恢复订阅原样', (commits) =>
                      c.selectSubscription(owned.owner.id, { restore_rule: owned.patch, edit_only: true }, (e) => setError(errorText(e)), commits))
                    .then((ok) => {
                      if (ok) close();
                    })
                }
              >
                {added ? '删除规则' : '恢复订阅原样'}
              </button>
            </>
          )}
          <span>修改仅在本机生效。</span>
          <Checkbox checked={disabled} onChange={setDisabled}>
            禁用此订阅规则
          </Checkbox>
        </div>
      )}
      {raw !== null ? (
        <RawJsonField label="规则 JSON" value={raw} onChange={next => {
          setRaw(next);
          setFieldErrors({});
          setError('');
        }} />
      ) : (
        <>
          <div className={draft.flow ? 'form-grid flow-rule-form' : 'form-grid'}>
            {draft.flow ? (
              <Field label="类型">
                <Segmented
                  value={field}
                  onChange={(f) => changeField(f, flowRuleValues(draft.flow!)[f])}
                  options={[
                    { value: 'domain_suffix', label: '域名后缀' },
                    { value: 'domain', label: '完整域名' },
                    { value: 'ip_cidr', label: 'IP-CIDR' },
                    { value: 'process_name', label: '进程名' },
                  ].filter((o) => !!flowRuleValues(draft.flow!)[o.value])}
                />
              </Field>
            ) : (
              <Field label="匹配字段">
                <Select
                  className="inp"
                  value={field}
                  onChange={(v) => changeField(v)}
                  options={MATCH_FIELDS.map((f) => ({ value: f, label: ruleKindLabel(f) }))}
                />
              </Field>
            )}
            <Field label="策略">
              <Select
                className="inp"
                value={target}
                onChange={(v) => {
                  setTarget(v);
                  if (error) setError('');
                }}
                options={(c.source ? names(c.source) : []).map((n) => ({ value: n, label: c.label(n) }))}
              />
            </Field>
          </div>
          <Field label="匹配内容">
            <input
              className="inp"
              placeholder={RULE_EXAMPLE[field] ?? ''}
              value={value}
              onChange={(e) => {
                setValue(e.target.value);
                if (fieldErrors['匹配内容']) setFieldErrors({});
                if (error) setError('');
              }}
            />
          </Field>
          {draft.index === null && supportsNoResolve(field) ? (
            <div className="form-grid rule-options">
              {positionField}
              <Checkbox checked={noResolve} onChange={setNoResolve}>
                不解析域名（no-resolve）
              </Checkbox>
            </div>
          ) : draft.index === null ? (
            positionField
          ) : supportsNoResolve(field) ? (
            <Checkbox checked={noResolve} onChange={setNoResolve}>
              不解析域名（no-resolve）
            </Checkbox>
          ) : null}
        </>
      )}
      {raw !== null && draft.index === null && positionField}
      <LocalError text={error} />
    </Modal>
  );
}

function FinalEditor({ c, current, close }: { c: Client; current: string; close: () => void }) {
  const [target, setTarget] = useState(current);
  const [error, setError] = useState('');
  return (
    <Modal
      size="sm"
      className="final-editor-modal"
      title="Final"
      close={close}
      busy={c.doc.saving || c.busy.has('save')}
      save={() =>
        void (async () => {
          setError('');
          if (
            await c.edit(
              (d) => {
                d.kernel.routing ??= {};
                d.kernel.routing.final = target;
              },
              (e) => setError(errorText(e)),
            )
          )
            close();
        })()
      }
    >
      <Field label="策略">
        <Select
          className="inp"
          value={target}
          onChange={(v) => {
            setTarget(v);
            if (error) setError('');
          }}
          options={(c.source ? names(c.source) : []).map((n) => ({ value: n, label: c.label(n) }))}
        />
      </Field>
      <LocalError text={error} />
    </Modal>
  );
}


// Display-only split of one loaded rule line into its type badge and payload.
function ruleSetEntry(line: string, reply: ResourceReadReply) {
  if (reply.format === 'sing-box-json') return { type: 'JSON', value: line };
  const behavior = reply.behavior || reply.format;
  if (behavior === 'ipcidr') return { type: line.includes(':') ? 'IP-CIDR6' : 'IP-CIDR', value: line };
  if (behavior === 'domain' || behavior === 'surge-domain-set') {
    // Keep the original expression: mihomo's .host excludes the apex, +.host includes it.
    const mihomo = reply.format === 'yaml' || reply.format === 'mihomo-text';
    const type = line.startsWith('.') && mihomo ? 'SUBDOMAIN' : /^(\+\.|\.)/.test(line) ? 'DOMAIN-SUFFIX'
      : line.includes('*') ? 'DOMAIN-WILDCARD' : 'DOMAIN';
    return { type, value: line };
  }
  const comma = line.indexOf(',');
  if (comma > 0 && /^[a-z][a-z0-9-]*$/i.test(line.slice(0, comma).trim())) {
    return { type: line.slice(0, comma).trim().toUpperCase(), value: line.slice(comma + 1) };
  }
  return { type: 'RULE', value: line };
}

function RuleValue({ type, value, keyword }: { type: string; value: string; keyword: string }) {
  return (
    <span className="resource-content-value" {...tip(value, true)}>
      {ruleValueParts(type, value, keyword).map(({ text, tone }, i) =>
        tone === 'match' ? <mark key={i}>{text}</mark> : tone === 'dim' ? <span key={i} className="rv-dim">{text}</span> : text,
      )}
    </span>
  );
}

const READER_ROWS = 500;
const READER_KINDS = 4;

function RuleSetViewer({ name, close }: { name: string; close: () => void }) {
  const [reply, setReply] = useState<ResourceReadReply | null>(null);
  const [query, setQuery] = useState('');
  const [kind, setKind] = useState('all');
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    void core<unknown>('resources.read', { kind: 'rule_set', name })
      .then(normalizeResourceRead)
      .then((r) => { if (active) setReply(r); })
      .catch((e) => {
        if (active) setError(e?.code === 'unsupported' ? '规则集不存在或已移除' :
          e?.code === 'core_not_running' ? '内核未运行' :
          e?.code === 'resource_read_failed' ? '规则集尚未加载成功，暂无本地内容' : errorText(e));
      });
    return () => { active = false; };
  }, [name]);

  const contents = useRef<HTMLDivElement>(null);
  useEffect(() => { if (contents.current) contents.current.scrollTop = 0; }, [query, kind]);

  // Group and rank once per snapshot, not once per keystroke. Scan all matching
  // rows for accurate totals; only retain the visible prefix for rendering.
  const buckets = useMemo(() => {
    const map = new Map<string, { line: string; value: string }[]>();
    if (!reply) return [];
    for (const line of reply.items) {
      const { type, value } = ruleSetEntry(line, reply);
      let rows = map.get(type);
      if (!rows) map.set(type, rows = []);
      rows.push({ line: line.toLowerCase(), value });
    }
    return [...map].sort((a, b) => b[1].length - a[1].length);
  }, [reply]);
  const keyword = query.trim().toLowerCase();
  const { groups, matched } = useMemo(() => {
    const groups: { type: string; total: number; items: string[] }[] = [];
    let matched = 0;
    for (const [i, [type, rows]] of buckets.entries()) {
      if (kind !== 'all' && (kind === '__other' ? i < READER_KINDS : type !== kind)) continue;
      let total = 0;
      const items: string[] = [];
      for (const row of rows) {
        if (keyword && !row.line.includes(keyword)) continue;
        if (matched++ < READER_ROWS) items.push(row.value);
        total++;
      }
      if (items.length) groups.push({ type, total, items });
    }
    return { groups, matched };
  }, [buckets, keyword, kind]);
  const remaining = Math.max(0, matched - READER_ROWS);
  const loaded = reply?.items.length ?? 0;
  const tailCount = buckets.slice(READER_KINDS).reduce((sum, [, rows]) => sum + rows.length, 0);
  // Composition: the largest types plus one shared tail, each with a stable series colour.
  const kinds = [
    ...buckets.slice(0, READER_KINDS).map(([t, rows], i) => ({ value: t, label: t, count: rows.length, color: SERIES_COLORS[i] })),
    ...(tailCount ? [{ value: '__other', label: '其它', count: tailCount, color: 'var(--text-3)' }] : []),
  ];
  const colorOf = (type: string) => kinds.find((k) => k.value === type)?.color ?? 'var(--text-3)';
  const share = (n: number) => {
    const pct = loaded ? 100 * n / loaded : 0;
    return pct > 0 && pct < 1 ? '<1%' : pct > 99 && pct < 100 ? '>99%' : `${Math.round(pct)}%`;
  };
  return (
    <Modal
      title={name}
      close={close}
      wide
      readOnly
      noFieldset
      closeLabel="关闭"
      className="resource-reader"
      footerLeft={
        <small className="muted num" role="status">
          {remaining > 0 ? `显示前 ${READER_ROWS} 条，还有 ${remaining} 条，输入关键词筛选` : reply && !reply.binary ? `匹配 ${countStr(matched)} 条` : ''}
          {reply?.truncated && !reply.binary && ` · 内容已截断，仅可搜索前 ${countStr(reply.items.length)} 条`}
        </small>
      }
    >
      <div className="reader-head">
        <div className="reader-summary">
          <span className="reader-total num">{reply ? `${countStr(reply.total)} ${reply.binary ? '条索引' : '条规则'}` : '规则集'}</span>
          <span className="reader-meta ell">{reply
            ? [reply.format.toUpperCase(), reply.behavior, '加载于 ' + shortDateTimeStr(reply.updated_at)].filter(Boolean).join(' · ')
            : error ? '' : '正在读取规则集…'}</span>
        </div>
        <SearchInput value={query} onChange={setQuery} placeholder="搜索规则条目" ariaLabel="搜索规则集内容" />
      </div>
      <LocalError text={error} />
      <div className="reader-body">
        {kinds.length > 1 && (
          <div className="reader-kinds" role="group" aria-label="按规则类型筛选（占比按已载入源条目计算）">
            <div className="reader-caption">规则类型</div>
            {[{ value: 'all', label: '全部', count: loaded, color: '' }, ...kinds].map((k) => (
              <button
                key={k.value}
                type="button"
                className={'reader-kind' + (kind === k.value ? ' is-on' : '')}
                aria-pressed={kind === k.value}
                onClick={() => setKind(k.value)}
              >
                {k.color && <i style={{ background: k.color }} />}
                <span className="ell" {...tip(k.label, true)}>{k.label}</span>
                <b className="num">{countStr(k.count)}</b>
                {k.color && <small className="num">{share(k.count)}</small>}
              </button>
            ))}
          </div>
        )}
        <div ref={contents} className="resource-content-list" role="region" tabIndex={0} aria-label="规则集条目" aria-busy={!reply && !error}>
          {!reply && !error && <Empty>加载中…</Empty>}
          {reply?.binary ? (
            <Empty>二进制格式规则集，无法逐条查看，共 {countStr(reply.total)} 条索引条目</Empty>
          ) : reply && (
            <>
              {groups.map((g) => (
                <Fragment key={g.type}>
                  <div className="reader-group">
                    <i style={{ background: colorOf(g.type) }} />
                    <span className="reader-group-name">{g.type}</span>
                    <span className="num">{countStr(g.total)}</span>
                  </div>
                  {g.items.map((value, i) => (
                    <div className="resource-content-row" key={i}>
                      <RuleValue type={g.type} value={value} keyword={keyword} />
                    </div>
                  ))}
                </Fragment>
              ))}
              {!matched && <Empty>{keyword || kind !== 'all' ? '没有匹配的条目' : '没有可查看的条目'}</Empty>}
            </>
          )}
        </div>
      </div>
    </Modal>
  );
}

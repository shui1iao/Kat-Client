import { metric } from '../components/metric';
import { moveItem } from '../client/presentation';
import { useEntityRawToggle } from '../client/entityRawToggle';
import { weightedProbe, smartProbe, groupSummary, groupTypeLabel, resolveGroupPath } from '../client/groupDisplay';
import { subscriptionGroup } from '../client/subscription';
import { Checkbox, GlideThumb, DisplaySortSelect, Empty, MoveButtons, SearchInput, Segmented, Select, SettingSwitch, StableText } from '../components/ui';
import { durationNumber, smartHeaderMember } from '../client/groupSelection';
import { protocolInfo } from '../components/ProtocolTag';
import { Fragment, useState, useEffect, useLayoutEffect, useMemo, useRef, type KeyboardEvent } from 'react';
import { GroupIcon } from '../components/GroupIcon';
import { MenuField, PageBar } from '../components/PageBar';
import { bareName, isoToFlag, regionOf } from '../lib/region';
import { core } from '../client/ipc';
import { matchingMembers } from '../client/policyIndex';
import { policyMemberProbe, scopedMemberProbe } from '../client/policyProbe';
import { Icon } from '../components/Icon';
import { PolicyReveal } from '../components/PolicyReveal';
import { reducedMotion } from '../lib/continuity';
import { tip } from '../components/Tooltip';
import { ConfirmModal } from '../components/Confirm';
import { Field, LocalError, Modal, RawJsonField, RawJsonToggle } from '../components/Editors';
import { useDisplaySort } from '../lib/displaySort';
import { shouldHideMember, useHideUnavailable } from '../client/nodeFilter';
import { displaySorted, probeTime } from '../client/settings';
import { latencyTone, probeFailureTitle, probeLabel } from '../lib/format';
import { errorText } from '../lib/errors';
import { groupFormValue, groupProbeURLError, groupProbeInterval } from '../client/entityValidation';
import { groupFormSources, selectGroupSource, previewGroupSource, type GroupPreviewReply } from '../client/groupSource';
import { dynamic, names, putEntity, removeEntity, validateGraph, weighted, pinnable, validName, SOURCE_GROUP_ERROR } from '../client/operations';
import { setField } from '../client/document';
import type { Group } from '../client/types';
import type { Client } from '../client/useClient';

/** Dots drawn per group before the rest become a count. */
const MAX_DOTS = 12;
const TYPES = ['select', 'smart', 'url-test', 'fallback'];
const LABEL: Record<string, string> = { select: 'Select', smart: 'Smart', 'url-test': 'URL Test', fallback: 'Fallback' };
const PROTOCOL: Record<string, string> = { shadowsocks: 'Shadowsocks', socks5: 'SOCKS5', trojan: 'Trojan', anytls: 'AnyTLS', direct: 'direct', reject: '拒绝' };

function activate(e: KeyboardEvent, fn: () => void) {
  if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
    e.preventDefault();
    fn();
  }
}

// Group-local counts, not probe samples, current selection or the visible sort order.
function smartUsage(count: number | undefined, mostUsed: boolean) {
  if (typeof count !== 'number' || !Number.isSafeInteger(count) || count < 0) {
    return { label: '暂无统计', tone: 'quiet', detail: '暂无使用统计' };
  }
  return {
    label: !count ? '近期未用' : mostUsed ? '最常使用' : '偶尔使用',
    tone: !count ? 'quiet' : mostUsed ? 'top' : 'other',
    detail: `近 10 分钟 · TCP 连接成功 ${count} 次`,
  };
}

function pickedMember(g: Group, hasRuntime: boolean, activeMember: string | null) {
  if (g.type === 'select') return hasRuntime ? activeMember : g.selected;
  // The kernel leaves an unhealthy pin for a while; the choice itself stays put.
  return g.fixed || activeMember;
}

// One layout per manual change. The slot takes its final height immediately;
// its card reveals a fixed grid while the other visible cards move as units.
function useGroupMotion(openSet: ReadonlySet<string>, search: string) {
  const list = useRef<HTMLDivElement>(null);
  const before = useRef(new Map<HTMLElement, { top: number; height: number }>());
  const running = useRef(new Map<HTMLElement, { animation: Animation; from: number; to: number }>());
  const capture = () => {
    before.current.clear();
    if (!list.current || search.trim() || reducedMotion()) return;
    for (const card of list.current.querySelectorAll<HTMLElement>('.pcard')) {
      const r = card.getBoundingClientRect();
      const flight = running.current.get(card);
      const t = flight?.animation.effect?.getComputedTiming().progress ?? 1;
      const height = flight ? flight.from + (flight.to - flight.from) * t : card.parentElement!.offsetHeight;
      before.current.set(card, { top: r.top, height });
    }
  };
  useLayoutEffect(() => {
    for (const [card, { animation }] of running.current) {
      animation.cancel();
      card.parentElement?.style.removeProperty('overflow');
    }
    running.current.clear();
    const host = list.current;
    if (!host || !before.current.size) return;
    const bounds = host.getBoundingClientRect();
    const moves = [];
    for (const [card, old] of before.current) {
      if (!host.contains(card)) continue;
      const slot = card.parentElement!;
      const { top, height } = slot.getBoundingClientRect();
      if (Math.min(old.top, top) > bounds.bottom || Math.max(old.top + old.height, top + height) < bounds.top) continue;
      const dy = old.top - top;
      if (Math.abs(dy) < 0.5 && Math.abs(old.height - height) < 0.5) continue;
      moves.push({ card, slot, dy, from: old.height, to: height, full: card.offsetHeight });
    }
    before.current.clear();
    for (const { card, slot, dy, from, to, full } of moves) {
      const frame = (y: number, h: number) => ({
        transform: `translate3d(0,${y}px,0)`,
        ...(from === to ? {} : { clipPath: `inset(0 0 ${Math.max(0, full - h)}px 0 round var(--r-card))` }),
      });
      if (from > to || dy) slot.style.overflow = 'visible';
      const animation = card.animate([frame(dy, from), frame(0, to)], {
        duration: 245, easing: 'cubic-bezier(0.22, 1, 0.36, 1)',
      });
      running.current.set(card, { animation, from, to });
      const done = () => {
        if (running.current.get(card)?.animation !== animation) return;
        slot.style.removeProperty('overflow');
        running.current.delete(card);
      };
      animation.onfinish = animation.oncancel = done;
    }
  }, [openSet, search]);
  return { list, capture };
}

export function Policies({
  c,
  selectedGroup,
  onSelectGroup,
}: {
  c: Client;
  selectedGroup?: string | null;
  onSelectGroup?: (name: string | null) => void;
}) {
  const [sort, setSort] = useDisplaySort('members');
  const [hideUnavailable, setHideUnavailable] = useHideUnavailable();
  const groups = Array.isArray(c.source?.kernel.groups) ? c.source.kernel.groups : [];
  // Collapsed by default; any number of groups can be open at once.
  const [openSet, setOpenSet] = useState<ReadonlySet<string>>(() => new Set(selectedGroup ? [selectedGroup] : []));
  const [search, setSearch] = useState('');
  const motion = useGroupMotion(openSet, search);
  const [draft, setDraft] = useState<{ value: Group; previous: string | null } | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);

  // Arriving from the global-mode menu opens that group and brings it into view.
  useLayoutEffect(() => {
    if (!selectedGroup) return;
    if (search) setSearch('');
    if (!openSet.has(selectedGroup)) setOpenSet(old => new Set(old).add(selectedGroup));
    if (search || !openSet.has(selectedGroup)) return;
    const target = document.querySelector<HTMLElement>(`[data-group="${CSS.escape(selectedGroup)}"]`);
    if (target) target.scrollIntoView({ block: 'nearest', behavior: 'instant' });
    if (target || c.source) onSelectGroup?.(null);
  }, [selectedGroup, search, openSet, c.source, onSelectGroup]);

  const needle = search.trim().toLowerCase();
  const toggleGroup = (name: string) => {
    if (needle) return; // Search overrides expansion without changing manual choices.
    motion.capture();
    setOpenSet((old) => {
      const next = new Set(old);
      if (!next.delete(name)) next.add(name);
      return next;
    });
  };

  const editMember = (name: string, member: string, unpin = false) => void c.selectMember(name, member, unpin);
  const { policyIndex, probeGroups, label } = c;
  const running = c.status?.runtime.state === 'running';
  const runningGroups = running ? c.status?.groups : undefined;
  const groupByName = useMemo(() => new Map(groups.map(g => [g.name, g])), [groups]);
  const outbounds = c.source?.kernel.outbounds;
  const typeByName = useMemo(() => new Map((outbounds ?? []).map(o => [o.name, o.type])), [outbounds]);

  // Repeated nested groups share a route. A pending selection invalidates the
  // probe path, not the acknowledged route displayed in the header.
  const { pathOf, probePath } = useMemo(() => {
    const nodeNames = [...policyIndex.nodes.keys()];
    const groupNames = [...groupByName.keys()];
    const pathsFor = (graph: typeof runningGroups) => {
      const paths = new Map<string, ReturnType<typeof resolveGroupPath>>();
      return (name: string) => {
        let path = paths.get(name);
        if (!path) {
          path = resolveGroupPath(name, graph ?? [], nodeNames, groupNames);
          paths.set(name, path);
        }
        return path;
      };
    };
    const pathOf = pathsFor(runningGroups);
    return { pathOf, probePath: probeGroups === runningGroups ? pathOf : pathsFor(probeGroups) };
  }, [groupByName, policyIndex, runningGroups, probeGroups]);

  const summaries = useMemo(() => groups.map(g => {
    const entry = running ? policyIndex.groups.get(g.name) : undefined;
    const runtime = entry?.runtime;
    const runtimeMembers = entry?.members;
    const allMemberNames = runtimeMembers ? [...runtimeMembers.keys()] : [...new Set(Array.isArray(g.members) ? g.members : [])];
    const activeMember = runtime?.current && runtimeMembers?.has(runtime.current) ? runtime.current : null;
    const headerMember = smartHeaderMember(runtime, g);
    // Count availability once per snapshot. Only visible dots need a tone;
    // availability belongs to this group, not to the nested leaf's sample.
    let healthy = 0, unknown = 0;
    for (const name of allMemberNames) {
      const available = runtimeMembers?.get(name)?.available;
      if (available === true) healthy++;
      else if (available !== false) unknown++;
    }
    const healthLabel = `${healthy} / ${allMemberNames.length} 个成员可用` + (unknown ? ` · ${unknown} 个未知` : '');
    const health = allMemberNames.slice(0, MAX_DOTS).map(name => {
      const available = runtimeMembers?.get(name)?.available;
      const ms = available === true ? scopedMemberProbe(policyIndex, g.name, name)?.probe_ms : null;
      const tone = available === false ? 'bad' : available !== true ? 'off' : latencyTone(ms) === 'ok' ? 'ok' : 'mid';
      return { name, tone, on: name === activeMember };
    });
    return { g, runtime, runtimeMembers, allMemberNames, activeMember, headerMember, health, healthLabel };
  }), [groups, running, policyIndex]);
  const visibleGroups = useMemo(() => summaries.flatMap(summary => {
    const filteredMemberNames = matchingMembers(summary.g, summary.allMemberNames, needle, label);
    return filteredMemberNames ? [{ ...summary, filteredMemberNames }] : [];
  }), [summaries, needle, label]);

  const describe = (summary: typeof visibleGroups[number]) => {
    const { g, runtime, activeMember, headerMember } = summary;
    const wt = weighted(g.type);
    const pin = pinnable(g.type);
    const busy = c.groupProbing(g.name);
    const site = g.type === 'smart' && !g.fixed && !runtime?.fixed && (runtime?.selection_mode ?? g.smart?.scope ?? 'site') === 'site';
    const pending = c.pendingSelection?.(g.name);
    const common = site && headerMember && headerMember === runtime?.most_used_member ? headerMember : null;
    // For a site summary only the first hop comes from smartHeaderMember.
    // Nested groups still follow their acknowledged current, just like the sample.
    const headerLeaf = headerMember && (groupByName.has(headerMember) || policyIndex.groups.has(headerMember))
      ? pathOf(headerMember).node : headerMember;
    const currentProbe = headerMember && (!site || headerLeaf) ? scopedMemberProbe(policyIndex, g.name, headerMember) : undefined;
    const headerIssue = headerLeaf && headerMember
      ? c.nodeProbeFeedback?.(headerLeaf, policyMemberProbe(policyIndex, g.name, headerMember)?.probe_at)
      : undefined;
    const headerWeight = wt && headerMember ? g.priority?.[headerMember] ?? 1 : 1;
    const path = pathOf(g.name);
    const currentLabel = path.node ? c.label(path.node) : '无可用节点';
    const hops = site
      ? [headerLeaf ? c.label(headerLeaf) : '无可用节点']
      : [...path.via.map(c.label), !pending && g.fixed && activeMember && g.fixed !== activeMember && path.node ? `暂代 ${currentLabel}` : currentLabel];
    return {
      ...summary, wt, pin, busy, currentProbe, headerWeight, hops, hasRuntime: !!runtime,
      common, pending, headerIssue,
    };
  };
  const probeText = (g: Group, probe: { probe_ms?: number | null; probe_error?: string } | undefined, weight: number) =>
    g.type === 'smart'
      ? smartProbe(probe?.probe_ms, probe?.probe_error, weight)
      : weightedProbe(probe?.probe_ms, probe?.probe_error, weight);

  const allOpen = visibleGroups.length > 0 && visibleGroups.every(({ g }) => openSet.has(g.name));

  const renderMembers = ({
    g, runtime, runtimeMembers, wt, pin, activeMember, allMemberNames, filteredMemberNames, hasRuntime,
    common, pending,
  }: ReturnType<typeof describe>) => {
    const visible = hideUnavailable ? filteredMemberNames.filter(m => !shouldHideMember({
      name: m,
      available: runtimeMembers?.get(m)?.available ?? null,
      isSelected: m === activeMember || m === common || m === pending?.member || (g.type === 'select' && g.selected === m),
      isPinned: g.fixed === m,
      isGroup: groupByName.has(m),
    })) : filteredMemberNames;
    const rows = displaySorted(visible, sort, label, m => {
      const ms = scopedMemberProbe(policyIndex, g.name, m)?.probe_ms;
      return ms == null ? null : ms * (wt ? g.priority?.[m] ?? 1 : 1);
    });
    const chosen = pending?.member || pickedMember(g, hasRuntime, activeMember);
    return (
      <div className="member-grid" data-smart={g.type === 'smart' || undefined}>
        <GlideThumb dep={chosen} motion="member" />
        {rows.map((m) => {
          const member = runtimeMembers?.get(m);
          const probe = scopedMemberProbe(policyIndex, g.name, m);
          const isPinned = g.fixed === m;
          const picked = chosen === m;
          const standIn = !!g.fixed && !isPinned && activeMember === m && !pending;
          const showPin = pending ? pin && !pending.unpin && picked : isPinned;
          const nested = groupByName.get(m);
          const isGroup = !!nested || (running && policyIndex.groups.has(m));
          // A nested group shows the latency of the node it currently leaves through: that is the one to measure.
          const leaf = isGroup ? probePath(m).node : m;
          const target = member && leaf && leaf !== 'direct' && leaf !== 'reject' && policyIndex.nodes.has(leaf) ? leaf : null;
          const recent = target ? policyMemberProbe(policyIndex, g.name, m) : undefined;
          const interruption = target ? c.nodeProbeFeedback?.(target, recent?.probe_at) : undefined;
          const nodeReading = recent && recent.probe_at !== probe?.probe_at && !interruption
            ? probeLabel(recent.probe_ms, recent.probe_error) : null;
          const testing = c.memberProbing(m) || (!!target && c.memberProbing(target));
          const w = wt ? g.priority?.[m] ?? 1 : 1;
          const measuredAt = probeTime(probe?.probe_at);
          const nestedNode = isGroup ? pathOf(m).node : null;
          const protoType = member?.protocol ?? typeByName.get(m) ?? '';
          const isDirectOrReject = m === 'direct' || m === 'reject';
          const subtitle = isGroup ? `→ ${nestedNode ? c.label(nestedNode) : '无可用节点'}`
            : isDirectOrReject ? PROTOCOL[m] : protoType ? protocolInfo(protoType).label : '—';
          const usage = g.type === 'smart' ? smartUsage(member?.tcp_dials_10m, runtime?.most_used_member === m) : null;
          const toggleOrSelect = () => {
            if (c.doc.saving) return;
            if (g.type === 'select') editMember(g.name, m);
            else if (pin) editMember(g.name, isPinned ? '' : m, isPinned);
          };
          const region = regionOf(c.label(m)) ?? regionOf(m);
          return (
            <div
              key={m}
              className={'row member' + (picked ? ' on' : '')}
              data-picked={picked || undefined}
              role="button"
              aria-pressed={picked}
              aria-disabled={c.doc.saving || (!pin && g.type !== 'select')}
              tabIndex={0}
              data-member={m}
              {...tip(usage ? `${c.label(m)} · ${subtitle}\n${usage.detail}` : undefined)}
              onClick={(e) => {
                // Some WebViews bubble clicks on descendants of disabled buttons.
                if (!(e.target as Element).closest('.nt-test')) toggleOrSelect();
              }}
              onKeyDown={(e) => activate(e, toggleOrSelect)}
            >
              {region && !isGroup ? (
                <span className="lead is-flag">{isoToFlag(region.iso)}</span>
              ) : nested ? (
                <GroupIcon value={nested.icon} type={nested.type} group={m} running={c.status?.runtime.state === 'running'} />
              ) : (
                <span className="lead">
                  <Icon name={m === 'direct' ? 'direct' : m === 'reject' ? 'shield' : 'nodes'} size={22} />
                </span>
              )}
              <span className="row-text">
                <span className="row-t">
                  {region && !isGroup ? bareName(c.label(m)) : c.label(m)}
                  {showPin && <Icon name="pin" size={12} />}
                </span>
                <span className="row-s">
                  {usage ? <span className="smart-usage" data-tone={usage.tone}>{usage.label}</span> : subtitle}
                  {usage && isGroup && ` ${subtitle}`}
                  {standIn && ' · 暂代'}
                  {nodeReading && ` · 最近测速 ${nodeReading}`}
                </span>
              </span>
              <button
                type="button"
                className={
                  'row-num nt-test num' +
                  (testing
                    ? ' spin'
                    : ' lat-' + (interruption ? 'off' : probe?.probe_error ? 'bad' : latencyTone(probe?.probe_ms ?? null)))
                }
                data-weight={w}
                {...tip(
                  !target
                    ? undefined
                    : (interruption ? `${interruption} · 上次 ${probeText(g, probe, w)}` : '测试此节点') +
                        (nodeReading ? ` · 最近节点测速 ${nodeReading} · 组内 ${probeText(g, probe, w)}` : '') +
                        (probe?.probe_error ? ' · ' + probeFailureTitle(probe.probe_error) : '') +
                        (measuredAt === '—' ? '' : ' · ' + measuredAt),
                )}
                disabled={c.probeLocked || testing || !target}
                onClick={(e) => {
                  e.stopPropagation();
                  if (target) void c.probe('node', target);
                }}
                onKeyDown={(e) => e.stopPropagation()}
                aria-label={'成员测速 ' + c.label(m) + ' · ' + (interruption ?? probeText(g, probe, w))}
              >
                {testing ? (
                  <Icon name="refresh" size={14} />
                ) : (
                  <span>{metric(interruption ?? probeText(g, probe, w))}</span>
                )}
              </button>
            </div>
          );
        })}
        {!rows.length && <Empty>{hideUnavailable && allMemberNames.length > 0 ? '暂无可用成员' : '暂无成员'}</Empty>}
      </div>
    );
  };

  const renderGroup = (d: ReturnType<typeof describe>) => {
    const { g, pin, busy, hasRuntime, hops, health, healthLabel, currentProbe, headerWeight } = d;
    const open = !!needle || openSet.has(g.name);
    const more = d.allMemberNames.length - MAX_DOTS;
    return (
      <div key={g.name} className={'policy-slot' + (open ? ' expanded' : '')}>
        <section className={'card pcard' + (open ? ' is-open' : '')} data-group={g.name}>
          <div
            className="pc-head"
            role="button"
            tabIndex={0}
            aria-expanded={open}
            aria-label={c.label(g.name)}
            onClick={() => toggleGroup(g.name)}
            onKeyDown={(e) => activate(e, () => toggleGroup(g.name))}
          >
            <GroupIcon value={g.icon} type={g.type} group={g.name} running={c.status?.runtime.state === 'running'} />
            <div className="row-text">
              <div className="pc-name">
                <span className="row-t">{c.label(g.name)}</span>
                {pin && g.fixed && (
                  <button
                    type="button"
                    className="pc-unpin-chip"
                    {...tip('已固定到 ' + c.label(g.fixed) + '，点击取消固定')}
                    disabled={c.doc.saving}
                    onClick={(e) => {
                      e.stopPropagation();
                      editMember(g.name, '', true);
                    }}
                    onKeyDown={(e) => e.stopPropagation()}
                    aria-label="取消固定，恢复自动选择"
                  >
                    <Icon name="pin" size={11} />
                    取消固定
                  </button>
                )}
              </div>
              <span className="row-s pc-route" {...tip(groupSummary(g.type, hops.join(' → ')), true)}>
                {groupTypeLabel(g.type)}
                <i>·</i>
                {hops.map((hop, i) => (
                  <Fragment key={i}>
                    {i > 0 && <i>›</i>}
                    {i === hops.length - 1 ? <b>{hop}</b> : hop}
                  </Fragment>
                ))}
              </span>
            </div>
            <span className="pc-health" aria-label={healthLabel} {...tip(healthLabel)}>
              {health.map((h) => (
                <i key={h.name} className={'hd-' + h.tone + (h.on ? ' is-current' : '')} />
              ))}
              {more > 0 && <em className="num">+{more}</em>}
            </span>
            <span
              className={'pc-lat num lat-' + (d.headerIssue ? 'off' : currentProbe?.probe_error ? 'bad' : latencyTone(currentProbe?.probe_ms ?? null))}
              {...tip([d.headerIssue && `上次 ${probeText(g, currentProbe, headerWeight)}`, d.headerMember && c.label(d.headerMember), probeFailureTitle(currentProbe?.probe_error)].filter(Boolean).join(' · '))}
            >
              {metric(hasRuntime ? d.headerIssue ?? probeText(g, currentProbe, headerWeight) : '—')}
            </span>
            <div className="pc-actions" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
              <button
                type="button"
                className={'ib' + (busy ? ' spin' : '')}
                {...tip('策略组测速')}
                disabled={c.probeLocked || busy || !health.length}
                onClick={() => void c.probe('group', g.name)}
                data-action="test-group"
                aria-label="策略组测速"
              >
                <Icon name={busy ? 'refresh' : 'bolt'} size={15} />
              </button>
              <button
                type="button"
                className="ib"
                {...tip('编辑策略组')}
                disabled={c.doc.saving}
                onClick={() => setDraft({ value: g, previous: g.name })}
                data-action="edit-group"
                aria-label="编辑策略组"
              >
                <Icon name="edit" size={15} />
              </button>
              <button
                type="button"
                className="ib danger"
                {...tip('删除策略组')}
                disabled={c.doc.saving}
                onClick={() => setDeleting(g.name)}
                aria-label="删除策略组"
              >
                <Icon name="trash" size={15} />
              </button>
            </div>
            <span className="pc-chev" aria-hidden="true">
              <Icon name="chevDown" size={14} stroke={2} />
            </span>
          </div>
          <PolicyReveal open={open}>{() => renderMembers(d)}</PolicyReveal>
        </section>
      </div>
    );
  };

  return (
    <>
      <PageBar
        tabs={
          <button
            type="button"
            className="btn"
            disabled={!visibleGroups.length || !!needle}
            onClick={() => {
              motion.capture();
              setOpenSet(allOpen ? new Set() : new Set(visibleGroups.map(({ g }) => g.name)));
            }}
          >
            <StableText current={allOpen ? '全部收起' : '全部展开'} items={['全部展开', '全部收起']} />
          </button>
        }
        search={<SearchInput value={search} onChange={setSearch} ariaLabel="搜索策略组或成员节点" placeholder="搜索" />}
        filtered={hideUnavailable || sort !== 'config'}
        menu={
          <>
            <MenuField label="成员排序">
              <DisplaySortSelect value={sort} onChange={setSort} ariaLabel="成员显示排序" />
            </MenuField>
            <MenuField label="隐藏不可用">
              <SettingSwitch ariaLabel="隐藏不可用" on={hideUnavailable} onToggle={setHideUnavailable} />
            </MenuField>
          </>
        }
        action={
          <button
            type="button"
            className="btn primary"
            disabled={!c.connected || c.doc.saving}
            onClick={() => setDraft({ previous: null, value: { name: '', type: 'select', members: [] } })}
            data-action="new-group"
          >
            <Icon name="plus" size={14} />
            添加
          </button>
        }
      />
      <div className="policies" ref={motion.list}>
        {visibleGroups.map(summary => renderGroup(describe(summary)))}
        {!visibleGroups.length && (
          <section className="card">
            <Empty>{groups.length ? '没有匹配的策略组或节点' : c.connected ? '暂无策略组' : '未连接'}</Empty>
          </section>
        )}
      </div>

      {draft && <GroupEditor c={c} value={draft.value} previous={draft.previous} close={() => setDraft(null)} />}
      {deleting && (
        <ConfirmModal
          danger
          confirmLabel="删除"
          title={'删除策略组「' + deleting + '」？'}
          close={() => setDeleting(null)}
          onConfirm={() =>
            void (async () => {
              if (
                await c.edit((d) => {
                  removeEntity(d, 'groups', deleting);
                  validateGraph(
                    d,
                    (c.status?.nodes ?? []).map((n) => n.name),
                  );
                })
              )
                setDeleting(null);
            })()
          }
          busy={c.doc.saving || c.busy.has('save')}
        >
          <LocalError text={c.error} />
        </ConfirmModal>
      )}
    </>
  );
}

function GroupEditor({ c, value, previous, close }: { c: Client; value: Group; previous: string | null; close: () => void }) {
  const [g, setG] = useState<Group>(() => structuredClone(value));
  const [saveError, setSaveError] = useState('');
  const [sourceChanged, setSourceChanged] = useState(false);
  const [weightDrafts, setWeightDrafts] = useState<Record<string, string>>({});
  const [query, setQuery] = useState('');
  const [previewBusy, setPreviewBusy] = useState(false);
  const set = (key: string, v: any) => {
    setG((old) => {
      const n = structuredClone(old);
      setField(n, key, v);
      return n;
    });
    if (saveError) setSaveError('');
  };
  const owner = subscriptionGroup(c.source, previous ?? undefined);
  const locallyModified = !!(previous && owner?.overlay?.groups?.[previous]);
  const previousMembers = previous ? c.policyIndex.groups.get(previous)?.runtime.members : undefined;
  const [preview, setPreview] = useState<string[]>(() => {
    if (!previous || (!value.include_group && !value.filter)) return [];
    const manual = new Set(value.members ?? []);
    return (previousMembers ?? [])
      .map((m) => m.name)
      .filter((n) => !manual.has(n));
  });
  const [previewErrors, setPreviewErrors] = useState<Record<string, string>>({});
  const [validating, setValidating] = useState(false);
  const previewCall = (params: Record<string, unknown>) => core<GroupPreviewReply>('group.filter_preview', params);
  const nodeNames = (c.status?.nodes ?? []).map((n) => n.name).join('\0');

  useEffect(() => {
    let live = true;
    setPreviewBusy(true);
    setPreviewErrors({});
    const timer = window.setTimeout(() => {
      void previewGroupSource(previewCall, g, previous)
        .then((r) => {
          if (live) {
            setPreview(Array.isArray(r?.names) ? r.names : []);
            setPreviewErrors(r?.errors && typeof r.errors === 'object' ? r.errors : {});
            setPreviewBusy(false);
          }
        })
        .catch(() => {
          if (live) {
            setPreviewErrors({ [g.include_group ? '来源策略组' : '包含（正则）']: '无法获取正则预览' });
            setPreviewBusy(false);
          }
        });
    }, 200);
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [g.include_group, g.filter, g.exclude_filter, previous, c.source, nodeNames]);

  const written = g.members ?? [];
  const legacyRuntime =
    !g.include_group &&
    !g.filter &&
    dynamic(g) &&
    ['use', 'include_all', 'include_all_proxies', 'include_all_providers'].every((k) => JSON.stringify(g[k]) === JSON.stringify(value[k]))
      ? (previousMembers ?? []).map((m) => m.name)
      : [];
  const dynamicMembers = [...new Set([...preview, ...legacyRuntime])].filter((n) => !written.includes(n));
  const effective = [...written, ...dynamicMembers];
  const missing = [...new Set([...Object.keys(g.priority ?? {}), ...Object.keys(weightDrafts)])].filter((n) => !effective.includes(n));



  const weightErrors = () =>
    Object.fromEntries(
      Object.entries(weightDrafts)
        .filter(([, v]) => !v.trim() || !Number.isFinite(Number(v)) || Number(v) <= 0 || Number(v) > 100)
        .map(([n]) => [c.label(n) + ' 权重', '权重须为 (0, 100]，不能为空']),
    );
  const formGroup = () => {
    const next = structuredClone(g);
    if (weighted(g.type))
      for (const [n, v] of Object.entries(weightDrafts)) {
        next.priority ??= {};
        next.priority[n] = Number(v);
      }
    return next;
  };
  const candidates = [...new Set([...(c.source ? names(c.source) : []), ...(c.status?.nodes ?? []).map((n) => n.name)])].filter((n) => n !== g.name);
  const changeType = (type: string) => {
    if (g.fixed && !pinnable(type)) {
      setFieldErrors({ 类型: '请先解除固定' });
      return;
    }
    const errors = weightErrors();
    if (Object.keys(errors).length) {
      setFieldErrors(errors);
      return;
    }
    const next = formGroup();
    next.type = type;
    if (type === 'select') {
      delete next.probe;
      delete next.tolerance;
      delete next.priority;
      delete next.damping;
      delete next.smart;
    } else {
      delete next.selected;
      if (type !== 'url-test' && type !== 'smart') {
        delete next.tolerance;
        delete next.damping;
      }
      if (type !== 'smart') delete next.smart;
      if (!weighted(type)) delete next.priority;
      next.probe ??= { url: '' };
    }
    setG(next);
    setWeightDrafts({});
  };
  const flip = (n: string) => {
    if (written.includes(n)) {
      if (g.fixed === n) {
        setFieldErrors({ 手动成员: '请先解除固定' });
        return;
      }
      const next = structuredClone(g);
      next.members = written.filter((m) => m !== n);
      if (next.selected === n) delete next.selected;
      if (!dynamic(next)) {
        if (next.priority) delete next.priority[n];
        setWeightDrafts((old) => {
          const v = { ...old };
          delete v[n];
          return v;
        });
      }
      setG(next);
    } else set('members', [...written, n]);
  };
  const { raw, setRaw, error, setError, fieldErrors, setFieldErrors, parseFromRaw, prepareForSave, toggleRaw } = useEntityRawToggle<Group>({
    jsonLabel: '策略组 JSON',
    invalidMessage: '原文不是有效的策略组配置',
    sourceText: c.doc.saved,
    sourceFormat: c.doc.savedFormat,
    entityPath: previous ? ['kernel', 'groups', 'name:' + previous] : undefined,
    toFormValue: () => groupFormSources(formGroup(), value, sourceChanged),
    fromFormValue: groupFormValue,
    onExitRaw: (next) => {
      setG(next);
      setWeightDrafts({});
      setSourceChanged(false);
    },
  });

  useLayoutEffect(() => {
    const el = document.querySelector<HTMLElement>('.policy-editor-v2 [aria-invalid="true"]');
    if (!el) return;
    for (let p = el.parentElement; p; p = p.parentElement) if (p instanceof HTMLDetailsElement) p.open = true;
    el.focus();
    el.scrollIntoView({ block: 'nearest' });
  }, [fieldErrors]);
  const move = (i: number, dir: number) => {
    set('members', moveItem(written, i, dir as -1 | 1));
  };
  const save = async () => {
    setError('');
    setSaveError('');
    setFieldErrors({});
    if (raw === null && !validName(g.name)) {
      setFieldErrors({ 名称: '名称无效（1–64 字节，无空白）' });
      return;
    }
    if (raw === null && Object.keys(weightErrors()).length) {
      setFieldErrors(weightErrors());
      return;
    }
    setValidating(true);
    try {
      const parsedRaw = raw === null ? null : parseFromRaw(raw);
      if (raw !== null && !parsedRaw) return;
      const next = raw === null ? prepareForSave(groupFormValue(groupFormSources(formGroup(), value, sourceChanged))) : parsedRaw!;
      const urlError = groupProbeURLError(next);
      if (urlError) {
        setFieldErrors({ [raw === null ? '探测URL（必填）' : '策略组 JSON']: urlError });
        return;
      }
      if (owner && previous && next.name !== previous) {
        setFieldErrors({ [raw !== null ? '策略组 JSON' : '名称']: '订阅策略组名称由远端管理；请复制为手动组后重命名' });
        return;
      }
      const d = structuredClone(c.source!);
      putEntity(d, 'groups', previous, next);
      validateGraph(
        d,
        (c.status?.nodes ?? []).map((n) => n.name),
      );
      const checked = await previewGroupSource(previewCall, next, previous);
      if (Object.keys(checked.errors).length) {
        setFieldErrors(raw !== null ? { '策略组 JSON': Object.values(checked.errors).join('；') } : checked.errors);
        return;
      }
      if (
        await c.edit(
          (d) => {
            putEntity(d, 'groups', previous, next);
            validateGraph(
              d,
              (c.status?.nodes ?? []).map((n) => n.name),
            );
          },
          (e) => setSaveError(errorText(e)),
        )
      )
        close();
    } catch (e) {
      const text = errorText(e);
      setFieldErrors({ [raw !== null ? '策略组 JSON' : text === SOURCE_GROUP_ERROR ? '来源策略组' : text.includes('名称') ? '名称' : '手动成员']: text });
    } finally {
      setValidating(false);
    }
  };
  const weightInput = (n: string) => (
    <Field label={c.label(n) + ' 权重'}>
      <input
        className="inp sm weight-inp"
        aria-label={c.label(n) + ' 权重'}
        type="number"
        step="0.1"
        min="0.001"
        max="100"
        value={weightDrafts[n] ?? g.priority?.[n] ?? 1}
        onChange={(e) => setWeightDrafts((old) => ({ ...old, [n]: e.target.value }))}
      />
    </Field>
  );
  const custom = g.tolerance !== undefined || Object.values(g.damping ?? {}).some((v) => v !== undefined);

  return (
    <Modal
      className="policy-editor-v2"
      fieldErrors={{ ...fieldErrors, ...(raw === null ? previewErrors : {}) }}
      title={previous ? '编辑策略组' : '添加策略组'}
      close={close}
      save={() => void save()}
      busy={validating || c.doc.saving || c.busy.has('save')}
      wide
      headerExtra={
        <RawJsonToggle
          active={raw !== null}
          onToggle={() => {
            setSaveError('');
            toggleRaw(weightErrors);
          }}
        />
      }
    >
      <div className="pe-form-body">
        {raw !== null ? (
          <RawJsonField label="策略组 JSON" value={raw} onChange={setRaw} />
        ) : (
          <>
            <section className="pe-section">
              <h4>基本信息</h4>
              <div className="pe-basic">
                <Field label="名称">
                  <input className="inp" value={g.name} onChange={(e) => set('name', e.target.value)} data-field="group-name" />
                </Field>
                <Field label="类型">
                  <Select
                    className="inp"
                    value={g.type}
                    onChange={(v) => changeType(v)}
                    options={[...new Set([...TYPES, g.type])].map((t) => ({ value: t, label: LABEL[t] ?? t }))}
                  />
                </Field>
              </div>
              {owner && (
                <div className="subscription-overlay-note">
                  {locallyModified && <span className="ktag overlay-tag">已本地修改</span>}
                  <span>修改仅在本机生效。</span>
                  {locallyModified && (
                    <button
                      type="button"
                      className="btn sm"
                      onClick={() =>
                        void c.selectSubscription(owner.id, { restore_group: previous }).then((ok) => {
                          if (ok) close();
                        })
                      }
                    >
                      恢复订阅原样
                    </button>
                  )}
                </div>
              )}
              <details className="pe-details">
                <summary tabIndex={0}>图标与外观{g.icon ? ' · 已设置' : ''}</summary>
                <Field label="图标 URL">
                  <input className="inp" value={g.icon ?? ''} onChange={(e) => set('icon', e.target.value)} placeholder="https://…" />
                </Field>
              </details>
            </section>

            <section className="pe-section">
              <div className="pe-section-head">
                <h4>成员与权重</h4>
                {weighted(g.type) && (
                  <button
                    type="button"
                    className="btn sm"
                    onClick={() => {
                      set(
                        'priority',
                        Object.fromEntries([...new Set([...Object.keys(g.priority ?? {}), ...effective, ...missing])].map((n) => [n, 1])),
                      );
                      setWeightDrafts({});
                    }}
                  >
                    权重设为 1
                  </button>
                )}
              </div>
              <Field label="来源策略组">
                <Select
                  className="inp"
                  disabled={g.type === 'relay'}
                  value={g.include_group ?? ''}
                  onChange={(v) => {
                    setG((old) => selectGroupSource(old, v));
                    setSourceChanged(true);
                    setFieldErrors({});
                  }}
                  options={[
                    { value: '', label: '不指定（保留原有来源）' },
                    ...(c.source?.kernel.groups ?? [])
                      .filter((source) => source.name !== previous && source.name !== g.name)
                      .map((source) => ({ value: source.name, label: source.name })),
                  ]}
                />
              </Field>
              <div className="pe-two">
                <Field label="包含（正则）">
                  <input
                    className="inp"
                    value={g.filter ?? ''}
                    placeholder="例如 (?i)港|HK|Hong Kong"
                    onChange={(e) => {
                      set('filter', e.target.value);
                      setFieldErrors({});
                    }}
                  />
                </Field>
                <Field label="排除（正则）">
                  <input
                    className="inp"
                    disabled={!g.filter && !g.include_group}
                    value={g.exclude_filter ?? ''}
                    placeholder="例如 (?i)过期|剩余|官网"
                    onChange={(e) => {
                      set('exclude_filter', e.target.value);
                      setFieldErrors({});
                    }}
                  />
                </Field>
              </div>
              <div className="pe-member-info">
                <span>
                  手动 {written.length} · 动态 {dynamicMembers.length}
                </span>
                {previewBusy && <span role="status">更新匹配结果…</span>}
              </div>
              {fieldErrors['手动成员'] && (
                <div className="field-error" role="alert">
                  {fieldErrors['手动成员']}
                </div>
              )}
              <div className={'pe-members' + (weighted(g.type) ? ' weighted' : '')}>
                <div className="pe-member-head" aria-hidden="true">
                  <span>成员</span>
                  <span>来源</span>
                  {weighted(g.type) && <span>权重</span>}
                  <span className="r">操作</span>
                </div>
                {effective.map((n, i) => {
                  const manual = i < written.length;
                  return (
                    <div className="pe-member-row" key={n} data-member-name={n} data-origin={manual ? 'manual' : 'dynamic'}>
                      <span className="pe-member-name" {...tip(c.label(n), true)}>
                        {c.label(n)}
                      </span>
                      <span className="pe-origin">{manual ? '手动' : '动态'}</span>
                      {weighted(g.type) && weightInput(n)}
                      <div className="pe-member-actions">
                        {manual ? (
                          <>
                            <MoveButtons subject="成员" index={i} count={written.length} onMove={(dir) => move(i, dir)} />
                            <button
                              type="button"
                              className="ib danger"
                              {...tip('移除成员')}
                              onClick={() => flip(n)}
                              aria-label="移除成员"
                            >
                              <Icon name="x" size={14} />
                            </button>
                          </>
                        ) : (
                          <span>自动同步</span>
                        )}
                      </div>
                    </div>
                  );
                })}
                {!effective.length && <Empty>{previewBusy ? '正在匹配动态成员…' : '尚无成员，请选择来源或添加手动成员'}</Empty>}
              </div>
              {weighted(g.type) && missing.length > 0 && (
                <details className="pe-details pe-missing">
                  <summary tabIndex={0}>暂缺节点（{missing.length}）</summary>
                  {missing.map((n) => (
                    <div className="pe-missing-row" key={n}>
                      <span {...tip(c.label(n), true)}>{c.label(n)}</span>
                      {weightInput(n)}
                    </div>
                  ))}
                </details>
              )}
              <details className="pe-details pe-add">
                <summary tabIndex={0}>添加手动成员</summary>
                <SearchInput
                  value={query}
                  onChange={setQuery}
                  placeholder="搜索名称"
                  ariaLabel="搜索可用成员"
                  className="search-full"
                />
                <div className="pe-candidates">
                  {candidates
                    .filter((n) => c.label(n).toLowerCase().includes(query.toLowerCase()))
                    .map((n) => (
                      <Checkbox key={n} variant="chip" checked={written.includes(n)} onChange={() => flip(n)}>
                        {c.label(n)}
                      </Checkbox>
                    ))}
                </div>
              </details>
            </section>

            {['smart', 'url-test', 'fallback', 'load-balance'].includes(g.type) && (
              <section className="pe-section">
                <h4>自动探测</h4>
                <Field label="探测URL（必填）">
                  <input className="inp" value={g.probe?.url ?? ''} onChange={(e) => set('probe', { ...(g.probe ?? {}), url: e.target.value })} />
                </Field>
                <div className="pe-three">
                  {(['interval', 'timeout', 'expected_status'] as const).map((key) => (
                    <Field key={key} label={{ interval: '探测间隔', timeout: '探测超时', expected_status: '预期状态码' }[key]}>
                      <input
                        className="inp"
                        placeholder={{ interval: groupProbeInterval(g.type), timeout: '5s', expected_status: '例如 200-299/302' }[key]}
                        value={g.probe?.[key] ?? ''}
                        onChange={(e) => {
                          const probe = { ...(g.probe ?? {}) };
                          setField(probe, key, e.target.value);
                          set('probe', probe);
                        }}
                      />
                    </Field>
                  ))}
                </div>
                {weighted(g.type) && (
                  <details className="pe-details pe-advanced">
                    <summary tabIndex={0}>
                      切换条件 · {custom ? '已自定义' : '20 ms · 10% · 确认 2 次 · 保持 30 秒'}
                    </summary>
                    <div className="pe-two">
                      <Field label="切换容差（ms）">
                        <input
                          className="inp"
                          type="number"
                          min="0"
                          max="5000"
                          placeholder="20"
                          value={durationNumber(g.tolerance, 'ms')}
                          onChange={(e) => set('tolerance', e.target.value === '' ? undefined : e.target.value + 'ms')}
                        />
                      </Field>
                      <Field label="相对改善（%）">
                        <input
                          className="inp"
                          type="number"
                          min="0"
                          max="90"
                          placeholder="10"
                          value={g.damping?.relative_improvement == null ? '' : g.damping.relative_improvement * 100}
                          onChange={(e) =>
                            set('damping', { ...g.damping, relative_improvement: e.target.value === '' ? undefined : Number(e.target.value) / 100 })
                          }
                        />
                      </Field>
                      <Field label="确认轮数">
                        <input
                          className="inp"
                          type="number"
                          min="2"
                          max="5"
                          placeholder="2"
                          value={g.damping?.confirm_rounds ?? ''}
                          onChange={(e) => set('damping', { ...g.damping, confirm_rounds: e.target.value === '' ? undefined : Number(e.target.value) })}
                        />
                      </Field>
                      <Field label="最短保持（s）">
                        <input
                          className="inp"
                          type="number"
                          min="0"
                          max="1800"
                          placeholder="30"
                          value={durationNumber(g.damping?.min_dwell, 's')}
                          onChange={(e) => set('damping', { ...g.damping, min_dwell: e.target.value === '' ? undefined : e.target.value + 's' })}
                        />
                      </Field>
                    </div>
                    {g.type === 'smart' && (
                      <div className="pe-two">
                        <Field label="选择方式">
                          <Segmented
                            value={g.smart?.scope ?? 'site'}
                            options={[
                              { value: 'site', label: '按网站' },
                              { value: 'group', label: '按组' },
                            ]}
                            onChange={(scope) => set('smart', { ...g.smart, scope })}
                          />
                        </Field>
                        <Field label="探索率（%）">
                          <input
                            className="inp"
                            type="number"
                            min="0"
                            max="5"
                            step="0.1"
                            placeholder="0"
                            value={g.smart?.exploration_rate == null ? '' : g.smart.exploration_rate * 100}
                            onChange={(e) =>
                              set('smart', { ...g.smart, exploration_rate: e.target.value === '' ? undefined : Number(e.target.value) / 100 })
                            }
                          />
                        </Field>
                      </div>
                    )}
                  </details>
                )}
              </section>
            )}
          </>
        )}
        <LocalError text={saveError || error} />
      </div>
    </Modal>
  );
}

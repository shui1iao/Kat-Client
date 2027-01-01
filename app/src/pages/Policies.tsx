import { metric } from '../components/metric';
import { moveItem } from '../client/presentation';
import { useEntityRawToggle } from '../client/entityRawToggle';
import { weightedProbe, smartProbe, groupSummary, groupTypeLabel, resolveGroupPath } from '../client/groupDisplay';
import { subscriptionGroup } from '../client/subscription';
import { Checkbox, GlideThumb, DisplaySortSelect, Empty, MoveButtons, SearchInput, Segmented, Select, StableText, IconButton, MenuItem, CopyButton } from '../components/ui';
import { useContextMenu } from '../components/Menu';
import { entityAction, insideRow, probeAction } from '../components/EntityActions';
import { RuleEditor, type RuleDraft } from './Rules';
import { LocalChanges, LocalChangesTool, type LocalTab } from '../components/LocalChanges';
import { ProbeAllTool } from '../components/ProbeAllTool';
import { durationNumber, pinChoice, smartHeaderMember } from '../client/groupSelection';
import { protocolInfo } from '../components/ProtocolTag';
import { Fragment, useState, useEffect, useLayoutEffect, useMemo, useRef, type KeyboardEvent } from 'react';
import { GroupIcon } from '../components/GroupIcon';
import { BarTool, PageBar, filterClass } from '../components/PageBar';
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

const TYPES = ['select', 'smart', 'url-test', 'fallback'];
const LABEL: Record<string, string> = { select: 'Select', smart: 'Smart', 'url-test': 'URL Test', fallback: 'Fallback' };

function activate(e: KeyboardEvent, fn: () => void) {
  if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
    e.preventDefault();
    fn();
  }
}

// Only hide a matching prefix when GroupIcon actually paints that flag.
// A service badge, a custom image (including one loaded later), or an exit
// in a different region must keep the original label.
function nestedExit(group: string, name: string) {
  const iso = regionOf(group)?.iso;
  if (!iso) return name;
  const flag = isoToFlag(iso);
  if (!name.startsWith(flag)) return name;
  // Punctuation is part of the exit name: "-1" and "1" are distinct.
  const short = name.slice(flag.length).trimStart();
  if (!short) return name;
  return <><span className="same-region-prefix">{name.slice(0, -short.length)}</span>{short}</>;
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

// Freeze the slot at its destination. Only the card's shell changes height;
// its own radius and shadow travel together, with a fixed grid inside.
function useGroupMotion(openSet: ReadonlySet<string>, search: string) {
  const list = useRef<HTMLDivElement>(null);
  const before = useRef(new Map<HTMLElement, { top: number; height: number }>());
  const running = useRef(new Map<HTMLElement, Animation>());
  const capture = () => {
    before.current.clear();
    if (!list.current || search.trim() || reducedMotion()) return;
    for (const card of list.current.querySelectorAll<HTMLElement>('.pcard')) {
      const { top, height } = card.getBoundingClientRect();
      before.current.set(card, { top, height });
    }
  };
  useLayoutEffect(() => {
    for (const [card, animation] of running.current) {
      animation.cancel();
      card.parentElement?.style.removeProperty('height');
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
      moves.push({ card, slot, dy, from: old.height, to: height });
    }
    before.current.clear();
    for (const { card, slot, dy, from, to } of moves) {
      const frame = (y: number, h: number) => ({
        transform: `translate3d(0,${y}px,0)`,
        ...(from === to ? {} : { height: `${h}px` }),
      });
      if (from !== to) slot.style.height = `${to}px`;
      const animation = card.animate([frame(dy, from), frame(0, to)], {
        duration: 245, easing: 'cubic-bezier(0.22, 1, 0.36, 1)',
      });
      running.current.set(card, animation);
      const done = () => {
        if (running.current.get(card) !== animation) return;
        slot.style.removeProperty('height');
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
  const [local, setLocal] = useState<LocalTab | null>(null);
  const [rule, setRule] = useState<RuleDraft | null>(null);
  const menu = useContextMenu(c.source);

  // Arriving from the global-mode menu opens that group and brings it into view.
  useLayoutEffect(() => {
    if (!selectedGroup) return;
    if (search) setSearch('');
    if (!openSet.has(selectedGroup)) setOpenSet(old => new Set(old).add(selectedGroup));
    if (search || !openSet.has(selectedGroup)) return;
    const target = motion.list.current?.querySelector<HTMLElement>(`[data-group="${CSS.escape(selectedGroup)}"]`);
    if (target) target.scrollIntoView({ block: 'nearest', behavior: 'instant' });
    if (target || c.source) onSelectGroup?.(null);
  }, [selectedGroup, search, openSet, c.source, onSelectGroup, motion.list]);

  const needle = search.trim().toLowerCase();
  // Search overrides expansion without changing manual choices.
  const groupToggle = (name: string) => entityAction(!!needle, () => {
    motion.capture();
    setOpenSet((old) => {
      const next = new Set(old);
      if (!next.delete(name)) next.add(name);
      return next;
    });
  });

  const editMember = (name: string, member: string, unpin = false) => void c.selectMember(name, member, unpin);
  const { policyIndex, probeGroups, label } = c;
  // Match button:disabled on the role-button rows and otherwise opaque latency labels.
  const waitingStyle = c.checkingStatus ? { opacity: 0.45 } : undefined;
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
    // Availability belongs to this group, not to the nested leaf's sample.
    let healthy = 0, unknown = 0;
    for (const name of allMemberNames) {
      const available = runtimeMembers?.get(name)?.available;
      if (available === true) healthy++;
      else if (available !== false) unknown++;
    }
    const healthLabel = `${healthy} / ${allMemberNames.length} 个成员可用` + (unknown ? ` · ${unknown} 个未知` : '');
    return { g, runtime, runtimeMembers, allMemberNames, activeMember, headerMember, healthLabel };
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
    const nested = headerMember && (groupByName.has(headerMember) || policyIndex.groups.has(headerMember));
    const headerLeaf = nested ? pathOf(headerMember).node : headerMember;
    // Keep displaying the acknowledged route, but never probe through a pending hop.
    const probeReady = runtime && probeGroups.includes(runtime) && (!nested || probePath(headerMember).node === headerLeaf);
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
      leaf: probeReady && headerLeaf && policyIndex.nodes.has(headerLeaf) ? headerLeaf : null,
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
    const select = g.type === 'select';
    const readOnly = !pin && !select;
    // The session's saving flag can change between render and activation.
    const choiceDisabled = () => c.checkingStatus || c.doc.saving || readOnly;
    return (
      <div className="member-grid" data-weighted={wt && rows.some(m => (g.priority?.[m] ?? 1) !== 1) || undefined}>
        <GlideThumb dep={chosen} motion="member" />
        {rows.map((m) => {
          const member = runtimeMembers?.get(m);
          const probe = scopedMemberProbe(policyIndex, g.name, m);
          const isPinned = g.fixed === m;
          const picked = chosen === m;
          const standIn = !!g.fixed && !isPinned && activeMember === m && !pending;
          const choice = pin ? pinChoice(m, g.fixed, pending) : { member: m, unpin: false };
          const showPin = choice.unpin;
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
          const exitName = nestedNode ? c.label(nestedNode) : '无可用节点';
          const subtitle = isGroup ? `→ ${exitName}`
            : isDirectOrReject ? c.label(m) : protoType ? protocolInfo(protoType).label : '—';
          const usage = g.type === 'smart' ? smartUsage(member?.tcp_dials_10m, runtime?.most_used_member === m) : null;
          const usageText = usage && <span className="smart-usage" data-tone={usage.tone}>{usage.label}</span>;
          const probeMember = probeAction(c, 'node', target, testing);
          const choose = {
            disabled: choiceDisabled(),
            onClick: () => {
              if (choiceDisabled()) return;
              editMember(g.name, choice.member, choice.unpin);
            },
          };
          const memberMenu = menu.on(`${g.name}\0${m}`, c.label(m), () => (
            <>
              <MenuItem icon="bolt" {...probeMember}>测速</MenuItem>
              {/* Only the menu suppresses reselecting the current member. */}
              {select && <MenuItem icon="check" disabled={picked || choose.disabled} onClick={choose.onClick}>使用此节点</MenuItem>}
              {pin && <MenuItem icon="pin" {...choose}>{showPin ? '取消固定' : '固定到此节点'}</MenuItem>}
              <CopyButton variant="menu" text={c.label(m)} label="复制名称" />
            </>
          ));
          const region = regionOf(c.label(m)) ?? regionOf(m);
          return (
            <div
              key={m}
              className={'row member' + (picked ? ' on' : '')}
              data-picked={picked || undefined}
              role="button"
              aria-pressed={picked}
              aria-disabled={choose.disabled}
              tabIndex={0}
              data-member={m}
              data-subgroup={isGroup || undefined}
              data-fixed={readOnly || c.checkingStatus || undefined}
              style={waitingStyle}
              onContextMenu={memberMenu}
              {...tip(usage ? `${c.label(m)} · ${subtitle}\n${usage.detail}` : isGroup || w !== 1 ? `${c.label(m)} · ${subtitle}` : undefined)}
              onClick={(e) => {
                // Some WebViews bubble clicks on descendants of disabled buttons.
                if (!(e.target as Element).closest('.nt-test')) choose.onClick();
              }}
              onKeyDown={(e) => activate(e, choose.onClick)}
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
              <span className="row-t">
                <span className="member-name ell" {...tip(usage ? null : c.label(m), true)}>
                  {region && !isGroup ? bareName(c.label(m)) : c.label(m)}
                </span>
                {showPin && <Icon name="pin" size={12} />}
                {isGroup && usageText}
              </span>
              <span className="row-s" {...tip(isGroup && !usage ? subtitle : null, true)}>
                {isGroup ? <>→ {nestedExit(m, exitName)}</> : usageText ?? subtitle}
                {standIn && ' · 暂代'}
                {nodeReading && ` · 最近测速 ${nodeReading}`}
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
                    : (interruption ? `${interruption} · 上次 ${probeText(g, probe, w)}` : w === 1 ? '测试此节点' : `测试此节点 · ${probeText(g, probe, w)}`) +
                        (nodeReading ? ` · 最近节点测速 ${nodeReading} · 组内 ${probeText(g, probe, w)}` : '') +
                        (probe?.probe_error ? ' · ' + probeFailureTitle(probe.probe_error) : '') +
                        (measuredAt === '—' ? '' : ' · ' + measuredAt),
                )}
                {...insideRow(probeMember)}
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
    const { g, pin, busy, hasRuntime, hops, healthLabel, currentProbe, headerWeight, leaf } = d;
    const open = !!needle || openSet.has(g.name);
    const testing = !!leaf && c.memberProbing(leaf);
    const probeLeaf = probeAction(c, 'node', leaf, testing);
    const probeGroup = probeAction(c, 'group', d.allMemberNames.length ? g.name : null, busy);
    const editGroup = entityAction(c.doc.saving, () => setDraft({ value: g, previous: g.name }));
    const toggle = groupToggle(g.name);
    const unpin = pin && g.fixed ? entityAction(c.checkingStatus || c.doc.saving, () => editMember(g.name, '', true)) : null;
    const groupMenu = menu.on(g.name, c.label(g.name), () => {
      const owner = subscriptionGroup(c.source, g.name);
      return (
        <>
          <MenuItem icon="bolt" {...probeGroup}>测速</MenuItem>
          <MenuItem icon="edit" {...editGroup}>编辑</MenuItem>
          <MenuItem icon={open ? 'chevUp' : 'chevDown'} {...toggle}>{open ? '收起' : '展开'}</MenuItem>
          {unpin && <MenuItem icon="pin" {...unpin}>取消固定</MenuItem>}
          {owner?.overlay?.groups?.[g.name] && <MenuItem icon="undo" onClick={() => setLocal('groups')}>查看本地修改</MenuItem>}
          {!owner && <MenuItem icon="trash" disabled={c.doc.saving} onClick={() => setDeleting(g.name)}>删除</MenuItem>}
        </>
      );
    });
    return (
      <div key={g.name} className={'policy-slot' + (open ? ' expanded' : '')}>
        <section className={'card pcard' + (open ? ' is-open' : '')} data-group={g.name}>
          <div
            className="pc-head"
            role="button"
            tabIndex={0}
            aria-expanded={open}
            aria-label={c.label(g.name)}
            onClick={toggle.onClick}
            onContextMenu={groupMenu}
            onKeyDown={(e) => activate(e, toggle.onClick)}
          >
            <GroupIcon value={g.icon} type={g.type} group={g.name} running={c.status?.runtime.state === 'running'} />
            <div className="pc-title">
              <span className="row-t pc-name" {...tip(c.label(g.name), true)}>{c.label(g.name)}</span>
              <span className="pc-type">{groupTypeLabel(g.type)}</span>
            </div>
            <div className="pc-exit">
              <span className="pc-route" {...tip(groupSummary(g.type, hops.join(' → ')), true)}>
                {hops.map((hop, i) => (
                  <Fragment key={i}>
                    {i > 0 && <i>›</i>}
                    {i === hops.length - 1 ? <b>{hop}</b> : hop}
                  </Fragment>
                ))}
              </span>
              {unpin && (
                <button
                  type="button"
                  className="pc-unpin-chip"
                  {...tip('已固定到 ' + c.label(g.fixed) + '，点击取消固定')}
                  {...insideRow(unpin)}
                  aria-label={`取消固定，${c.label(g.name)} 从 ${c.label(g.fixed)} 恢复自动选择`}
                >
                  <Icon name="pin" size={11} />
                  取消固定
                </button>
              )}
            </div>
            <button
              type="button"
              className={'pc-lat num' + (testing ? ' spin' : ' lat-' + (d.headerIssue ? 'off' : currentProbe?.probe_error ? 'bad' : latencyTone(currentProbe?.probe_ms ?? null)))}
              style={waitingStyle}
              {...insideRow(probeLeaf)}
              aria-label={`${leaf ? c.label(leaf) : '当前节点'}延迟 ${probeText(g, currentProbe, headerWeight)}，测速`}
              {...tip([leaf && `测试 ${c.label(leaf)}`, d.headerIssue && `上次 ${probeText(g, currentProbe, headerWeight)}`, probeFailureTitle(currentProbe?.probe_error), healthLabel].filter(Boolean).join(' · '))}
            >
              {testing ? <Icon name="refresh" size={14} /> : metric(hasRuntime ? d.headerIssue ?? probeText(g, currentProbe, headerWeight) : '—')}
            </button>
            <div className="pc-actions" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
              <IconButton
                icon={busy ? 'refresh' : 'bolt'}
                label={`策略组测速 ${c.label(g.name)}`}
                hint="策略组测速"
                spin={busy}
                {...probeGroup}
                data-action="test-group"
              />
              <IconButton
                icon="edit"
                label="编辑策略组"
                {...editGroup}
                data-action="edit-group"
              />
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
        search={<SearchInput value={search} onChange={setSearch} ariaLabel="搜索策略组或成员节点" placeholder="搜索策略组或节点" />}
        filters={
          <>
            <DisplaySortSelect className={filterClass(sort !== 'config')} value={sort} onChange={setSort} ariaLabel="成员显示排序" />
            <BarTool icon="eyeOff" label="隐藏超时" text="隐藏超时" on={hideUnavailable} onClick={() => setHideUnavailable(!hideUnavailable)} />
            <BarTool
              icon={allOpen ? 'chevUp' : 'chevDown'}
              label={allOpen ? '全部收起' : '全部展开'}
              text={<StableText current={allOpen ? '全部收起' : '全部展开'} items={['全部展开', '全部收起']} />}
              disabled={!visibleGroups.length || !!needle}
              onClick={() => {
                motion.capture();
                setOpenSet(allOpen ? new Set() : new Set(visibleGroups.map(({ g }) => g.name)));
              }}
            />
          </>
        }
        action={
          <>
          <LocalChangesTool c={c} tab="groups" onOpen={() => setLocal('groups')} />
          <ProbeAllTool c={c} />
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
          </>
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

      {menu.element}
      {local && <LocalChanges c={c} initial={local} close={() => setLocal(null)} onEditGroup={(g) => setDraft({ value: g, previous: g.name })}
        onEditRule={(value, patch) => setRule({ index: -1, value, patch })} />}
      {rule && <RuleEditor c={c} draft={rule} close={() => setRule(null)} />}
      {draft && <GroupEditor c={c} value={draft.value} previous={draft.previous} close={() => setDraft(null)} onDelete={() => setDeleting(draft.previous)} />}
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
              ) {
                setDeleting(null);
                setDraft(null);
              }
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

export function GroupEditor({ c, value, previous, close, onDelete }: { c: Client; value: Group; previous: string | null; close: () => void; onDelete: () => void }) {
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
      footerLeft={previous && !owner && <button type="button" className="btn danger" onClick={onDelete}>删除</button>}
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
                        void c.undoable(`${c.label(previous)} 已恢复订阅原样`, (commits) => c.selectSubscription(owner.id, { restore_group: previous, edit_only: true }, undefined, commits)).then((ok) => {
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
                            <IconButton icon="x" label="移除成员" danger onClick={() => flip(n)} />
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

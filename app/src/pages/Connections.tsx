import { metric } from '../components/metric';
import { useVirtualRows } from '../lib/virtualRows';
import { useResetHover } from '../lib/useResetHover';
import { Component, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { tip } from '../components/Tooltip';
import { processCounts } from '../client/flowRule';
import { FlowEntry, flowToggleProps, useFlowEntries } from '../components/FlowEntry';
import { FlowNumCell } from '../components/FlowCells';
import { PolicyReveal } from '../components/PolicyReveal';
import { Icon } from '../components/Icon';
import { ProcessIcon } from '../components/EntityIcons';
import { LocalError, Modal } from '../components/Editors';
import { BarTool, PageBar, PauseTool, filterClass } from '../components/PageBar';
import { Empty, SearchInput, Segmented, Select, StableText, Swap, IconButton, MenuItem, CopyButton } from '../components/ui';
import { useContextMenu } from '../components/Menu';
import { connectionOrder, pressedIntent, retainedOrder, type CloseIntent, type ConnectionPress, type DisplayOrder } from '../client/connectionOrder';
import { captureCloseTargets } from '../client/normalize';
import { checkFrozenClosures } from '../client/presentation';
import { errorText } from '../lib/errors';
import { clockStr, showBytes, showRate } from '../client/display';
import type { ClosedConnection, ConnectionInfo, ConnectionsReply } from '../client/types';
import type { Client } from '../client/useClient';
import { activeCounts, matchesFlow, type FlowPick } from '../client/flow';

export type ConnTab = 'active' | 'closed';
type ConnSort = 'newest' | 'rate' | 'traffic';

interface ProcessBucket {
  key: string;
  name: string;
  path?: string;
  items: (ConnectionInfo | ClosedConnection)[];
  totalRate: number | null;
  totalBytes: number;
  latestAt: number;
}

interface FrozenSnapshot {
  pending: number[];
  awaitingClosed: boolean;
  rates: Record<number, number | null>;
  data: ConnectionsReply;
}

type CloseTarget = CloseIntent['target'];

export function Connections({
  c,
  tab,
  onTab,
  pick,
  onClearPick,
  selectedId,
  onSelectId,
}: {
  c: Client;
  tab: ConnTab;
  onTab: (t: ConnTab) => void;
  /** Program, policy, node or region chosen on the overview. */
  pick: FlowPick | null;
  onClearPick: () => void;
  selectedId?: number | null;
  onSelectId?: (id: number | null) => void;
}) {
  const running = c.status?.runtime.state === 'running';
  const live = running || c.coreUnreachable || c.checkingConnections ? c.connectionSnapshot ?? null : null;
  const error = running || live ? c.connectionError ?? '' : '';
  const readOnly = !running || !!error || c.checkingConnections;
  const [q, setQ] = useState('');
  const [pickedProcess, setProcess] = useState('*');
  const [preferredSort, setSortBy] = useState<ConnSort>('rate');
  const sortBy = tab === 'closed' && preferredSort === 'rate' ? 'traffic' : preferredSort;
  const [groupByProc, setGroupByProc] = useState(false);
  const [openProcs, setOpenProcs] = useState<Set<string>>(() => new Set());
  const [localSelection, setLocalSelection] = useState<{ instance?: string; id: number } | null>(null);
  const { entryProps, editor } = useFlowEntries(c);
  const [closing, setClosing] = useState(false);
  const [frozenSnap, setFrozenSnap] = useState<FrozenSnapshot | null>(null);
  const [hovering, setHovering] = useState(false);
  const lastOrder = useRef<DisplayOrder | null>(null);
  const [confirmation, setConfirmation] = useState<CloseTarget & { label?: string; matched: boolean } | null>(null);
  const tableRef = useRef<HTMLDivElement>(null);
  const menu = useContextMenu(`${tab} ${live?.connection_instance}`);
  const menuTarget = useRef<CloseTarget | null>(null);
  const pressed = useRef<ConnectionPress | null>(null);

  // Only an explicit pause owns a snapshot, its rates and close capability.
  const instance = live?.connection_instance;
  const frozen = live && frozenSnap?.data.connection_instance === instance ? frozenSnap : null;
  const paused = !!frozen;
  const data = frozen?.data ?? live;
  const canHover = tab === 'active';
  const active = data?.active ?? [];
  const loadingClosed = (running || !!live || c.checkingConnections || c.coreUnreachable) &&
    (c.closedReady === false || !!frozen?.awaitingClosed);
  const closed = loadingClosed ? [] : data?.closed ?? [];
  const list: (ConnectionInfo | ClosedConnection)[] = tab === 'active' ? active : closed;
  const closeReply = readOnly ? null : data;
  const rates = frozen?.rates ?? c.connectionSpeeds;
  const rateOf = (id: number) => rates?.[id] ?? null;

  useEffect(() => {
    if (!frozen) setFrozenSnap(null);
    if (!canHover) setHovering(false);
    if (readOnly || !live || confirmation?.connection_instance !== instance) setConfirmation(null);
  }, [!!live, instance, canHover, frozen, confirmation, readOnly]);

  // A close can return before the core unregisters the last member. Recheck
  // pending groups against ordinary publications, never add live rows here.
  useEffect(() => {
    if (!live || readOnly || !frozen?.pending.length) return;
    const next = checkFrozenClosures(frozen, live);
    if (next !== frozen) setFrozenSnap(prev => prev === frozen ? next : prev);
  }, [frozen, live, readOnly]);

  // A freeze taken just after navigation may only have the one-row overview.
  // Fill the closed tab once without changing any captured active flows.
  useEffect(() => {
    if (!live || !c.closedReady || !frozen?.awaitingClosed) return;
    setFrozenSnap(prev => !prev || prev !== frozen ? prev : {
      ...prev, data: { ...prev.data, closed: live.closed }, awaitingClosed: false,
    });
  }, [live, frozen, c.closedReady]);

  const setPaused = (next: boolean) => {
    setFrozenSnap(next && data ? {
      data, rates, pending: [], awaitingClosed: loadingClosed,
    } : null);
  };
  const handleTableMouseEnter = () => {
    if (canHover) setHovering(true);
  };
  const handleTableMouseLeave = () => setHovering(false);
  useResetHover(() => {
    handleTableMouseLeave();
    pressed.current = null;
    menuTarget.current = null;
  });

  const localId = localSelection && localSelection.instance === instance ? localSelection.id : null;
  const selected = selectedId !== undefined ? selectedId : localId;
  const selectConn = (next: number | null) => {
    if (selectedId === undefined) setLocalSelection(next === null ? null : { instance, id: next });
    onSelectId?.(next);
  };

  const needle = q.trim().toLowerCase();
  const autoOpen = (bucket: ProcessBucket) => !!needle && bucket.items.length <= 8;
  const toggleProcGroup = (bucket: ProcessBucket) => {
    if (autoOpen(bucket)) return;
    const { key } = bucket;
    setOpenProcs((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  // A tick can replace a button under the pointer or add members to a group
  // between press and click. Never transfer the gesture to the new targets.
  useEffect(() => {
    const cancel = () => { pressed.current = null; };
    const escape = (e: KeyboardEvent) => { if (e.key === 'Escape') cancel(); };
    const outside = (e: PointerEvent) => {
      if (!(e.target instanceof Node) || !pressed.current?.element.contains(e.target)) cancel();
    };
    window.addEventListener('pointerdown', cancel, true);
    window.addEventListener('pointercancel', cancel, true);
    window.addEventListener('pointerup', outside, true);
    window.addEventListener('keydown', escape, true);
    return () => {
      window.removeEventListener('pointerdown', cancel, true);
      window.removeEventListener('pointercancel', cancel, true);
      window.removeEventListener('pointerup', outside, true);
      window.removeEventListener('keydown', escape, true);
    };
  }, []);
  const blurPress = (ev: React.FocusEvent<HTMLElement>) => {
    if (pressed.current?.element === ev.currentTarget) pressed.current = null;
  };
  const closeButton = (target: CloseTarget | null, prompt?: CloseIntent['prompt']) => {
    const intent = target && { target, prompt };
    return {
      disabled: closing || !target,
      onBlur: blurPress,
      onPointerDown: (ev: React.PointerEvent<HTMLButtonElement>) => {
        if (ev.button === 0) pressed.current = { element: ev.currentTarget, kind: 'pointer', intent };
      },
      onKeyDown: (ev: React.KeyboardEvent<HTMLButtonElement>) => {
        if (ev.key !== ' ' && ev.key !== 'Enter') return;
        if (ev.repeat) return ev.preventDefault();
        pressed.current = { element: ev.currentTarget, kind: 'keyboard', intent };
      },
      onKeyUp: (ev: React.KeyboardEvent<HTMLButtonElement>) => {
        // A cancelled Space must not turn into a fresh zero-detail click.
        const down = pressed.current;
        if (ev.key === ' ' && (down?.kind !== 'keyboard' || down.element !== ev.currentTarget)) ev.preventDefault();
      },
      onClick: (ev: React.MouseEvent<HTMLButtonElement>) => {
        if (prompt) ev.stopPropagation(); // Process rows also toggle on click.
        const down = pressed.current;
        pressed.current = null;
        const action = pressedIntent(down, ev.currentTarget, ev.detail ? 'pointer' : 'keyboard', intent, !ev.detail);
        if (closing || !action || action.target.connection_instance !== instance) return;
        if (action.prompt) setConfirmation({ ...action.target, ...action.prompt });
        else void closeCaptured(action.target);
      },
    };
  };

  async function closeCaptured(target: CloseTarget | null) {
    if (readOnly || closing || !target || !target.connection_instance || !target.ids.length || target.connection_instance !== instance) return;
    setClosing(true);
    try {
      await c.closeConnections(target);
      setFrozenSnap(prev => !prev || prev.data.connection_instance !== target.connection_instance ? prev : {
        ...prev, pending: [...new Set([...prev.pending, ...target.ids])],
      });
      setConfirmation(null);
    } catch (e) {
      c.setError(errorText(e));
    } finally {
      setClosing(false);
    }
  }

  // A program without a row left in this list no longer filters it.
  const process = pickedProcess === '*' || list.some((x) => (x.process_name || '') === pickedProcess) ? pickedProcess : '*';
  useEffect(() => {
    if (live && (tab === 'active' || !loadingClosed) && process !== pickedProcess) setProcess('*');
  }, [live, tab, loadingClosed, process, pickedProcess]);
  const narrowed = !!needle || process !== '*' || !!pick;
  const byProcess = list.filter((x) => (!pick || matchesFlow(x, pick, c.label)) && (process === '*' || (x.process_name || '') === process));
  const shown = needle
    ? byProcess.filter((x) =>
        [
          x.dest_host,
          x.host,
          x.target,
          x.dest_ip,
          x.process_name,
          x.process_path,
          x.rule,
          x.network,
          ...(Array.isArray(x.chain) ? x.chain : []).map(c.label),
        ].some((v) => v && String(v).toLowerCase().includes(needle)),
      )
    : byProcess;

  // A deliberate change of view starts with its own normal sort. Never carry
  // an ID or a process position across kernel instances.
  const scope = JSON.stringify([tab, sortBy, groupByProc, needle, process, pick?.column, pick?.key]);
  const previous = canHover && (paused || hovering) ? lastOrder.current : null;
  const moved = previous ? new Map<number, number>() : undefined;
  const order = retainedOrder(previous, instance, scope, shown, selected, moved);
  const activeSelectedId = order.selected;
  const toggleConn = (id: number) => selectConn(activeSelectedId === id ? null : id);
  const sorted = connectionOrder(shown, order.ids, x => x.id, (a, b) => {
    if (sortBy === 'rate') {
      const diff = (rateOf(b.id) ?? -1) - (rateOf(a.id) ?? -1);
      if (diff !== 0) return diff;
    }
    if (sortBy === 'traffic') {
      const diff = b.up + b.down - (a.up + a.down);
      if (diff !== 0) return diff;
    }
    const ta = Date.parse(tab === 'closed' ? (a as ClosedConnection).end : a.start) || 0;
    const tb = Date.parse(tab === 'closed' ? (b as ClosedConnection).end : b.start) || 0;
    return tb - ta || b.id - a.id;
  });

  const activeCount = activeCounts(active).active;
  const closeShown = tab === 'active' ? captureCloseTargets(closeReply, sorted) : null;

  // Build process buckets when "按进程" mode is active
  let procBuckets: ProcessBucket[] = [];
  if (groupByProc) {
    const map = new Map<string, ProcessBucket>();
    for (const x of sorted) {
      const rawName = (x.process_name || '').trim();
      const key = rawName ? rawName.toLowerCase() : '__unknown__';
      let b = map.get(key);
      if (!b) {
        b = {
          key,
          name: rawName || '未知进程',
          path: x.process_path,
          items: [],
          totalRate: null,
          totalBytes: 0,
          latestAt: 0,
        };
        map.set(key, b);
      }
      if (!b.path && x.process_path) b.path = x.process_path;
      b.items.push(x);
      const r = tab === 'active' ? rateOf(x.id) : null;
      if (b.items.length === 1) b.totalRate = r;
      else b.totalRate = b.totalRate == null || r == null ? null : b.totalRate + r;
      b.totalBytes += x.up + x.down;
      const ts = Date.parse(tab === 'closed' ? (x as ClosedConnection).end : x.start) || 0;
      if (ts > b.latestAt) b.latestAt = ts;
    }
    procBuckets = connectionOrder([...map.values()], order.groups, b => b.key, (a, b) => {
      if (sortBy === 'rate' && b.totalRate !== a.totalRate) {
        return (b.totalRate ?? -1) - (a.totalRate ?? -1);
      }
      if (sortBy === 'traffic' && b.totalBytes !== a.totalBytes) {
        return b.totalBytes - a.totalBytes;
      }
      if (sortBy === 'newest' && b.latestAt !== a.latestAt) {
        return b.latestAt - a.latestAt;
      }
      return b.totalBytes - a.totalBytes || b.items.length - a.items.length || (a.name < b.name ? -1 : 1);
    });
  }

  // One committed order even while paused: changing view retires the old
  // positions for good, and a hovered resume starts from the frozen display.
  useLayoutEffect(() => {
    lastOrder.current = canHover ? {
      instance, scope, rows: sorted, groups: procBuckets.map(b => b.key),
    } : null;
    if (pressed.current && (readOnly || !pressed.current.element.isConnected)) pressed.current = null;
    if (readOnly || !menu.element) menuTarget.current = null;
    if (selected !== activeSelectedId) selectConn(activeSelectedId);
  });

  const prevViewRef = useRef({ instance, tab, groupByProc });
  useLayoutEffect(() => {
    const prev = prevViewRef.current;
    if (prev.instance !== instance) {
      setOpenProcs(keys => keys.size ? new Set<string>() : keys);
      setLocalSelection(null);
    }
    if (prev.instance !== instance || prev.tab !== tab || prev.groupByProc !== groupByProc) {
      pressed.current = null;
      menuTarget.current = null;
      prevViewRef.current = { instance, tab, groupByProc };
      if (tableRef.current) tableRef.current.scrollTop = 0;
    }
  }, [instance, tab, groupByProc]);

  const scrolledKeyRef = useRef<string | null>(null);
  const hasLoadedList = data !== null;
  const scrollKey = (id: number) => `${instance}:${tab}:${groupByProc ? 'proc' : 'flat'}:${id}:${hasLoadedList ? '1' : '0'}`;
  useEffect(() => {
    if (selectedId == null) {
      scrolledKeyRef.current = null;
      return;
    }
    const targetKey = scrollKey(selectedId);
    if (scrolledKeyRef.current === targetKey) {
      // A new representative isn't a new request to scroll or reopen a bucket.
      if (activeSelectedId != null) scrolledKeyRef.current = scrollKey(activeSelectedId);
      return;
    }
    const selector = `[data-conn-id="${CSS.escape(String(selectedId))}"]`;
    const sc = tableRef.current;
    if (!sc) return;
    // scrollIntoView treats the area under a sticky header as visible, and can
    // scroll the clipped process accordion instead of the table while opening.
    const head = sc.querySelector<HTMLElement>(':scope > .flow-head, :scope > .conn-grid-head');
    const reveal = () => {
      if (tableRef.current !== sc || scrolledKeyRef.current !== targetKey) return true;
      const row = sc.querySelector<HTMLElement>(selector);
      if (!row) return false;
      const bounds = sc.getBoundingClientRect();
      const top = head?.getBoundingClientRect().bottom ?? bounds.top;
      const rect = row.getBoundingClientRect();
      if (rect.top < top) sc.scrollTop += rect.top - top;
      else if (rect.bottom > bounds.bottom) sc.scrollTop += rect.bottom - bounds.bottom;
      return true;
    };
    // A collapsing detail above moves the row after it was revealed. Check once
    // more when the accordions rest, unless the user has scrolled meanwhile.
    const settle = (panels: Iterable<Element>) => {
      const moving = Array.from(panels).flatMap(p => p.getAnimations());
      const at = sc.scrollTop;
      if (moving.length) void Promise.allSettled(moving.map(a => a.finished)).then(() => {
        if (sc.scrollTop === at || sc.scrollTop >= sc.scrollHeight - sc.clientHeight - 1) reveal();
      });
    };
    const panels = sc.querySelectorAll('.pc-reveal');
    if (groupByProc) {
      const bucket = procBuckets.find(b => b.items.some(x => x.id === selectedId));
      if (!bucket) return;
      if (!autoOpen(bucket) && !openProcs.has(bucket.key)) {
        setOpenProcs(prev => new Set(prev).add(bucket.key));
        return;
      }
      scrolledKeyRef.current = targetKey;
      const panel = sc.querySelector(selector)?.closest('.conn-proc-bucket')?.querySelector(':scope > .pc-reveal');
      if (!panel?.getAnimations().length) reveal();
      settle(panels);
      return;
    }
    const idx = sorted.findIndex((x) => x.id === selectedId);
    if (idx < 0) return;
    scrolledKeyRef.current = targetKey;
    if (reveal()) return settle(panels);
    const viewHeight = sc.clientHeight - (head?.offsetHeight ?? 0);
    sc.scrollTop = Math.max(0, idx * 52 - Math.max(0, (viewHeight - 52) / 2));
    requestAnimationFrame(() => requestAnimationFrame(() => {
      if (!reveal()) requestAnimationFrame(reveal);
    }));
  }, [instance, selectedId, activeSelectedId, tab, groupByProc, hasLoadedList, sorted, procBuckets, openProcs, needle]);

  const renderConnRow = (x: ConnectionInfo | ClosedConnection, omitProcessCol: boolean) => {
    const name = x.dest_host || x.host || x.target;
    const spd = tab === 'active' ? rateOf(x.id) : null;
    const spdStr = spd == null ? '—' : spd === 0 ? '0 B/s' : showRate(spd);
    const isSel = activeSelectedId === x.id;
    const disconnect = (captured: CloseTarget | null) =>
      captured && captured.ids.length > 1 ? `断开 ${captured.ids.length} 个连接` : '断开连接';
    const rowIntent = () => {
      const target = tab === 'active' ? captureCloseTargets(closeReply, [x]) : null;
      return target && { target };
    };
    const menuItems = () => {
      // The menu refreshes with this row, but its close action belongs to the
      // members selected when the menu opened, not later arrivals.
      const captured = closeReply ? menuTarget.current : null;
      return (
        <>
          <MenuItem icon="info" onClick={() => toggleConn(x.id)}>{isSel ? '收起详情' : '查看详情'}</MenuItem>
          <CopyButton variant="menu" text={name || x.target} label="复制目标" />
          <MenuItem icon="rules" disabled={!entryProps.canCreateRule} onClick={() => entryProps.onCreateRule(x)}>添加规则</MenuItem>
          {tab === 'active' && <MenuItem icon="x" {...closeButton(captured)}>{disconnect(captured)}</MenuItem>}
        </>
      );
    };
    const openMenu = menu.on(String(x.id), name || '连接', menuItems);

    return (
      <FlowEntry
        key={`${instance ?? ''}:${tab}:${x.id}`}
        {...entryProps}
        kind={tab}
        entry={x}
        nested={omitProcessCol}
        open={isSel}
        onToggle={() => toggleConn(x.id)}
        context={{
          onBlur: blurPress,
          onPointerDown: ev => {
            if (ev.button === 2 || ev.ctrlKey || ev.pointerType === 'touch') {
              pressed.current = { element: ev.currentTarget, kind: 'menu', intent: rowIntent() };
            }
          },
          onKeyDownCapture: ev => {
            if (ev.key !== 'ContextMenu' && !(ev.shiftKey && ev.key === 'F10')) return;
            ev.preventDefault();
            if (ev.repeat) return;
            pressed.current = null;
            menuTarget.current = rowIntent()?.target ?? null;
            const { left, bottom } = ev.currentTarget.getBoundingClientRect();
            menu.open(String(x.id), name || '连接', { x: left, y: bottom }, ev.currentTarget, menuItems);
          },
          onContextMenu: ev => {
            const down = pressed.current;
            pressed.current = null;
            const assistive = ev.button === 0 && !ev.ctrlKey && !ev.detail;
            if (down ? down.element !== ev.currentTarget || down.kind !== 'menu' : !assistive) return ev.preventDefault();
            menuTarget.current = pressedIntent(down, ev.currentTarget, 'menu', rowIntent(), assistive)?.target ?? null;
            openMenu(ev);
          },
        }}
        extraActions={tab === 'active' ? () => {
          const captured = captureCloseTargets(closeReply, [x]);
          return (
            <button
              type="button"
              className="btn sm danger"
              {...closeButton(captured)}
            >
              {disconnect(captured)}
            </button>
          );
        } : undefined}
      >
        {tab === 'active' ? (
          <FlowNumCell
            top={metric(spdStr)}
            topClass={'conn-rate-cell' + (!spd ? ' is-zero' : '')}
            bottom={metric(showBytes(x.up + x.down))}
          />
        ) : (
          <FlowNumCell top={clockStr((x as ClosedConnection).end)} topClass="dim" bottom={metric(showBytes(x.up + x.down))} />
        )}
      </FlowEntry>
    );
  };

  return (
    <div className="conn-single">
      <section className="card table-card conn-card">
        <PageBar
          tabs={
            <>
              <Segmented
                value={tab}
                onChange={onTab}
                options={[
                  {
                    value: 'active',
                    label: <StableText current={`活跃 ${data ? activeCount : '—'}`}  items={['活跃 999']} />,
                  },
                  {
                    value: 'closed',
                    label: <StableText current={`已关闭 ${loadingClosed ? '—' : closed.length}`} items={['已关闭 999']} />,
                  },
                ]}
              />
            </>
          }
          search={<SearchInput value={q} onChange={setQ} ariaLabel="搜索连接" />}
          filters={
            <>
              {pick ? (
                <BarTool icon="x" label={`取消筛选：${pick.label}`} text={pick.label} on aria-pressed={undefined} className="conn-pick" onClick={onClearPick} />
              ) : (
                <Select
                  ariaLabel="进程筛选"
                  className={filterClass(!groupByProc && process !== '*')}
                  value={groupByProc ? '*' : process}
                  disabled={groupByProc}
                  onChange={(v) => setProcess(v)}
                  options={[
                    { value: '*', label: '全部进程' },
                    ...(groupByProc ? [] : processCounts(list)).map(([name, n]) => ({ value: name, label: `${name || '未知'} (${n})` })),
                  ]}
                />
              )}
              <Select
                ariaLabel="连接排序"
                className={filterClass(false)}
                value={sortBy}
                onChange={(v) => setSortBy(v as ConnSort)}
                options={[
                  { value: 'newest', label: '按最新' },
                  ...(tab === 'active' ? [{ value: 'rate', label: '按速率' }] : []),
                  { value: 'traffic', label: '按流量' },
                ]}
              />
              <BarTool
                icon="layers"
                label="按进程分组"
                hint={groupByProc ? '取消按进程分组' : '按进程分组'}
                text="进程"
                on={groupByProc}
                className="proc-group-toggle"
                onClick={() => {
                  if (!groupByProc) setProcess('*');
                  setGroupByProc(!groupByProc);
                }}
              />
              <PauseTool paused={paused} disabled={!data} onToggle={() => setPaused(!paused)} />
            </>
          }
          action={
            <button
              type="button"
              className="btn"
              {...closeButton(closeShown, { matched: narrowed })}
            >
              {c.checkingConnections && live ? '刷新中…' : tab === 'active' && narrowed ? `关闭 ${closeShown?.ids.length ?? (sorted.length ? '—' : 0)} 个` : '关闭全部'}
            </button>
          }
        />
        <Swap id={tab} order={tab === 'active' ? 0 : 1}>

        <LocalError text={error} inset raw />
        <RowFocus table={tableRef} moved={moved} />

        <div
          ref={tableRef}
          className="conn-table-wrap"
          role="table"
          aria-busy={c.checkingConnections}
          aria-label={tab === 'active' ? '活跃连接' : '已关闭连接'}
          onMouseEnter={handleTableMouseEnter}
          onMouseMove={canHover && !hovering ? handleTableMouseEnter : undefined}
          onMouseLeave={handleTableMouseLeave}
        >
          {!groupByProc ? (
            <FlatConnRows tableRef={tableRef} sorted={sorted} tab={tab} renderConnRow={renderConnRow} />
          ) : (
            <>
              <div className={'conn-proc-group-grid conn-grid-head' + (tab === 'active' ? ' has-action' : '')} role="row">
                <span>进程 ({procBuckets.length})</span>
                <span>连接目标</span>
                <span className="r">{tab === 'active' ? '总速率' : '最近结束'}</span>
                <span className="r">总流量</span>
                {tab === 'active' && <span />}
              </div>
              {procBuckets.map((b) => {
                const isOpen = openProcs.has(b.key) || autoOpen(b);
                const uniqHosts: string[] = [];
                for (const it of b.items) {
                  const h = it.dest_host || it.host || it.target;
                  if (h && !uniqHosts.includes(h)) uniqHosts.push(h);
                  if (uniqHosts.length >= 3) break;
                }
                // Closed history is aggregated by the core and has no member IDs.
                const captured = tab === 'active' ? captureCloseTargets(closeReply, b.items) : null;
                const count = tab === 'closed' ? b.items.length : captured?.ids.length ?? activeCounts(b.items).active;
                const summaryText =
                  uniqHosts.join('、') + (count > uniqHosts.length ? ` 等 ${count} 条${tab === 'active' ? '连接' : '记录'}` : '');
                return (
                  <div className={'conn-proc-bucket' + (isOpen ? ' is-open' : '')} key={`${instance ?? ''}:${b.key}`}>
                    <div
                      className={'conn-proc-group-grid conn-proc-group-row' + (tab === 'active' ? ' has-action' : '')}
                      {...flowToggleProps(isOpen, () => toggleProcGroup(b))}
                    >
                      <span className="conn-proc-group-main" {...tip(b.path || b.name, true)}>
                        <span className={'conn-proc-chev' + (isOpen ? ' is-open' : '')}>
                          <Icon name="chevRight" size={14} />
                        </span>
                        <ProcessIcon name={b.name} path={b.path} />
                        <b className="ell">{b.name}</b>
                        <span className="conn-proc-count num">{count}</span>
                      </span>
                      <span className="conn-proc-summary ell">{summaryText || '—'}</span>
                      {tab === 'active' ? (
                        <span className={'conn-rate-cell num' + (!b.totalRate ? ' is-zero' : '')}>
                          {metric(b.totalRate == null ? '—' : b.totalRate > 0 ? showRate(b.totalRate) : '0 B/s')}
                        </span>
                      ) : (
                        <span className="r num dim">
                          {b.latestAt ? clockStr(new Date(b.latestAt).toISOString()) : '—'}
                        </span>
                      )}
                      <span className="r num">{metric(showBytes(b.totalBytes))}</span>
                      {tab === 'active' && (
                        <span className="conn-proc-right">
                          <IconButton
                            icon="x"
                            label={`断开 ${b.name} 的全部连接`}
                            hint={`断开 ${b.name} (${count})`}
                            xs
                            danger
                            className="row-more"
                            {...closeButton(captured, {
                              label: `${b.name} 的 ${count} 个活跃连接`,
                              matched: true,
                            })}
                          />
                        </span>
                      )}
                    </div>

                    <PolicyReveal open={isOpen}>
                      {() => (
                        <div className="conn-proc-children">
                          <div className="flow-head is-nested" role="row">
                            <span className="flow-subject">目标 · 规则</span>
                            <span>落地节点 · 策略</span>
                            <span className="r">{tab === 'active' ? '速率 / 总量' : '结束 / 总量'}</span>
                          </div>
                          {b.items.map((x) => renderConnRow(x, true))}
                        </div>
                      )}
                    </PolicyReveal>
                  </div>
                );
              })}
            </>
          )}

          {!sorted.length && (
            <Empty>
              {c.coreUnreachable ? '内核未响应' : c.checkingConnections && !error ? '正在读取连接…' : !running
                ? '内核未运行'
                : error ? '无法读取连接' : !data || (tab === 'closed' && loadingClosed) ? '正在读取连接…'
                : narrowed
                  ? '没有匹配的连接'
                  : tab === 'active'
                    ? '暂无活跃连接'
                    : '暂无已关闭连接'}
            </Empty>
          )}
        </div>
        </Swap>
      </section>

      {menu.element}
      {editor}
      {confirmation && confirmation.connection_instance === instance && !readOnly && (
        <Modal
          readOnly
          size="sm"
          title={
            confirmation.label
              ? `关闭 ${confirmation.label}？`
              : confirmation.matched
                ? `关闭匹配的 ${confirmation.ids.length} 个连接？`
                : `关闭全部 ${confirmation.ids.length} 个活跃连接？`
          }
          saveLabel="关闭"
          danger
          busy={closing}
          close={() => setConfirmation(null)}
          save={() => void closeCaptured(confirmation)}
        >
          <span>其他连接不受影响。</span>
        </Modal>
      )}
    </div>
  );
}

/** Read focus before React retires a representative. Restore only the row,
 * never a destructive button, menu or pending gesture, and never steal focus. */
class RowFocus extends Component<{
  table: React.RefObject<HTMLDivElement | null>;
  moved?: ReadonlyMap<number, number>;
}> {
  getSnapshotBeforeUpdate() {
    const { table, moved } = this.props;
    if (!moved?.size || !document.hasFocus()) return null;
    const entry = document.activeElement?.closest('.conn-entry');
    if (!entry || !table.current?.contains(entry)) return null;
    const id = entry.querySelector<HTMLElement>(':scope > [data-conn-id]')?.dataset.connId;
    return id ? moved.get(Number(id)) ?? null : null;
  }

  componentDidUpdate(_: unknown, __: unknown, id: number | null) {
    if (id == null || document.activeElement !== document.body || !document.hasFocus()) return;
    const row = this.props.table.current?.querySelector<HTMLElement>(`[data-conn-id="${id}"]`);
    if (row && !row.closest('[inert]')) row.focus({ preventScroll: true });
  }

  render() { return null; }
}

function FlatConnRows<T>({
  tableRef,
  sorted,
  tab,
  renderConnRow,
}: {
  tableRef: React.RefObject<HTMLDivElement | null>;
  sorted: T[];
  tab: 'active' | 'closed';
  renderConnRow: (x: T, compact: boolean) => React.ReactNode;
}) {
  const vRows = useVirtualRows(tableRef, sorted.length, 52);
  const slice = vRows.virtual ? sorted.slice(vRows.start, vRows.end) : sorted;
  return (
    <>
      <div className="flow-head" role="row">
        <span className="flow-subject">目标 · 进程 · 规则</span>
        <span>落地节点 · 策略</span>
        <span className="r">{tab === 'active' ? '速率 / 总量' : '结束 / 总量'}</span>
      </div>
      {vRows.topPad > 0 && <div style={{ height: vRows.topPad }} aria-hidden="true" />}
      {slice.map((x) => renderConnRow(x, false))}
      {vRows.bottomPad > 0 && <div style={{ height: vRows.bottomPad }} aria-hidden="true" />}
    </>
  );
}

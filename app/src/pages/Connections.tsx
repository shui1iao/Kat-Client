import { metric } from '../components/metric';
import { useVirtualRows } from '../lib/virtualRows';
import { useResetHover } from '../lib/useResetHover';
import { useEffect, useLayoutEffect, useRef, useState } from 'react';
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
import { captureCloseTargets } from '../client/normalize';
import { confirmedClosures } from '../client/presentation';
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
  paused: boolean;
  awaitingClosed: boolean;
  rates: Record<number, number | null>;
  data: ConnectionsReply;
}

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
  const [readBack, setReadBack] = useState<{ connection_instance: string; ids: number[] } | null>(null);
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
  const [confirmation, setConfirmation] = useState<{ connection_instance: string; ids: number[]; label?: string; matched: boolean } | null>(null);
  const tableRef = useRef<HTMLDivElement>(null);
  const menu = useContextMenu(`${tab} ${live?.connection_instance}`);

  // Freeze the list, its measured rates and the exact close capability as
  // one snapshot. A different kernel instance invalidates all three.
  const instance = live?.connection_instance;
  const frozen = live && frozenSnap?.data.connection_instance === instance ? frozenSnap : null;
  const paused = !!frozen?.paused;
  const hoverFrozen = !paused && tab === 'active' && !!frozen;
  const data = (paused || hoverFrozen) && frozen ? frozen.data : live;
  const active = data?.active ?? [];
  const loadingClosed = (running || !!live || c.checkingConnections || c.coreUnreachable) &&
    (c.closedReady === false || !!frozen?.awaitingClosed);
  const closed = loadingClosed ? [] : data?.closed ?? [];
  const list: (ConnectionInfo | ClosedConnection)[] = tab === 'active' ? active : closed;
  const closeReply = readOnly ? null : data;
  const rates = (paused || hoverFrozen) && frozen ? frozen.rates : c.connectionSpeeds;
  const rateOf = (id: number) => rates?.[id] ?? null;

  useEffect(() => {
    if (!live || !frozen || (!paused && tab !== 'active')) setFrozenSnap(null);
    if (readOnly || !live || confirmation?.connection_instance !== instance) setConfirmation(null);
  }, [!!live, instance, tab, frozen, paused, confirmation, readOnly]);

  useEffect(() => {
    if (!readBack || readOnly) return;
    if (live && live.connection_instance === readBack.connection_instance) {
      setFrozenSnap(prev => {
        if (!prev) return prev;
        const data = confirmedClosures(prev.data, live, readBack.ids);
        return data.active.length || prev.paused ? { ...prev, data } : null;
      });
    }
    setReadBack(null);
  }, [readBack, live, readOnly]);

  // A freeze taken just after navigation may only have the one-row overview.
  // Fill the closed tab once without changing any captured active flows.
  useEffect(() => {
    if (!live || !c.closedReady || !frozen?.awaitingClosed) return;
    setFrozenSnap(prev => !prev || prev !== frozen ? prev : {
      ...prev, data: { ...prev.data, closed: live.closed }, awaitingClosed: false,
    });
  }, [live, frozen, c.closedReady]);

  const setPaused = (next: boolean) => {
    setFrozenSnap(next && data ? { data, rates, paused: true, awaitingClosed: loadingClosed } : null);
  };
  const handleTableMouseEnter = () => {
    if (tab === 'active' && !frozen && live?.active?.length) {
      setFrozenSnap({ data: live, rates: c.connectionSpeeds, paused: false, awaitingClosed: loadingClosed });
    }
  };
  const handleTableMouseLeave = () => {
    setFrozenSnap(prev => prev?.paused ? prev : null);
  };
  useResetHover(handleTableMouseLeave);

  const localId = localSelection && localSelection.instance === instance ? localSelection.id : null;
  const activeSelectedId = selectedId !== undefined ? selectedId : localId;
  const toggleConn = (id: number) => {
    const next = activeSelectedId === id ? null : id;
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

  async function closeCaptured(target: { connection_instance: string; ids: number[] } | null) {
    if (readOnly || closing || !target || !target.connection_instance || !target.ids.length || target.connection_instance !== instance) return;
    setClosing(true);
    try {
      await c.closeConnections(target);
      setReadBack(target);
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

  const sorted = [...shown].sort((a, b) => {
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
  const procBuckets: ProcessBucket[] = [];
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
    procBuckets.push(...map.values());
    procBuckets.sort((a, b) => {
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

  const prevViewRef = useRef({ tab, groupByProc });
  useLayoutEffect(() => {
    if (prevViewRef.current.tab !== tab || prevViewRef.current.groupByProc !== groupByProc) {
      prevViewRef.current = { tab, groupByProc };
      if (tableRef.current) tableRef.current.scrollTop = 0;
    }
  }, [tab, groupByProc]);

  const scrolledKeyRef = useRef<string | null>(null);
  const hasLoadedList = data !== null;
  useEffect(() => {
    if (selectedId == null) {
      scrolledKeyRef.current = null;
      return;
    }
    const targetKey = `${tab}:${groupByProc ? 'proc' : 'flat'}:${selectedId}:${hasLoadedList ? '1' : '0'}`;
    if (scrolledKeyRef.current === targetKey) return;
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
  }, [selectedId, tab, groupByProc, hasLoadedList, sorted, procBuckets, openProcs, needle]);

  const renderConnRow = (x: ConnectionInfo | ClosedConnection, omitProcessCol: boolean) => {
    const name = x.dest_host || x.host || x.target;
    const spd = tab === 'active' ? rateOf(x.id) : null;
    const spdStr = spd == null ? '—' : spd === 0 ? '0 B/s' : showRate(spd);
    const isSel = activeSelectedId === x.id;
    const disconnect = (captured: ReturnType<typeof captureCloseTargets>) =>
      captured && captured.ids.length > 1 ? `断开 ${captured.ids.length} 个连接` : '断开连接';

    return (
      <FlowEntry
        key={`${instance ?? ''}:${tab}:${x.id}`}
        {...entryProps}
        kind={tab}
        entry={x}
        nested={omitProcessCol}
        open={isSel}
        onToggle={() => toggleConn(x.id)}
        onContextMenu={menu.on(String(x.id), name || '连接', () => {
          const captured = tab === 'active' ? captureCloseTargets(closeReply, [x]) : null;
          return (
            <>
              <MenuItem icon="info" onClick={() => toggleConn(x.id)}>{isSel ? '收起详情' : '查看详情'}</MenuItem>
              <CopyButton variant="menu" text={name || x.target} label="复制目标" />
              <MenuItem icon="rules" disabled={!entryProps.canCreateRule} onClick={() => entryProps.onCreateRule(x)}>添加规则</MenuItem>
              {tab === 'active' && <MenuItem icon="x" disabled={closing || !captured} onClick={() => void closeCaptured(captured)}>{disconnect(captured)}</MenuItem>}
            </>
          );
        })}
        extraActions={tab === 'active' ? () => {
          const captured = captureCloseTargets(closeReply, [x]);
          return (
            <button
              type="button"
              className="btn sm danger"
              disabled={closing || !captured}
              onClick={() => void closeCaptured(captured)}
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
              <PauseTool paused={paused} held={hoverFrozen} disabled={!data} onToggle={() => setPaused(!paused)} />
            </>
          }
          action={
            <button
              type="button"
              className="btn"
              disabled={!running || closing || !closeShown}
              onClick={() => {
                if (closeShown) setConfirmation({ ...closeShown, matched: narrowed });
              }}
            >
              {c.checkingConnections && live ? '刷新中…' : tab === 'active' && narrowed ? `关闭 ${closeShown?.ids.length ?? (sorted.length ? '—' : 0)} 个` : '关闭全部'}
            </button>
          }
        />
        <Swap id={tab} order={tab === 'active' ? 0 : 1}>

        <LocalError text={error} inset raw />

        <div
          ref={tableRef}
          className="conn-table-wrap"
          role="table"
          aria-busy={c.checkingConnections}
          aria-label={tab === 'active' ? '活跃连接' : '已关闭连接'}
          onMouseEnter={handleTableMouseEnter}
          onMouseMove={frozen ? undefined : handleTableMouseEnter}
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
                  <div className={'conn-proc-bucket' + (isOpen ? ' is-open' : '')} key={b.key}>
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
                            disabled={closing || !captured}
                            onClick={(ev) => {
                              ev.stopPropagation();
                              if (!captured) return;
                              setConfirmation({
                                ...captured,
                                label: `${b.name} 的 ${captured.ids.length} 个活跃连接`,
                                matched: true,
                              });
                            }}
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

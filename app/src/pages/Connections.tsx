import { useVirtualRows } from '../lib/virtualRows';
import { createEpochGuard } from '../lib/epochGuard';
import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { tip } from '../components/Tooltip';
import { RuleEditor } from './Rules';
import { flowRuleDraft, processCounts, type FlowRuleSource } from '../client/flowRule';
import { FlowDetail } from '../components/FlowDetail';
import { FlowExitCell, FlowNumCell, FlowTargetCell, useNodeProtoMap } from '../components/FlowCells';
import { PolicyReveal } from '../components/PolicyReveal';
import { Icon } from '../components/Icon';
import { DomainIcon, ProcessIcon } from '../components/EntityIcons';
import { LocalError, Modal } from '../components/Editors';
import { Empty, SearchInput, Segmented, StableText, StreamControls } from '../components/ui';
import { core } from '../client/ipc';
import { captureCloseTargets, normalizeConnections } from '../client/normalize';
import { errorText } from '../lib/errors';
import { clockStr, showBytes, showRate } from '../client/display';
import type { ClosedConnection, ConnectionInfo, ConnectionsReply } from '../client/types';
import { useWindowPoll, type Client } from '../client/useClient';
import type { ConnTab } from './Dashboard';

const POLL_MS = 1000;
type ConnSort = 'newest' | 'rate' | 'traffic';

interface ProcessBucket {
  key: string;
  name: string;
  path?: string;
  sampleHost?: string;
  items: (ConnectionInfo | ClosedConnection)[];
  totalRate: number;
  totalBytes: number;
  latestAt: number;
}

interface FrozenSnapshot {
  items: ConnectionInfo[];
  rates: Record<number, number | null>;
  data: ConnectionsReply | null;
}

export function Connections({
  c,
  tab,
  onTab,
  selectedId,
  onSelectId,
}: {
  c: Client;
  tab: ConnTab;
  onTab: (t: ConnTab) => void;
  selectedId?: number | null;
  onSelectId?: (id: number | null) => void;
}) {
  const running = c.status?.runtime.state === 'running';
  const [data, setData] = useState<ConnectionsReply | null>(null);
  const [localRates, setLocalRates] = useState<Record<number, number | null>>({});
  const prevSnap = useRef<{ at: number; map: Map<number, ConnectionInfo> } | null>(null);
  const [error, setError] = useState('');
  const [q, setQ] = useState('');
  const [process, setProcess] = useState('*');
  const [sortBy, setSortBy] = useState<ConnSort>('rate');
  const [groupByProc, setGroupByProc] = useState(false);
  const [openProcs, setOpenProcs] = useState<Set<string>>(() => new Set());
  const [localSelectedId, setLocalSelectedId] = useState<number | null>(null);
  const [ruleFlow, setRuleFlow] = useState<FlowRuleSource | null>(null);
  const [paused, setPaused] = useState(false);
  const [closing, setClosing] = useState(false);
  const [frozenSnap, setFrozenSnap] = useState<FrozenSnapshot | null>(null);
  const [confirmation, setConfirmation] = useState<{ connection_instance: string; ids: number[]; rowCount: number; label?: string; matched: boolean } | null>(null);
  const tableRef = useRef<HTMLDivElement>(null);

  const canHoverFreeze = running && tab === 'active' && !paused;
  const hoverFrozen = canHoverFreeze && frozenSnap !== null;

  useEffect(() => {
    if (!canHoverFreeze) setFrozenSnap(null);
  }, [canHoverFreeze]);

  const activeSelectedId = selectedId !== undefined ? selectedId : localSelectedId;
  const toggleConn = (id: number) => {
    const next = activeSelectedId === id ? null : id;
    setLocalSelectedId(next);
    onSelectId?.(next);
  };

  const toggleProcGroup = (key: string) => {
    setOpenProcs((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const pollEpoch = useRef(createEpochGuard());

  async function closeCaptured(target: { connection_instance: string; ids: number[] } | null) {
    if (!target || !target.connection_instance || !target.ids.length) return;
    pollEpoch.current.bump();
    setClosing(true);
    try {
      await core('connections.close', { connection_instance: target.connection_instance, ids: target.ids });
      const myEpoch = pollEpoch.current.bump();
      const r = normalizeConnections(await core<unknown>('connections.list', { closed_limit: 500 }));
      if (pollEpoch.current.isCurrent(myEpoch)) {
        prevSnap.current = { at: Date.now(), map: new Map(r.active.map((x) => [x.id, x])) };
        setData(r);
        setError('');
        const closedIds = new Set(target.ids);
        setFrozenSnap((prev) => {
          if (!prev) return null;
          const liveById = new Map(r.active.map((x) => [x.id, x]));
          const nextItems = prev.items
            .filter((item) => {
              if (closedIds.has(item.id)) return false;
              const mids = Array.isArray(item.member_ids) ? item.member_ids : [];
              if (mids.some((mid) => closedIds.has(mid))) return false;
              return true;
            })
            .map((item) => liveById.get(item.id) ?? item);
          if (nextItems.length === 0) return null;
          return { ...prev, items: nextItems, data: r };
        });
      }
      setConfirmation(null);
    } catch (e) {
      c.setError(errorText(e));
    } finally {
      setClosing(false);
    }
  }

  useEffect(() => {
    if (!running) {
      pollEpoch.current.bump();
      setData(null);
      setLocalRates({});
      setFrozenSnap(null);
      prevSnap.current = null;
      setError('');
    }
  }, [running]);

  useWindowPoll(c.hasHost && running && !paused, POLL_MS, async () => {
    const myEpoch = pollEpoch.current.capture();
    try {
      const r = normalizeConnections(await core<unknown>('connections.list', { closed_limit: 500 }));
      if (!pollEpoch.current.isCurrent(myEpoch)) return;
      const now = Date.now();
      const prev = prevSnap.current;
      const dt = prev ? (now - prev.at) / 1000 : 0;
      if (prev && dt >= 0.4) {
        const nextRates: Record<number, number | null> = {};
        for (const item of r.active) {
          const old = prev.map.get(item.id);
          nextRates[item.id] =
            old && old.start === item.start && item.down >= old.down ? (item.down - old.down) / dt : null;
        }
        setLocalRates(nextRates);
      }
      prevSnap.current = { at: now, map: new Map(r.active.map((x) => [x.id, x])) };
      setData(r);
      setError('');
    } catch (e) {
      if (!pollEpoch.current.isCurrent(myEpoch)) return;
      setError(errorText(e));
    }
  });

  const liveActive = running ? (Array.isArray(data?.active) ? data.active : Array.isArray(c.status?.connections?.items) ? c.status.connections.items : []) : [];
  const active = hoverFrozen ? frozenSnap.items : liveActive;
  const closed = running && Array.isArray(data?.closed) ? data.closed : [];
  const list: (ConnectionInfo | ClosedConnection)[] = tab === 'active' ? active : closed;
  const closeReply = hoverFrozen ? (frozenSnap.data ?? data) : data;

  const rateOf = (id: number): number | null => {
    if (hoverFrozen) return frozenSnap.rates[id] ?? null;
    if (localRates[id] != null) return localRates[id]!;
    if (c.connectionSpeeds[id] != null) return c.connectionSpeeds[id]!;
    return null;
  };

  const handleTableMouseEnter = () => {
    if (!canHoverFreeze || frozenSnap !== null || !liveActive.length) return;
    const mergedRates: Record<number, number | null> = { ...c.connectionSpeeds, ...localRates };
    setFrozenSnap({ items: liveActive, rates: mergedRates, data });
  };

  const handleTableMouseLeave = () => {
    if (frozenSnap !== null) setFrozenSnap(null);
  };

  const needle = q.trim().toLowerCase();
  const byProcess = list.filter((x) => process === '*' || (x.process_name || '') === process);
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
    if (sortBy === 'rate' && tab === 'active') {
      const diff = (rateOf(b.id) ?? -1) - (rateOf(a.id) ?? -1);
      if (diff !== 0) return diff;
    }
    if (sortBy === 'traffic' || (sortBy === 'rate' && tab === 'closed')) {
      const diff = b.up + b.down - (a.up + a.down);
      if (diff !== 0) return diff;
    }
    const ta = Date.parse(tab === 'closed' ? (a as ClosedConnection).end : a.start) || 0;
    const tb = Date.parse(tab === 'closed' ? (b as ClosedConnection).end : b.start) || 0;
    return tb - ta || b.id - a.id;
  });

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
          sampleHost: x.dest_host || x.host,
          items: [],
          totalRate: 0,
          totalBytes: 0,
          latestAt: 0,
        };
        map.set(key, b);
      }
      if (!b.path && x.process_path) b.path = x.process_path;
      if (!b.sampleHost && (x.dest_host || x.host)) b.sampleHost = x.dest_host || x.host;
      b.items.push(x);
      const r = tab === 'active' ? rateOf(x.id) : null;
      if (r && r > 0) b.totalRate += r;
      b.totalBytes += x.up + x.down;
      const ts = Date.parse(tab === 'closed' ? (x as ClosedConnection).end : x.start) || 0;
      if (ts > b.latestAt) b.latestAt = ts;
    }
    procBuckets.push(...map.values());
    procBuckets.sort((a, b) => {
      if (sortBy === 'rate' && tab === 'active' && b.totalRate !== a.totalRate) {
        return b.totalRate - a.totalRate;
      }
      if ((sortBy === 'traffic' || (sortBy === 'rate' && tab === 'closed')) && b.totalBytes !== a.totalBytes) {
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
    if (groupByProc) {
      const hit = list.find((x) => x.id === selectedId);
      if (hit) {
        const key = (hit.process_name || '').trim().toLowerCase() || '__unknown__';
        setOpenProcs((prev) => (prev.has(key) ? prev : new Set(prev).add(key)));
        scrolledKeyRef.current = targetKey;
      }
      requestAnimationFrame(() => {
        tableRef.current?.querySelector<HTMLElement>(selector)?.scrollIntoView({ block: 'nearest' });
      });
      return;
    }
    const idx = sorted.findIndex((x) => x.id === selectedId);
    if (idx < 0) return;
    scrolledKeyRef.current = targetKey;
    const sc = tableRef.current;
    if (!sc) return;
    const existing = sc.querySelector<HTMLElement>(selector);
    if (existing) {
      const scRect = sc.getBoundingClientRect();
      const rowRect = existing.getBoundingClientRect();
      if (rowRect.top < scRect.top + 36 || rowRect.bottom > scRect.bottom) {
        existing.scrollIntoView({ block: 'nearest' });
      }
      return;
    }
    sc.scrollTop = Math.max(0, idx * 54 - Math.max(0, (sc.clientHeight - 54) / 2));
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        const mounted = tableRef.current?.querySelector<HTMLElement>(selector);
        if (mounted) {
          mounted.scrollIntoView({ block: 'nearest' });
        } else {
          requestAnimationFrame(() => {
            tableRef.current?.querySelector<HTMLElement>(selector)?.scrollIntoView({ block: 'nearest' });
          });
        }
      });
    });
  }, [selectedId, tab, groupByProc, hasLoadedList, sorted, list]);

  const nodeProtoMap = useNodeProtoMap(c);

  const renderConnRow = (x: ConnectionInfo | ClosedConnection, omitProcessCol: boolean) => {
    const name = x.dest_host || x.host || x.target;
    const rawChain = Array.isArray(x.chain) ? x.chain : [];
    const chain = rawChain.map(c.label);
    const spd = tab === 'active' ? rateOf(x.id) : null;
    const spdStr = spd == null ? '—' : spd === 0 ? '0 B/s' : showRate(spd);
    const isSel = activeSelectedId === x.id;

    return (
      <div className={'conn-entry' + (isSel ? ' is-open' : '')} key={x.id + (tab === 'closed' ? 'c' : 'a')}>
        <div
          className={
            (omitProcessCol ? 'conn-sub-row ' : 'conn-grid-row ') +
            'conn-item-row' +
            (isSel ? ' is-selected' : '')
          }
          role="row"
          data-conn-id={x.id}
          tabIndex={0}
          aria-expanded={isSel}
          onClick={() => toggleConn(x.id)}
          onKeyDown={(e) => {
            if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
              e.preventDefault();
              toggleConn(x.id);
            }
          }}
        >
          <span className="flow-lead">
            <DomainIcon domain={name} ip={x.dest_ip} rule={x.rule} />
          </span>
          <FlowTargetCell
            name={name}
            ip={x.dest_ip}
            rule={x.rule}
            title={name && name !== x.target ? `${name} · ${x.target}` : x.target}
            sniffed={x.sniffed && !!(x.dest_host || x.host)}
            network={x.network}
            processName={omitProcessCol ? undefined : x.process_name ?? null}
            processPath={x.process_path}
          />
          <FlowExitCell chain={chain} />
          {tab === 'active' ? (
            <FlowNumCell
              top={spdStr}
              topClass={'conn-rate-cell' + (!spd ? ' is-zero' : '')}
              bottom={showBytes(x.up + x.down)}
            />
          ) : (
            <FlowNumCell top={clockStr((x as ClosedConnection).end)} topClass="dim" bottom={showBytes(x.up + x.down)} />
          )}
        </div>

        <PolicyReveal open={isSel}>
          <FlowDetail
            e={tab === 'closed' ? (x as ClosedConnection) : { ...x, end: undefined }}
            rawChain={rawChain}
            labelOf={c.label}
            nodeProtoMap={nodeProtoMap}
            canCreateRule={c.connected && !c.doc.saving}
            onCreateRule={() => setRuleFlow(x)}
            extraActions={
              tab === 'active'
                ? (() => {
                    const captured = captureCloseTargets(closeReply, [x]);
                    return (
                      <button
                        type="button"
                        className="btn sm danger"
                        disabled={closing || !captured}
                        onClick={() => void closeCaptured(captured)}
                      >
                        断开连接
                      </button>
                    );
                  })()
                : undefined
            }
          />
        </PolicyReveal>
      </div>
    );
  };

  return (
    <div className="conn-single">
      <section className="card table-card conn-card">
        <header className="table-toolbar">
          <Segmented
            value={tab}
            onChange={onTab}
            options={[
              {
                value: 'active',
                label: <StableText current={`活跃 ${active.length}`} items={['活跃 999']} />,
              },
              {
                value: 'closed',
                label: <StableText current={`已关闭 ${closed.length}`} items={['已关闭 999']} />,
              },
            ]}
          />
          <SearchInput value={q} onChange={setQ} ariaLabel="搜索连接" />
          <select
            className="inp sm conn-proc-select"
            aria-label="进程筛选"
            value={groupByProc ? '*' : process}
            disabled={groupByProc}
            onChange={(e) => setProcess(e.target.value)}
          >
            <option value="*">全部进程</option>
            {processCounts(list).map(([name, n]) => (
              <option key={name} value={name}>
                {name || '未知'} ({n})
              </option>
            ))}
          </select>
          <select
            className="inp sm"
            aria-label="连接排序"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as ConnSort)}
          >
            <option value="newest">按最新</option>
            {tab === 'active' && <option value="rate">按速率</option>}
            <option value="traffic">按流量</option>
          </select>
          <button
            type="button"
            className={'btn sm conn-group-toggle' + (groupByProc ? ' is-on' : '')}
            aria-pressed={groupByProc}
            onClick={() => {
              setGroupByProc((v) => {
                const next = !v;
                if (next && process !== '*') setProcess('*');
                return next;
              });
            }}
          >
            <Icon name="layers" size={13} />
            按进程
          </button>
          <span className="sp" />
          <span className={'conn-freeze-hint' + (hoverFrozen ? ' is-on' : '')} aria-live="polite">
            悬停已冻结
          </span>
          <button
            type="button"
            className="btn sm danger conn-close-btn"
            disabled={tab !== 'active' || !running || closing || !captureCloseTargets(closeReply, sorted)}
            onClick={() => {
              const captured = captureCloseTargets(closeReply, sorted);
              if (!captured) return;
              setConfirmation({
                ...captured,
                rowCount: sorted.length,
                matched: !!needle || process !== '*',
              });
            }}
          >
            <StableText
              current={tab === 'active' && (needle || process !== '*') ? `关闭匹配 ${sorted.length}` : '关闭全部'}
              items={['关闭全部', '关闭匹配 999']}
            />
          </button>
          <StreamControls paused={paused} pauseDisabled={!running} onTogglePause={() => setPaused((p) => !p)} />
        </header>

        <LocalError text={error} inset />

        <div
          ref={tableRef}
          className="conn-table-wrap"
          role="table"
          aria-label={tab === 'active' ? '活跃连接' : '已关闭连接'}
          onMouseEnter={handleTableMouseEnter}
          onMouseLeave={handleTableMouseLeave}
        >
          {!groupByProc ? (
            <FlatConnRows tableRef={tableRef} sorted={sorted} tab={tab} renderConnRow={renderConnRow} />
          ) : (
            <>
              <div className={'conn-proc-group-grid conn-grid-head' + (tab === 'active' ? ' has-action' : '')} role="row">
                <span>进程 ({procBuckets.length})</span>
                <span>连接目标概览</span>
                <span className="r">{tab === 'active' ? '↓ 总速率' : '最近结束'}</span>
                <span className="r">总流量</span>
                {tab === 'active' && <span />}
              </div>
              {procBuckets.map((b) => {
                const isOpen = openProcs.has(b.key) || (!!needle && b.items.length <= 8);
                const uniqHosts: string[] = [];
                for (const it of b.items) {
                  const h = it.dest_host || it.host || it.target;
                  if (h && !uniqHosts.includes(h)) uniqHosts.push(h);
                  if (uniqHosts.length >= 3) break;
                }
                const summaryText =
                  uniqHosts.join('、') + (b.items.length > uniqHosts.length ? ` 等 ${b.items.length} 条连接` : '');
                return (
                  <div className={'conn-proc-bucket' + (isOpen ? ' is-open' : '')} key={b.key}>
                    <div
                      className={'conn-proc-group-grid conn-proc-group-row' + (tab === 'active' ? ' has-action' : '')}
                      role="row"
                      tabIndex={0}
                      aria-expanded={isOpen}
                      onClick={() => toggleProcGroup(b.key)}
                      onKeyDown={(e) => {
                        if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
                          e.preventDefault();
                          toggleProcGroup(b.key);
                        }
                      }}
                    >
                      <span className="conn-proc-group-main" {...tip(b.path || b.name, true)}>
                        <span className={'conn-proc-chev' + (isOpen ? ' is-open' : '')}>
                          <Icon name="chevRight" size={14} />
                        </span>
                        <ProcessIcon name={b.name} path={b.path} />
                        <b className="ell">{b.name}</b>
                        <span className="conn-proc-count num">{b.items.length}</span>
                      </span>
                      <span className="conn-proc-summary ell">{summaryText || '—'}</span>
                      {tab === 'active' ? (
                        <span className={'conn-rate-cell num' + (!b.totalRate ? ' is-zero' : '')}>
                          {b.totalRate > 0 ? showRate(b.totalRate) : '0 B/s'}
                        </span>
                      ) : (
                        <span className="r num dim">
                          {b.latestAt ? clockStr(new Date(b.latestAt).toISOString()) : '—'}
                        </span>
                      )}
                      <span className="r num">{showBytes(b.totalBytes)}</span>
                      {tab === 'active' && (
                        <span className="conn-proc-right">
                          <button
                            type="button"
                            className="ib ib-xs danger conn-proc-kill"
                            aria-label={`断开 ${b.name} 的全部连接`}
                            disabled={closing || !captureCloseTargets(closeReply, b.items)}
                            {...tip(`断开 ${b.name} (${b.items.length})`)}
                            onClick={(ev) => {
                              ev.stopPropagation();
                              const captured = captureCloseTargets(closeReply, b.items);
                              if (!captured) return;
                              setConfirmation({
                                ...captured,
                                rowCount: b.items.length,
                                label: `${b.name} 的 ${b.items.length} 个活跃连接`,
                                matched: true,
                              });
                            }}
                          >
                            <Icon name="x" size={13} />
                          </button>
                        </span>
                      )}
                    </div>

                    <PolicyReveal open={isOpen}>
                      <div className="conn-proc-children">
                        <div className="conn-sub-row conn-sub-head" role="row">
                          <span />
                          <span>目标 · 规则</span>
                          <span>落地节点 · 策略</span>
                          <span className="r">{tab === 'active' ? '速率 / 总量' : '结束 / 总量'}</span>
                        </div>
                        {b.items.map((x) => renderConnRow(x, true))}
                      </div>
                    </PolicyReveal>
                  </div>
                );
              })}
            </>
          )}

          {!sorted.length && (
            <Empty>
              {!running
                ? '内核未运行'
                : needle || process !== '*'
                  ? '没有匹配的连接'
                  : tab === 'active'
                    ? '暂无活跃连接'
                    : '暂无已关闭连接'}
            </Empty>
          )}
        </div>
      </section>

      {ruleFlow && <RuleEditor c={c} draft={flowRuleDraft(ruleFlow, c.source)} close={() => setRuleFlow(null)} />}
      {confirmation && (
        <Modal
          readOnly
          size="sm"
          title={
            confirmation.label
              ? `关闭 ${confirmation.label}？`
              : confirmation.matched
                ? `关闭匹配的 ${confirmation.rowCount} 个连接？`
                : `关闭全部 ${confirmation.rowCount} 个活跃连接？`
          }
          saveLabel="关闭"
          danger
          busy={closing}
          close={() => setConfirmation(null)}
          save={() => void closeCaptured(confirmation)}
        >
          <span>仅关闭所选活跃连接，不影响其它连接。</span>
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
  const vRows = useVirtualRows(tableRef, sorted.length, 54);
  const slice = vRows.virtual ? sorted.slice(vRows.start, vRows.end) : sorted;
  return (
    <>
      <div className="conn-grid-row conn-grid-head" role="row">
        <span />
        <span>目标 · 进程 · 规则</span>
        <span>落地节点 · 策略</span>
        <span className="r">{tab === 'active' ? '速率 / 总量' : '结束 / 总量'}</span>
      </div>
      {vRows.topPad > 0 && <div style={{ height: vRows.topPad }} aria-hidden="true" />}
      {slice.map((x) => renderConnRow(x, false))}
      {vRows.bottomPad > 0 && <div style={{ height: vRows.bottomPad }} aria-hidden="true" />}
    </>
  );
}

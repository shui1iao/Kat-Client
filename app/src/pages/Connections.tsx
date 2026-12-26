import { useVirtualRows } from '../lib/virtualRows';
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
import { MenuField, PageBar } from '../components/PageBar';
import { Empty, SearchInput, Segmented, Select, SettingSwitch, StableText, Swap } from '../components/ui';
import { captureCloseTargets } from '../client/normalize';
import { confirmedClosures } from '../client/presentation';
import { errorText } from '../lib/errors';
import { clockStr, showBytes, showRate } from '../client/display';
import type { ClosedConnection, ConnectionInfo, ConnectionsReply } from '../client/types';
import type { Client } from '../client/useClient';
import type { ConnTab } from './Dashboard';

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
  const live = running || c.coreUnreachable ? c.connectionSnapshot ?? null : null;
  const error = running || live ? c.connectionError ?? '' : '';
  const readOnly = !running || !!error || c.checkingConnections;
  const [readBack, setReadBack] = useState<{ connection_instance: string; ids: number[] } | null>(null);
  const [q, setQ] = useState('');
  const [process, setProcess] = useState('*');
  const [preferredSort, setSortBy] = useState<ConnSort>('rate');
  const sortBy = tab === 'closed' && preferredSort === 'rate' ? 'traffic' : preferredSort;
  const [groupByProc, setGroupByProc] = useState(false);
  const [openProcs, setOpenProcs] = useState<Set<string>>(() => new Set());
  const [localSelectedId, setLocalSelectedId] = useState<number | null>(null);
  const [ruleFlow, setRuleFlow] = useState<FlowRuleSource | null>(null);
  const [closing, setClosing] = useState(false);
  const [frozenSnap, setFrozenSnap] = useState<FrozenSnapshot | null>(null);
  const [confirmation, setConfirmation] = useState<{ connection_instance: string; ids: number[]; rowCount: number; label?: string; matched: boolean } | null>(null);
  const tableRef = useRef<HTMLDivElement>(null);

  // Freeze the list, its measured rates and the exact close capability as
  // one snapshot. A different kernel instance invalidates all three.
  const instance = live?.connection_instance;
  const frozen = live && frozenSnap?.data.connection_instance === instance ? frozenSnap : null;
  const paused = !!frozen?.paused;
  const hoverFrozen = !paused && tab === 'active' && !!frozen;
  const data = (paused || hoverFrozen) && frozen ? frozen.data : live;
  const active = data?.active ?? [];
  const loadingClosed = running && (c.closedReady === false || !!frozen?.awaitingClosed);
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
    if (!paused) setFrozenSnap(null);
  };

  const activeSelectedId = selectedId !== undefined ? selectedId : localSelectedId;
  const toggleConn = (id: number) => {
    const next = activeSelectedId === id ? null : id;
    setLocalSelectedId(next);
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

  const byProcess = process === '*' ? list : list.filter(x => (x.process_name || '') === process);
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
            'row flow-row' + (omitProcessCol ? ' is-nested' : '') + (isSel ? ' on' : '')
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
          {() => {
            const captured = tab === 'active' ? captureCloseTargets(closeReply, [x]) : null;
            return (
              <FlowDetail
                e={tab === 'closed' ? (x as ClosedConnection) : { ...x, end: undefined }}
                rawChain={rawChain}
                labelOf={c.label}
                nodeProtoMap={nodeProtoMap}
                canCreateRule={c.connected && !c.doc.saving}
                onCreateRule={() => setRuleFlow(x)}
                extraActions={tab === 'active' ? (
                  <button
                    type="button"
                    className="btn sm danger"
                    disabled={closing || !captured}
                    onClick={() => void closeCaptured(captured)}
                  >
                    断开连接
                  </button>
                ) : undefined}
              />
            );
          }}
        </PolicyReveal>
      </div>
    );
  };

  return (
    <div className="conn-single">
      <PageBar
        resume={paused ? () => setPaused(false) : undefined}
        tabs={
          <>
            <Segmented
              value={tab}
              onChange={onTab}
              options={[
                {
                  value: 'active',
                  label: <StableText current={`活跃 ${data ? active.length : '—'}`}  items={['活跃 999']} />,
                },
                {
                  value: 'closed',
                  label: <StableText current={`已关闭 ${loadingClosed ? '—' : closed.length}`} items={['已关闭 999']} />,
                },
              ]}
            />
            <button
              type="button"
              className={'btn proc-group-toggle' + (groupByProc ? ' is-on' : '')}
              role="switch"
              aria-label="按进程分组"
              aria-checked={groupByProc}
              {...tip(groupByProc ? '取消按进程分组' : '按进程分组')}
              onClick={() => {
                if (!groupByProc) setProcess('*');
                setGroupByProc(!groupByProc);
              }}
            >
              <Icon name={groupByProc ? 'check' : 'layers'} size={16} />
              <span>按进程分组</span>
            </button>
            {!paused && (
              <span className={'conn-freeze-hint' + (hoverFrozen ? ' is-on' : '')} aria-live="polite">
                悬停已冻结
              </span>
            )}
          </>
        }
        search={<SearchInput value={q} onChange={setQ} ariaLabel="搜索连接" />}
        filtered={process !== '*' || paused}
        menu={
          <>
            <MenuField label="进程">
              <Select
                ariaLabel="进程筛选"
                value={groupByProc ? '*' : process}
                disabled={groupByProc}
                onChange={(v) => setProcess(v)}
                options={[
                  { value: '*', label: '全部进程' },
                  ...processCounts(list).map(([name, n]) => ({ value: name, label: `${name || '未知'} (${n})` })),
                ]}
              />
            </MenuField>
            <MenuField label="排序">
              <Select
                ariaLabel="连接排序"
                value={sortBy}
                onChange={(v) => setSortBy(v as ConnSort)}
                options={[
                  { value: 'newest', label: '按最新' },
                  ...(tab === 'active' ? [{ value: 'rate', label: '按速率' }] : []),
                  { value: 'traffic', label: '按流量' },
                ]}
              />
            </MenuField>
            <MenuField label="暂停刷新">
              <SettingSwitch ariaLabel="暂停刷新" on={paused} locked={!data} onToggle={setPaused} />
            </MenuField>
          </>
        }
        action={
          <button
            type="button"
            className="btn"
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
            {tab === 'active' && (needle || process !== '*') ? `关闭 ${sorted.length} 个` : '关闭全部'}
          </button>
        }
      />
      <section className="card table-card conn-card">
        <Swap id={tab} order={tab === 'active' ? 0 : 1}>

        <LocalError text={error} inset raw />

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
                const summaryText =
                  uniqHosts.join('、') + (b.items.length > uniqHosts.length ? ` 等 ${b.items.length} 条连接` : '');
                return (
                  <div className={'conn-proc-bucket' + (isOpen ? ' is-open' : '')} key={b.key}>
                    <div
                      className={'conn-proc-group-grid conn-proc-group-row' + (tab === 'active' ? ' has-action' : '')}
                      role="row"
                      tabIndex={0}
                      aria-expanded={isOpen}
                      onClick={() => toggleProcGroup(b)}
                      onKeyDown={(e) => {
                        if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
                          e.preventDefault();
                          toggleProcGroup(b);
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
                          {b.totalRate == null ? '—' : b.totalRate > 0 ? showRate(b.totalRate) : '0 B/s'}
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
                            className="ib ib-xs danger row-more"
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
              {c.coreUnreachable ? '内核未响应' : !running
                ? '内核未运行'
                : error ? '无法读取连接' : !data || (tab === 'closed' && loadingClosed) ? '正在读取连接…'
                : needle || process !== '*'
                  ? '没有匹配的连接'
                  : tab === 'active'
                    ? '暂无活跃连接'
                    : '暂无已关闭连接'}
            </Empty>
          )}
        </div>
        </Swap>
      </section>

      {ruleFlow && <RuleEditor c={c} draft={flowRuleDraft(ruleFlow, c.source)} close={() => setRuleFlow(null)} />}
      {confirmation && !readOnly && (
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

import { useCallback } from 'react';
import { useSeqLogStream } from '../client/seqLogStream';
import { useVirtualRows } from '../lib/virtualRows';
import { FlowDetail } from '../components/FlowDetail';
import { PolicyReveal } from '../components/PolicyReveal';
import { DomainIcon } from '../components/EntityIcons';
import { tip } from '../components/Tooltip';
import { RuleEditor } from './Rules';
import { flowRuleDraft, type FlowRuleSource } from '../client/flowRule';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { KState, KTag } from '../components/labels';
import { FlowExitCell, FlowNumCell, FlowTargetCell, useNodeProtoMap } from '../components/FlowCells';
import { MenuField, PageBar, PageBarFill, type PageBarSlots } from '../components/PageBar';
import { Icon } from '../components/Icon';
import { Empty, SearchInput, Segmented, Select, SettingSwitch, Swap } from '../components/ui';
import { LocalError } from '../components/Editors';
import { Diagnostics } from '../components/Diagnostics';
import { core } from '../client/ipc';
import { normalizeConnLogs, normalizeConnections, normalizeKernelLogs } from '../client/normalize';
import { clockMsStr, clockStr, showBytes } from '../client/display';
import { mergeConnectionLogs, flowLog } from '../client/logDetails';
import type { ConnLogEntry, ConnectionsReply, KernelLogEntry } from '../client/types';
import { type Client } from '../client/useClient';

const POLL_MS = 1000;
const KEEP = 2000;

const OUTCOME: Record<ConnLogEntry['outcome'], string> = {
  ok: '成功',
  error: '失败',
  rejected: '拒绝',
  idle: '未传输',
};

const OUTCOME_PILLS: { value: string; label: string }[] = [
  { value: 'all', label: '全部' },
  { value: 'ok', label: '成功' },
  { value: 'error', label: '失败' },
  { value: 'rejected', label: '拒绝' },
  { value: 'idle', label: '未传输' },
];

const LEVEL_PILLS: { value: string; label: string }[] = [
  { value: 'all', label: '全部' },
  { value: 'info', label: 'info' },
  { value: 'warn', label: 'warn' },
  { value: 'error', label: 'error' },
  { value: 'debug', label: 'debug' },
];

export type LogTab = 'conn' | 'kernel' | 'events';

export function Logs({
  c,
  tab,
  onTab,
}: {
  c: Client;
  tab?: LogTab;
  onTab?: (t: LogTab) => void;
}) {
  const [localTab, setLocalTab] = useState<LogTab>('conn');
  const activeTab = tab ?? localTab;
  const switchTab = (next: LogTab) => {
    setLocalTab(next);
    onTab?.(next);
  };

  const [slots, setSlots] = useState<PageBarSlots | null>(null);

  return (
    <div className="logs-page">
      <PageBar
        onSlots={setSlots}
        tabs={
          <Segmented
            value={activeTab}
            onChange={switchTab}
            options={[
              { value: 'conn', label: '连接日志' },
              { value: 'kernel', label: '内核日志' },
              { value: 'events', label: '事件' },
            ]}
          />
        }
      />
      <section className={'card table-card ' + TAB_CARD[activeTab]}>
        <Swap id={activeTab} order={LOG_TABS.indexOf(activeTab)}>
          {activeTab === 'conn' ? (
            <ConnLog c={c} slots={slots} />
          ) : activeTab === 'kernel' ? (
            <KernelLog c={c} slots={slots} />
          ) : (
            <Diagnostics c={c} part="events" slots={slots} />
          )}
        </Swap>
      </section>
    </div>
  );
}

const LOG_TABS: LogTab[] = ['conn', 'kernel', 'events'];
const TAB_CARD: Record<LogTab, string> = { conn: 'connlog-card', kernel: 'kernel-log-card', events: 'events-card' };

function ConnLog({ c, slots }: { c: Client; slots: PageBarSlots | null }) {
  const nodeProtoMap = useNodeProtoMap(c);
  const [q, setQ] = useState('');
  const [outcome, setOutcome] = useState('all');
  const [expanded, setExpanded] = useState<number | null>(null);
  const [flows, setFlows] = useState<ConnectionsReply | null>(null);
  const [ruleFlow, setRuleFlow] = useState<FlowRuleSource | null>(null);
  const connLogScrollRef = useRef<HTMLDivElement>(null);
  const readable = c.hasHost && c.status !== null;

  const pollFlows = useCallback(async () => {
    const f = normalizeConnections(await core<unknown>('connections.list', { closed_limit: 500 }));
    setFlows(f);
  }, []);
  const onResetConn = useCallback(() => setExpanded(null), []);
  const { entries, error, paused, togglePause, clear } = useSeqLogStream<ConnLogEntry>({
    method: 'logs.connections',
    active: readable,
    pollMs: POLL_MS,
    keep: KEEP,
    normalize: normalizeConnLogs,
    merge: mergeConnectionLogs,
    onReset: onResetConn,
    onPollExtra: pollFlows,
  });

  const needle = q.trim().toLowerCase();
  const shown = entries.filter(
    (e) =>
      (outcome === 'all' || e.outcome === outcome) &&
      (!needle ||
        [
          e.dest_host,
          e.host,
          e.target,
          e.process_name,
          e.rule,
          e.error_text,
          ...(e.chain ?? []).map(c.label),
        ].some((x) => x?.toLowerCase().includes(needle))),
  );

  return (
    <>
      <PageBarFill
        slots={slots}
        search={<SearchInput value={q} onChange={setQ} ariaLabel="搜索连接日志" />}
        resume={paused ? togglePause : undefined}
        filtered={outcome !== 'all'}
        menu={
          <>
            <MenuField label="结果">
              <Select ariaLabel="结果筛选" value={outcome} onChange={setOutcome} options={OUTCOME_PILLS} />
            </MenuField>
            <MenuField label="暂停刷新">
              <SettingSwitch ariaLabel="暂停刷新" on={paused} onToggle={togglePause} />
            </MenuField>
          </>
        }
        action={
          <button type="button" className="btn" disabled={!entries.length} onClick={() => {
              clear();
              setExpanded(null);
            }}>
            <Icon name="trash" size={16} />
            清空
          </button>
        }
      />
      <LocalError text={error} inset />

      <ConnLogTable
        scrollRef={connLogScrollRef}
        shown={shown}
        renderItem={(raw) => {
            const e = flowLog(raw, flows);
            const rawChain = Array.isArray(e.chain) ? e.chain : [];
            const chain = rawChain.map(c.label);
            const open = expanded === e.seq;
            return (
              <div className={'conn-log-entry' + (open ? ' is-open' : '')} key={e.seq}>
                <div
                  className={'row flow-row has-time' + (open ? ' on' : '')}
                  role="row"
                  tabIndex={0}
                  aria-expanded={open}
                  aria-label={'连接日志 ' + (e.dest_host || e.host || e.target)}
                  onClick={() => setExpanded(open ? null : e.seq)}
                  onKeyDown={(ev) => {
                    if (ev.target === ev.currentTarget && (ev.key === 'Enter' || ev.key === ' ')) {
                      ev.preventDefault();
                      setExpanded(open ? null : e.seq);
                    }
                  }}
                >
                  <time className="num muted" {...tip(e.time)}>
                    {clockStr(e.time)}
                  </time>
                  <span className="flow-lead">
                    <DomainIcon domain={e.dest_host || e.host || e.target || ''} ip={e.dest_ip} rule={e.rule} />
                  </span>
                  <FlowTargetCell
                    name={e.dest_host || e.host || e.target || '—'}
                    ip={e.dest_ip}
                    rule={e.rule}
                    title={e.target}
                    sniffed={e.sniffed && !!(e.dest_host || e.host)}
                    network={e.network}
                    processName={e.process_name ?? null}
                    processPath={e.process_path}
                  />
                  <FlowExitCell chain={chain} />
                  <FlowNumCell
                    top={
                      <KState
                        tone={e.outcome === 'idle' ? 'muted' : e.outcome === 'ok' ? 'ok' : 'bad'}
                        label={OUTCOME[e.outcome]}
                        title={e.code}
                      />
                    }
                    bottom={e.up == null || e.down == null ? '—' : `↑${showBytes(e.up)} ↓${showBytes(e.down)}`}
                  />
                </div>
                <PolicyReveal open={open}>
                  <FlowDetail
                    e={e}
                    rawChain={rawChain}
                    labelOf={c.label}
                    nodeProtoMap={nodeProtoMap}
                    canCreateRule={c.connected && !c.doc.saving}
                    onCreateRule={() => setRuleFlow(e)}
                  />
                </PolicyReveal>
              </div>
            );
          }}
        empty={!shown.length ? <Empty>{needle || outcome !== 'all' ? '没有匹配的记录' : '暂无连接日志'}</Empty> : null}
      />

      {ruleFlow && <RuleEditor c={c} draft={flowRuleDraft(ruleFlow, c.source)} close={() => setRuleFlow(null)} />}
    </>
  );
}

function KernelLog({ c, slots }: { c: Client; slots: PageBarSlots | null }) {
  const [q, setQ] = useState('');
  const [level, setLevel] = useState('all');
  const [following, setFollowing] = useState(true);

  const list = useRef<HTMLDivElement>(null);
  const follow = useRef(true);
  follow.current = following;
  const readable = c.hasHost && c.status !== null;

  const { entries, error, paused, togglePause, clear } = useSeqLogStream<KernelLogEntry>({
    method: 'logs.kernel',
    active: readable,
    pollMs: POLL_MS,
    keep: KEEP,
    normalize: normalizeKernelLogs,
  });

  const kNeedle = q.trim().toLowerCase();
  const shown = entries.filter(
    (e) => (level === 'all' || e.level === level) && (!kNeedle || e.message.toLowerCase().includes(kNeedle)),
  );

  useEffect(() => {
    if (follow.current && list.current) list.current.scrollTop = list.current.scrollHeight;
  }, [entries, q, level]);

  return (
    <>
      <PageBarFill
        slots={slots}
        search={<SearchInput value={q} onChange={setQ} ariaLabel="搜索内核日志" />}
        resume={paused ? togglePause : undefined}
        filtered={level !== 'all'}
        menu={
          <>
            <MenuField label="等级">
              <Select ariaLabel="等级筛选" value={level} onChange={setLevel} options={LEVEL_PILLS} />
            </MenuField>
            <MenuField label="暂停刷新">
              <SettingSwitch ariaLabel="暂停刷新" on={paused} onToggle={togglePause} />
            </MenuField>
          </>
        }
        action={
          <button type="button" className="btn" disabled={!entries.length} onClick={clear}>
            <Icon name="trash" size={16} />
            清空
          </button>
        }
      />
      <LocalError text={error} inset />

      <div
        className="kernel-log-scroll"
        ref={list}
        onScroll={(e) => {
          const el = e.currentTarget;
          setFollowing(el.scrollHeight - el.scrollTop - el.clientHeight < 24);
        }}
      >
        <div className="kernel-log-head">
          <span>时间</span>
          <span>级别</span>
          <span>消息</span>
        </div>
        <KernelLogRows
          scrollRef={list}
          shown={shown}
          renderRow={(e) => (
          <div className="kernel-log-row" key={e.seq}>
            <time {...tip(e.time || '—')}>
              {clockMsStr(e.time)}
            </time>
            <span>
              <KTag
                label={e.level}
                className={'log-level is-' + e.level}
                color={
                  // Salience follows severity: error > warn > info > debug (quietest).
                  e.level === 'error' ? 'var(--bad)' : e.level === 'warn' ? 'var(--warn)' : 'var(--text-3)'
                }
              />
            </span>
            <span className="kernel-log-msg" {...tip(e.message, true)}>
              {e.message}
            </span>
          </div>
        )}
        />
        {!shown.length && <Empty>暂无内核日志</Empty>}
      </div>

      {!following && (
        <button
          type="button"
          className="btn sm primary kernel-follow"
          onClick={() => {
            if (list.current) list.current.scrollTop = list.current.scrollHeight;
            setFollowing(true);
          }}
        >
          ↓ 回到最新
        </button>
      )}
    </>
  );
}

function ConnLogTable<T>({
  scrollRef,
  shown,
  renderItem,
  empty,
}: {
  scrollRef: React.RefObject<HTMLDivElement | null>;
  shown: T[];
  renderItem: (item: T) => ReactNode;
  empty: ReactNode;
}) {
  const vRows = useVirtualRows(scrollRef, shown.length, 52);
  const slice = vRows.virtual ? shown.slice(vRows.start, vRows.end) : shown;
  return (
    <div className="log-scroll" ref={scrollRef} role="table" aria-label="连接日志">
      <div className="flow-head has-time" role="row">
        <span>时间</span>
        <span />
        <span>目标 · 进程 · 规则</span>
        <span>落地节点 · 策略</span>
        <span className="r">结果 / 流量</span>
      </div>
      {vRows.topPad > 0 && <div style={{ height: vRows.topPad }} aria-hidden="true" />}
      {slice.map(renderItem)}
      {vRows.bottomPad > 0 && <div style={{ height: vRows.bottomPad }} aria-hidden="true" />}
      {empty}
    </div>
  );
}

function KernelLogRows<T>({
  scrollRef,
  shown,
  renderRow,
}: {
  scrollRef: React.RefObject<HTMLDivElement | null>;
  shown: T[];
  renderRow: (item: T) => ReactNode;
}) {
  const vRows = useVirtualRows(scrollRef, shown.length, 40);
  const slice = vRows.virtual ? shown.slice(vRows.start, vRows.end) : shown;
  return (
    <>
      {vRows.topPad > 0 && <div style={{ height: vRows.topPad }} aria-hidden="true" />}
      {slice.map(renderRow)}
      {vRows.bottomPad > 0 && <div style={{ height: vRows.bottomPad }} aria-hidden="true" />}
    </>
  );
}

import { useEffect, useMemo, useRef, useState } from 'react';
import { useNewestFirst } from '../lib/useNewestFirst';
import { tip } from './Tooltip';
import { diagnosticEvents, tunDiagnosticText } from '../client/daily';
import { eventName } from '../client/eventNames';
import { KTag } from './labels';
import { MenuField, PageBarFill, type PageBarSlots } from './PageBar';
import { Icon } from './Icon';
import { Card, SettingRow, Empty, SearchInput, Select } from './ui';
import { LocalError } from './Editors';
import { host } from '../client/ipc';
import { normalizeDiagnostics } from '../client/normalize';
import { formatHostPort } from '../lib/netAddr';
import { errorText } from '../lib/errors';
import { fullDateTimeStr, showDuration } from '../client/display';
import { stateLabel, type DiagnosticReply, type SaveReply } from '../client/types';
import type { Client } from '../client/useClient';

export function Diagnostics({
  c,
  part = 'all',
  slots = null,
}: {
  c: Client;
  part?: 'all' | 'summary' | 'events';
  slots?: PageBarSlots | null;
}) {
  const showSummary = part !== 'events';
  const showEvents = part !== 'summary';
  const [data, setData] = useState<DiagnosticReply | null>(null);
  const [error, setError] = useState('');
  const [level, setLevel] = useState('all');
  const [search, setSearch] = useState('');
  const [days, setDays] = useState<1 | 7 | 30>(c.desktop?.preferences?.log_retention_days ?? 7);
  const [retentionError, setRetentionError] = useState('');

  useEffect(() => {
    setDays(c.desktop?.preferences?.log_retention_days ?? 7);
  }, [c.desktop?.preferences?.log_retention_days]);

  const saveRetention = async (nextDays: 1 | 7 | 30) => {
    setDays(nextDays);
    setRetentionError('');
    try {
      if (!(await c.setPreferences({ log_retention_days: nextDays }))) {
        setRetentionError('日志保留未能保存，请查看错误提示');
      }
    } catch (e) {
      setRetentionError(errorText(e));
    }
  };

  const refresh = (automatic = false) =>
    c.run(
      'diagnostics',
      async () => {
        setError('');
        try {
          setData(normalizeDiagnostics(await host<unknown>('diagnostics_get')));
        } catch (e) {
          setData(null);
          setError(errorText(e));
          throw e;
        }
      },
      automatic ? (e) => setError(errorText(e)) : undefined,
    );

  useEffect(() => {
    if (c.hasHost) void refresh(true);
  }, []);

  const shanghai = (s?: string) => {
    if (!s) return '—';
    const res = fullDateTimeStr(s);
    return res === '—' ? s : res;
  };

  // diagnosticEvents already sorts by descending time and sequence.
  const events = useMemo(
    () => (showEvents ? diagnosticEvents(data, level, search).filter((e) => level === 'debug' || e.event !== 'runtime.observation') : []),
    [data, level, search, showEvents],
  );
  const eventList = useRef<HTMLDivElement>(null);
  const eventKey = (e: (typeof events)[number]) => `${e.source}:${e.meta?.instance ?? 0}:${e.event}:${e.seq}`;
  const { onScroll } = useNewestFirst(eventList, events, 52, `${level}:${search}`, eventKey);
  const exported = () =>
    c.run('diagnostic-export', async () => {
      await host<SaveReply>('diagnostics_export');
    });

  const eventBar = (
    <PageBarFill
      slots={slots}
      search={<SearchInput value={search} onChange={setSearch} ariaLabel="搜索日志事件" />}
      filtered={level !== 'all'}
      menu={
        <>
          <MenuField label="等级">
            <Select
              ariaLabel="日志等级筛选"
              value={level}
              onChange={setLevel}
              options={['all', 'info', 'warn', 'error', 'debug'].map((l) => ({ value: l, label: l === 'all' ? '全部' : l }))}
            />
          </MenuField>
          <button
            type="button"
            className="btn"
            disabled={!c.hasHost || c.busy.has('diagnostics')}
            onClick={() => void refresh()}
          >
            <Icon name="refresh" size={14} />
            刷新诊断
          </button>
        </>
      }
      action={
        <button
          type="button"
          className="btn"
          disabled={!c.hasHost || c.busy.has('diagnostic-export')}
          onClick={() => void exported()}
        >
          <Icon name="download" size={14} />
          导出诊断
        </button>
      }
    />
  );

  const body = (
    <>
      <LocalError text={error} inset={part === 'events'} />

      {showSummary && (
        <div>
          <SettingRow title="日志保留时间" hint="仅保留诊断摘要，最多 16 MiB。">
            <Select
              id="log-retention"
              className="inp set-inp-md"
              ariaLabel="日志保留时长"
              value={String(days)}
              disabled={!c.desktop || c.busy.has('preferences')}
              onChange={(v) => void saveRetention(Number(v) as 1 | 7 | 30)}
              options={[
                { value: '1', label: '1 天' },
                { value: '7', label: '7 天' },
                { value: '30', label: '30 天' },
              ]}
            />
          </SettingRow>
          <LocalError text={retentionError} />
        </div>
      )}

      {showSummary && (
        <div className="diagnostic-summary">
          <div>
            <span>客户端</span>
            <b>{data?.app_version || '—'}</b>
          </div>
          <div>
            <span>平台</span>
            <b>{data?.platform || '—'}</b>
          </div>
          <div>
            <span>内核</span>
            <b>{data?.core?.core_version ?? '—'}</b>
          </div>
          <div>
            <span>状态</span>
            <b>{data ? (data.core ? stateLabel(data.core.state) : '未连接') : c.hasHost ? '—' : '未连接'}</b>
          </div>
          <div>
            <span>运行时长</span>
            <b>{data ? showDuration(data.core?.uptime_ms) : '—'}</b>
          </div>
          <div>
            <span>构建</span>
            <b>{data?.core?.build_commit ?? '—'}</b>
          </div>
          <div>
            <span>系统代理 / TUN</span>
            <b>
              {data?.network
                ? stateLabel(data.network.system_proxy?.state) + ' / ' + stateLabel(data.network.tun?.state)
                : '—'}
            </b>
          </div>
          <div>
            <span>服务</span>
            <b>{data ? stateLabel(data.network?.service?.state) : '—'}</b>
          </div>
          {(['http', 'socks'] as const).map((k) => (
            <div key={k}>
              <span>{k.toUpperCase()}</span>
              <b>
                {data?.local?.[k] && formatHostPort(data.local[k].host, data.local[k].port)
                  ? `${formatHostPort(data.local[k].host, data.local[k].port)} · ${data.local[k].ready ? '就绪' : '未就绪'}`
                  : '—'}
              </b>
            </div>
          ))}
          <div>
            <span>节点 / 组 / 规则 / 订阅</span>
            <b>
              {data?.counts
                ? [data.counts.nodes, data.counts.groups, data.counts.rules, data.counts.providers].join(' / ')
                : '—'}
            </b>
          </div>
        </div>
      )}

      {data && (data.errors ?? []).length > 0 && (
        <div className="diag-err-strip" role="status">
          <span className="diag-err-title">历史异常记录</span>
          <div className="diag-err-tags">
            {(data.errors ?? []).map((code) => (
              <span key={code} className="diag-err-chip" {...tip(code, true)}>
                {errorText(code)}
              </span>
            ))}
          </div>
        </div>
      )}

      {showEvents && (
        data ? (
          <div className="events-table">
            <div className="safe-log-list" {...(part === 'events' ? { ref: eventList, onScroll } : {})}>
              <div className="safe-log-head">
                <span>时间</span>
                <span>级别</span>
                <span>来源</span>
                <span>事件</span>
                <span>代码</span>
              </div>
              {events.length ? (
                events.map((e) => {
                  const name = eventName(e.event);
                  const detail = [e.code, tunDiagnosticText(e)].filter(Boolean).join(' · ');
                  return (
                    <div className="safe-log" key={eventKey(e)}>
                      <time className="num" {...tip(shanghai(e.time), true)}>
                        {shanghai(e.time)}
                      </time>
                      <span>
                        <KTag
                          label={e.level}
                          className={'log-level is-' + e.level}
                          color={e.level === 'error' ? 'var(--bad)' : e.level === 'warn' ? 'var(--warn)' : 'var(--text-3)'}
                        />
                      </span>
                      <span {...tip(e.source, true)}>{e.source}</span>
                      <b className="event-text" {...tip((e.group ? c.label(e.group) + ' · ' : '') + `${name} (${e.event})`)}>
                        {e.group && <span>{c.label(e.group)} · </span>}
                        {name}
                      </b>
                      <code {...tip(detail, true)}>
                        {detail}
                      </code>
                    </div>
                  );
                })
              ) : (
                <Empty>暂无诊断事件</Empty>
              )}
            </div>
          </div>
        ) : (
          !error && <Empty>{c.hasHost ? (c.busy.has('diagnostics') ? '加载中…' : '无诊断数据') : '未连接'}</Empty>
        )
      )}
    </>
  );

  if (part === 'events') return <>{eventBar}{body}</>;
  return (
    <Card
      icon="logs" title={part === 'summary' ? '日志与诊断' : '诊断与日志'}
      className="diagnostics-card"
      extra={
          <div className="row-actions">
            <button
              type="button"
              className="btn sm"
              disabled={!c.hasHost || c.busy.has('diagnostics')}
              onClick={() => void refresh()}
            >
              刷新诊断
            </button>
            <button
              type="button"
              className="btn sm primary"
              disabled={!c.hasHost || c.busy.has('diagnostic-export')}
              onClick={() => void exported()}
            >
              导出诊断文件
            </button>
          </div>
      }
    >
      {body}
    </Card>
  );
}

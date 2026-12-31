import { useEffect, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { ServiceIcon } from './ServiceIcon';
import { Empty, IconButton } from './ui';
import { Icon } from './Icon';
import { KState } from './labels';
import { FlowExitCell } from './FlowCells';
import { isoToFlag, nodeBesideFlag } from '../lib/region';
import { fullDateTimeStr, hmStr } from '../client/display';
import { tip } from './Tooltip';
import { core } from '../client/ipc';
import { createNetworkChecks, networkChecks, unlockServices, type Check } from '../client/diagnostics';
import type { Client } from '../client/useClient';
import type { NetworkDiagnosticReply } from '../client/types';

const labels = {
  unlocked: '已解锁', blocked: '未解锁', originals: '仅自制', unknown: '无法判断',
  challenge: '访问验证', failed: '检测失败', ok: '可达',
};
type Result = NetworkDiagnosticReply['items'][number];

function regionLabel(iso?: string) {
  return iso && /^[A-Z]{2}$/.test(iso) ? isoToFlag(iso) + ' ' + iso : '—';
}

/** The window owns both checks, including while the overview is out of view. */
export function useNetworkDiagnostics() {
  const [cache, setCache] = useState<Partial<Record<Check, NetworkDiagnosticReply | null>>>({});
  const [busy, setBusy] = useState<Check | null>(null);
  const [checks] = useState(() => createNetworkChecks(
    (params) => core('diagnostics.network', params),
    (kind, reply) => setCache((old) => ({ ...old, [kind]: reply })),
    setBusy,
  ));
  return { cache, busy, checks };
}

export function NetworkDiagnostics({ c, tools, state, groupIcon }: {
  c: Client;
  tools: HTMLElement | null;
  state: ReturnType<typeof useNetworkDiagnostics>;
  groupIcon: (name: string) => ReactNode;
}) {
  const { cache, busy, checks } = state;
  const running = c.status?.runtime.state === 'running';
  const locked = !c.hasHost || !running || c.checkingStatus || c.kernelRestarting || c.busy.has('core') || !!busy || c.busy.has('diagnostics.network');

  useEffect(() => {
    if (!c.hasHost) return;
    for (const kind of networkChecks) void checks.cached(kind).catch(() => {});
  }, [c.hasHost, checks]);

  // The core serializes active network checks, not the host's event-log reads.
  function detect(only?: Check) {
    if (!locked) void c.run('diagnostics.network', () => checks.detect(only), c.reportOperationError);
  }

  const route = (x?: Result) => {
    const chain = x?.chain.length ? x.chain : x?.node ? [x.node] : [];
    return chain.map(c.label);
  };
  const unlocked = cache.unlock?.items ?? [];
  const exits = cache.exit?.items ?? [];
  const heading = (k: Check, title: string) => (
    <header className="diag-head">
      <b>{title}{k === 'exit' && exits.length > 0 && <span className="card-note num">{exits.length} 组</span>}</b>
      <span className="muted num" {...tip(cache[k]?.at ? `上次检测 ${fullDateTimeStr(cache[k].at)}` : null)}>
        {busy === k ? '检测中…' : cache[k]?.at ? hmStr(cache[k].at) : '尚未检测'}
      </span>
      <IconButton icon="refresh" label={'检测' + title} spin={busy === k} disabled={locked} onClick={() => detect(k)} />
    </header>
  );

  return (
    <>
      {tools && createPortal(
        <button type="button" className={'btn sm' + (busy ? ' spin' : '')} disabled={locked} onClick={() => detect()}>
          <Icon name="refresh" size={14} />全部检测
        </button>, tools,
      )}
      <div className="diag-body">
        <section>
          {heading('unlock', '服务解锁')}
          <div className="diag-list" role="list" aria-label="服务解锁结果">
            {unlockServices.map((name) => {
              const x = unlocked.find(item => item.name === name);
              return (
                <div className="unlock-row" role="listitem" key={name}>
                  <span className="service-cell">
                    <ServiceIcon name={name} size={16} />
                    <span className="service-name">{name}</span>
                  </span>
                  <FlowExitCell chain={route(x)} region={x?.region} />
                  <span className="unlock-region">{regionLabel(x?.region)}</span>
                  <span className="diagnostic-result">
                    <KState
                      tone={!x ? 'muted' : x.result === 'unlocked' || x.result === 'ok' ? 'ok' : x.result === 'originals' ? 'warn' : 'bad'}
                      label={x ? labels[x.result] : '未检测'} title={x?.reason || undefined}
                    />
                  </span>
                </div>
              );
            })}
          </div>
        </section>
        <section>
          {heading('exit', '出口 IP')}
          {!exits.length ? (
            <Empty>{!cache.exit ? busy === 'exit' ? '正在检测出口 IP…' : '点击刷新查看出口 IP' : '规则未使用策略组'}</Empty>
          ) : (
            <div className="diag-list" role="list" aria-label="出口 IP 结果">
              {exits.map(x => {
                const failed = x.result === 'failed';
                const chain = route(x);
                const node = x.node ? c.label(x.node) : chain.at(-1) ?? '—';
                const group = c.label(x.name);
                return (
                  <div className="exit-row" role="listitem" key={x.name}>
                    {groupIcon(x.name)}
                    <span className="exit-stack">
                      <span className="ell" {...tip(group, true)}>{group}</span>
                      <span className="ell muted" {...tip(chain.join(' → ') || node)}>{nodeBesideFlag(node, failed ? undefined : x.region)}</span>
                    </span>
                    <span className="exit-stack exit-result num">
                      {failed ? <KState tone="bad" label="检测失败" title={x.reason} /> : <span className="ell" {...tip(x.ip, true)}>{x.ip || '—'}</span>}
                      <span className="ell muted" {...tip(failed ? x.reason : undefined, true)}>{failed ? x.reason || '—' : regionLabel(x.region)}</span>
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>
    </>
  );
}

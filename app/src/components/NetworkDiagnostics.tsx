import { metric } from './metric';
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { DomainIcon } from './EntityIcons';
import { ServiceIcon } from './ServiceIcon';
import { Empty, Segmented, Swap, IconButton } from './ui';
import { createPortal } from 'react-dom';
import { KState } from './labels';
import { FlowExitCell } from './FlowCells';
import { latencyTone } from '../lib/format';
import { hmStr } from '../client/display';
import { tip } from './Tooltip';
import { Field, Modal, LocalError } from './Editors';
import { core } from '../client/ipc';
import { visibleUnlockCache } from '../client/diagnostics';
import type { Client } from '../client/useClient';
import type { DiagnosticKind, NetworkDiagnosticReply } from '../client/types';

const labels = {
  unlocked: '已解锁',
  blocked: '未解锁',
  originals: '仅自制',
  unknown: '无法判断',
  challenge: '访问验证',
  failed: '检测失败',
  ok: '可达',
};

function regionLabel(iso?: string) {
  return iso && /^[A-Z]{2}$/.test(iso)
    ? String.fromCodePoint(...[...iso].map((c) => 127397 + c.charCodeAt(0))) + ' ' + iso
    : '—';
}

function hostOf(url?: string) {
  try {
    return url ? new URL(url).hostname : '';
  } catch {
    return '';
  }
}

function ipBreak(ip?: string) {
  return ip
    ? ip.split(':').flatMap((part, i, all) => (i < all.length - 1 ? [part + ':', <wbr key={i} />] : [part]))
    : '—';
}

type View = 'service' | 'exit';
/** What one press of the button measures; the core runs one check at a time. */
const CHECKS: Record<View, DiagnosticKind[]> = { service: ['unlock', 'connectivity'], exit: ['exit'] };

const addresses = (c: Client) => (Array.isArray(c.desktop?.preferences?.diagnostic_urls) ? c.desktop.preferences.diagnostic_urls : []);

/** The window owns the request and the result. The panel only owns its transient form. */
export function useNetworkDiagnostics(c: Client) {
  const [view, setView] = useState<View>('service');
  const [cache, setCache] = useState<Partial<Record<DiagnosticKind, NetworkDiagnosticReply | null>>>({});
  const [busy, setBusy] = useState<DiagnosticKind | null>(null);
  const generation = useRef({ unlock: 0, connectivity: 0, exit: 0 });
  const pending = useRef<DiagnosticKind | null>(null);
  // Outlives the panel: a run of several checks reads the addresses as they are when their turn comes.
  const latestUrls = useRef<string[]>([]);
  useLayoutEffect(() => {
    latestUrls.current = addresses(c);
  });
  return { view, setView, cache, setCache, busy, setBusy, generation, pending, latestUrls };
}

/** `tools` is the header slot of the panel this view sits in. */
export function NetworkDiagnostics({ c, tools, state }: {
  c: Client;
  tools: HTMLElement | null;
  state: ReturnType<typeof useNetworkDiagnostics>;
}) {
  const { view, setView, cache, setCache, busy, setBusy, generation, pending, latestUrls } = state;
  const [adding, setAdding] = useState(false);
  const [url, setURL] = useState('');
  const [error, setError] = useState('');

  const urls = addresses(c);
  const running = c.status?.runtime.state === 'running';

  useEffect(() => {
    let alive = true;
    if (c.hasHost) {
      for (const k of ['unlock', 'connectivity', 'exit'] as const) {
        if (pending.current === k) continue;
        const token = generation.current[k];
        void core<NetworkDiagnosticReply | null>('diagnostics.network', { kind: k, run: false })
          .then((r) => {
            if (!alive || token !== generation.current[k]) return;
            setCache((old) => ({ ...old, [k]: k === 'unlock' ? visibleUnlockCache(r) : r }));
          })
          .catch(() => {});
      }
    }
    return () => {
      alive = false;
    };
  }, [c.hasHost, generation, pending, setCache]);


  async function detect(kinds = CHECKS[view]) {
    for (const k of kinds) if (!(await check(k))) return;
  }

  async function check(k: DiagnosticKind) {
    if (pending.current || c.busy.has('diagnostics')) return false;
    pending.current = k;
    generation.current[k]++;
    setBusy(k);
    try {
      return await c.run(
        'diagnostics',
        async () => {
          const r = await core<NetworkDiagnosticReply>('diagnostics.network', {
            kind: k,
            run: true,
            ...(k === 'connectivity' ? { urls: latestUrls.current } : {}),
          });
          setCache((old) => ({ ...old, [k]: r }));
        },
        c.reportOperationError,
      );
    } finally {
      pending.current = null;
      setBusy(null);
    }
  }

  async function add() {
    setError('');
    try {
      const u = new URL(url);
      if (u.protocol !== 'https:' || u.username || u.password || u.hash || url.length > 2048) throw Error();
      if (urls.includes(u.href)) throw Error('网址已存在');
      if (await c.setPreferences({ diagnostic_urls: [...urls, u.href] })) {
        setAdding(false);
        setURL('');
      }
    } catch (e) {
      setError(e instanceof Error && e.message === '网址已存在' ? e.message : '请填写不含账号或片段的 HTTPS 网址');
    }
  }

  const connectivityItems = (cache.connectivity?.items ?? []).filter(
    // An address removed since the last check is no longer listed; built-in targets have a name of their own.
    (x) => !(x.name === 'YouTube' && x.url === 'https://www.youtube.com/') && (x.name !== x.url || urls.includes(x.url ?? '')),
  );
  const services = ['ChatGPT', 'Gemini', 'Google', 'Netflix'].map((name) => ({
    name,
    row: (cache.unlock?.items ?? []).find((x) => x.name === name),
  }));

  const lastAt = (k: DiagnosticKind) => (cache[k]?.at ? hmStr(cache[k]!.at) : '');
  const locked = !running || !!busy || c.busy.has('diagnostics');
  const heading = (k: DiagnosticKind, title: string, more?: ReactNode) => (
    <header className="diag-head">
      <b>{title}</b>
      <span className="muted num">{busy === k ? '检测中…' : lastAt(k) || '尚未检测'}</span>
      {more}
      <IconButton icon="refresh" label={'检测' + title} spin={busy === k} disabled={locked} onClick={() => void detect([k])} />
    </header>
  );

  return (
    <>
      {tools &&
        createPortal(
            <div className="diag-tools">
              <IconButton
                icon="refresh"
                label={view === 'service' ? '全部检测' : '检测出口 IP'}
                hint={view === 'exit' && lastAt('exit') ? `检测出口 IP · 上次 ${lastAt('exit')}` : undefined}
                spin={!!busy && CHECKS[view].includes(busy)}
                disabled={locked}
                onClick={() => void detect()}
              />
              <Segmented
                ariaLabel="检测项目"
                value={view}
                onChange={setView}
                options={[
                  { value: 'service', label: '服务' },
                  { value: 'exit', label: '出口 IP' },
                ]}
              />
            </div>,
          tools,
        )}
      <Swap id={view} order={view === 'service' ? 0 : 1}>
        <div className={'diag-body is-' + view}>
          {view === 'service' && (
            <section>
              {heading('unlock', '服务解锁')}
              <div className="diag-list" role="list" aria-label="服务解锁结果">
              {services.map(({ name, row: x }) => (
                <div className="unlock-row" role="listitem" key={name}>
                  <span className="service-cell">
                    <ServiceIcon name={name} size={16} />
                    <span className="service-name">{name}</span>
                  </span>
                  <FlowExitCell chain={(x?.chain?.length ? x.chain : x?.node ? [x.node] : []).map(c.label)} />
                  <span className="unlock-region">{regionLabel(x?.region)}</span>
                  {x ? (
                    <span className="diagnostic-result">
                      <KState
                        tone={x.result === 'unlocked' || x.result === 'ok' ? 'ok' : x.result === 'originals' ? 'warn' : 'bad'}
                        label={labels[x.result]}
                        title={x.reason || undefined}
                      />
                    </span>
                  ) : (
                    <span className="diagnostic-result">
                      <KState tone="muted" label="未检测" />
                    </span>
                  )}
                </div>
              ))}
              </div>
            </section>
          )}

          {view === 'service' && (
            <section>
              {heading('connectivity', '连通性', (
                <IconButton icon="plus" label="添加网址" disabled={urls.length >= 16 || c.busy.has('preferences')} onClick={() => setAdding(true)} />
              ))}
              {!cache.connectivity ? (
              <Empty>尚未检测</Empty>
            ) : (
              <div className="diag-list" role="list" aria-label="连通性检测结果">
                {connectivityItems?.map((x) => (
                  <div className="conn-diag-row" role="listitem" key={x.name}>
                    <div className="diagnostic-target">
                      <DomainIcon domain={hostOf(x.url) || x.name} size="sm" />
                      <span className="ell" {...tip(x.name, true)}>{x.name}</span>
                      {x.name === x.url && urls.includes(x.url ?? '') && (
                        <IconButton
                          icon="x"
                          label={'移除网址 ' + x.name}
                          xs
                          danger
                          onClick={() => void c.setPreferences({ diagnostic_urls: urls.filter((v) => v !== x.url) })}
                        />
                      )}
                    </div>
                    <FlowExitCell chain={(x.chain ?? []).map(c.label)} />
                    <span className={'diagnostic-result num' + (x.result === 'failed' ? '' : ' lat-' + latencyTone(x.duration_ms))}>
                      {x.result === 'failed' ? (
                        <KState tone="bad" label={x.reason || '失败'} title={x.reason || undefined} />
                      ) : (
                        metric(`${x.duration_ms} ms`)
                      )}
                    </span>
                  </div>
                ))}
              </div>
            )}
            </section>
          )}

          {view === 'exit' &&
            (!cache.exit ? (
              <Empty>点击刷新按钮查看出口 IP</Empty>
            ) : (cache.exit.items ?? []).length ? (
              <div className="diag-list" role="list" aria-label="出口 IP">
                {(cache.exit.items ?? []).map((x) => {
                  const failed = x.result === 'failed';
                  return (
                    <div className="exit-row" role="listitem" key={x.name}>
                      <FlowExitCell chain={(x.node ? [x.name, x.node] : [x.name]).map(c.label)} />
                      <span
                        className="exit-address num"
                        {...tip(failed ? x.reason || '检测失败' : x.ip, true)}
                      >
                        {failed ? <KState tone="bad" label={x.reason || '检测失败'} /> : ipBreak(x.ip)}
                      </span>
                      <span className="exit-region">{failed ? '—' : regionLabel(x.region)}</span>
                    </div>
                  );
                })}
              </div>
            ) : (
              <Empty>规则未使用策略组</Empty>
            ))}
        </div>
      </Swap>

      {adding && (
        <Modal className="url-add-modal" title="添加检测网址" close={() => setAdding(false)} save={() => void add()} busy={c.busy.has('preferences')}>
          <Field label="HTTPS 网址">
            <input
              className="inp"
              aria-label="HTTPS 网址"
              placeholder="https://example.com/"
              value={url}
              onChange={(e) => setURL(e.target.value)}
            />
          </Field>
          <LocalError text={error} />
        </Modal>
      )}
    </>
  );
}

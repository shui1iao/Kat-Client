import { metric } from './metric';
import { useEffect, useRef, useState } from 'react';
import { ServiceIcon } from './ServiceIcon';
import { Empty, Segmented, Swap } from './ui';
import { createPortal } from 'react-dom';
import { Icon } from './Icon';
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

function ipBreak(ip?: string) {
  return ip
    ? ip.split(':').flatMap((part, i, all) => (i < all.length - 1 ? [part + ':', <wbr key={i} />] : [part]))
    : '—';
}

const KINDS = ['unlock', 'connectivity', 'exit'];

/** The window owns the request and the result. The panel only owns its transient form. */
export function useNetworkDiagnostics() {
  const [kind, setKind] = useState<DiagnosticKind>('unlock');
  const [cache, setCache] = useState<Partial<Record<DiagnosticKind, NetworkDiagnosticReply | null>>>({});
  const [busy, setBusy] = useState<DiagnosticKind | null>(null);
  const generation = useRef({ unlock: 0, connectivity: 0, exit: 0 });
  const pending = useRef<DiagnosticKind | null>(null);
  return { kind, setKind, cache, setCache, busy, setBusy, generation, pending };
}

/** `tools` is the header slot of the panel this view sits in. */
export function NetworkDiagnostics({ c, tools, state }: {
  c: Client;
  tools: HTMLElement | null;
  state: ReturnType<typeof useNetworkDiagnostics>;
}) {
  const { kind, setKind, cache, setCache, busy, setBusy, generation, pending } = state;
  const [adding, setAdding] = useState(false);
  const [url, setURL] = useState('');
  const [error, setError] = useState('');

  const urls = Array.isArray(c.desktop?.preferences?.diagnostic_urls) ? c.desktop.preferences.diagnostic_urls : [];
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

  async function detect(k: DiagnosticKind) {
    if (pending.current || c.busy.has('diagnostics')) return;
    pending.current = k;
    generation.current[k]++;
    setBusy(k);
    try {
      await c.run(
        'diagnostics',
        async () => {
          const r = await core<NetworkDiagnosticReply>('diagnostics.network', {
            kind: k,
            run: true,
            ...(k === 'connectivity' ? { urls } : {}),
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

  const r = cache[kind];
  const connectivityItems = (cache.connectivity?.items ?? []).filter(
    (x) => !(x.name === 'YouTube' && x.url === 'https://www.youtube.com/'),
  );
  const services = ['ChatGPT', 'Gemini', 'Google', 'Netflix'].map((name) => ({
    name,
    row: (cache.unlock?.items ?? []).find((x) => x.name === name),
  }));

  const lastAt = r?.at ? '上次检测 ' + hmStr(r.at) : '尚未检测';

  return (
    <>
      {tools &&
        createPortal(
            <div className="diag-tools">
              {kind === 'connectivity' && (
                <button
                  type="button"
                  className="ib"
                  aria-label="添加网址"
                  disabled={urls.length >= 16 || c.busy.has('preferences')}
                  onClick={() => setAdding(true)}
                  {...tip('添加网址')}
                >
                  <Icon name="plus" size={14} />
                </button>
              )}
              <button
                type="button"
                className={'ib' + (busy === kind ? ' spin' : '')}
                aria-label="检测"
                disabled={!running || !!busy || c.busy.has('diagnostics')}
                onClick={() => void detect(kind)}
                {...tip(`开始检测 · ${lastAt}`)}
              >
                <Icon name="refresh" size={14} />
              </button>
              <Segmented
                size="sm"
                ariaLabel="检测项目"
                value={kind}
                onChange={setKind}
                options={[
                  { value: 'unlock', label: '解锁' },
                  { value: 'connectivity', label: '连通性' },
                  { value: 'exit', label: '出口 IP' },
                ]}
              />
            </div>,
          tools,
        )}
      <Swap id={kind} order={KINDS.indexOf(kind)}>
        <div className="diag-body">
          {kind === 'unlock' && (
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
          )}

          {kind === 'connectivity' &&
            (!r ? (
              <Empty>点击刷新按钮检测连通性</Empty>
            ) : (
              <div className="diag-list" role="list" aria-label="连通性检测结果">
                {connectivityItems?.map((x) => (
                  <div className="conn-diag-row" role="listitem" key={x.name}>
                    <div className="diagnostic-target">
                      <span>{x.name}</span>
                      {x.name === x.url && urls.includes(x.url ?? '') && (
                        <button
                          type="button"
                          className="ib ib-xs danger"
                          aria-label={'移除网址 ' + x.name}
                          onClick={() => void c.setPreferences({ diagnostic_urls: urls.filter((v) => v !== x.url) })}
                        >
                          <Icon name="x" size={12} />
                        </button>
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
            ))}

          {kind === 'exit' &&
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

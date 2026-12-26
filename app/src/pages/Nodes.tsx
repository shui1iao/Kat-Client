import { useEffect, useMemo, useRef } from 'react';
import { useVirtualRows } from '../lib/virtualRows';
import { useEntityRawToggle } from '../client/entityRawToggle';
import { bareName, isoToFlag, regionOf } from '../lib/region';
import { protocolInfo } from '../components/ProtocolTag';
import { tip } from '../components/Tooltip';
import { copyNodeName, nodeRows } from '../client/nodeRows';
import { useState } from 'react';
import { intervalLabel, type SubscriptionReview } from '../client/subscription';
import { SubscriptionCard } from '../components/SubscriptionCard';
import { SubscriptionImport } from '../components/SubscriptionImport';
import { SubscriptionViewer } from '../components/SubscriptionViewer';
import { CopyButton, DisplaySortSelect, Empty, SearchInput, Segmented, Select, SettingSwitch, StableText, Swap } from '../components/ui';
import { MenuField, PageBar } from '../components/PageBar';
import { Icon } from '../components/Icon';
import { ConfirmModal } from '../components/Confirm';
import { Field, LocalError, Modal, RawJsonField, RawJsonToggle, Secret } from '../components/Editors';
import { nodeFormValue } from '../client/entityValidation';
import { errorText } from '../lib/errors';
import { names, putEntity, removeEntity, validateGraph, validName } from '../client/operations';
import { setField } from '../client/document';
import type { Client } from '../client/useClient';
import type { FullSubscription, Outbound } from '../client/types';
import { useDisplaySort } from '../lib/displaySort';
import { shouldHideNodeRow, useHideUnavailable } from '../client/nodeFilter';
import { formatNodeUri } from '../client/nodeUri';
import { displaySorted, probeTime } from '../client/settings';
import { latencyTone, probeLabel } from '../lib/format';

const quickInterval = 3600;
const PROTOCOLS = ['anytls', 'shadowsocks', 'trojan', 'socks5'];
const METHODS = [
  'aes-128-gcm',
  'aes-256-gcm',
  'chacha20-ietf-poly1305',
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
];

export function Nodes({ c }: { c: Client }) {
  const [quickURL, setQuickURL] = useState('');
  const [showQuickURL, setShowQuickURL] = useState(true);
  const [search, setSearch] = useState('');
  const [view, setView] = useState<'nodes' | 'subs'>('nodes');

  const openImport = useRef(false);
  const active = useRef(true);
  useEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);
  const quickImport = async () => {
    const url = quickURL.trim();
    if (!url || c.busy.has('subscription:new')) return;
    const r = await c.startSubscription(
      { url, interval: quickInterval, follow_interval: false, auto_update: true, full_only: true, download_mode: 'auto' },
      'new',
      false,
      (message) => {
        c.setError(message + (/网络|超时|连接|下载/.test(message) ? '；可在“更多选项”里改用系统代理' : ''));
        return true;
      },
    );
    if (r?.done) setQuickURL(current => current.trim() === url ? '' : current);
    if (r?.confirmation) {
      if (!active.current || openImport.current) c.clearSubscriptionReview('new', r.confirmation);
      else setFull({ initialText: url, initialReview: r.confirmation });
    }
  };

  const [sort, setSort] = useDisplaySort('nodes');
  const [hideUnavailable, setHideUnavailable] = useHideUnavailable();
  const [node, setNode] = useState<{ value: Outbound; previous: string | null } | null>(null);
  const [deleting, setDeleting] = useState<{ kind: 'outbounds' | 'providers'; name: string } | null>(null);
  const [viewing, setViewing] = useState<FullSubscription | null>(null);
  const [full, setFull] = useState<{
    initialText?: string;
    initialReview?: SubscriptionReview;
    id?: string;
    refresh?: boolean;
    initialMode?: 'remote' | 'local';
  } | null>(null);

  openImport.current = !!full;
  const source = c.source;
  const subs = source?.subscriptions ?? [];
  const providers = source?.kernel.providers ?? [];
  const nodeScrollRef = useRef<HTMLDivElement>(null);
  const runtimeByName = useMemo(() => new Map((c.status?.nodes ?? []).map((x) => [x.name, x])), [c.status?.nodes]);
  const rows = useMemo(() => nodeRows(source, c.status?.nodes), [source, c.status?.nodes]);
  const existingNames = useMemo(() => new Set(rows.map((r) => r.name)), [rows]);

  const protectedNames = useMemo(() => {
    const set = new Set<string>();
    for (const g of Array.isArray(source?.kernel.groups) ? source.kernel.groups : []) {
      if (g.selected) set.add(g.selected);
      if (g.fixed) set.add(g.fixed);
    }
    for (const g of Array.isArray(c.status?.groups) ? c.status.groups : []) {
      if (g.current) set.add(g.current);
      if (g.fixed) set.add(g.fixed);
    }
    return set;
  }, [source?.kernel.groups, c.status?.groups]);

  const needle = search.trim().toLowerCase();
  const filteredRows = rows.filter((n) => {
    if (
      hideUnavailable &&
      shouldHideNodeRow({
        name: n.name,
        type: n.type,
        probeError: runtimeByName.get(n.name)?.probe_error,
        protectedNames,
      })
    ) return false;
    if (!needle) return true;
    const label = c.label(n.name).toLowerCase();
    const proto = protocolInfo(n.type).label.toLowerCase();
    const src = (n.source ?? '').toLowerCase();
    const addr = (n.address ?? '').toLowerCase();
    return label.includes(needle) || n.name.toLowerCase().includes(needle) || proto.includes(needle) || n.type.toLowerCase().includes(needle) || src.includes(needle) || addr.includes(needle);
  });

  const nodes = displaySorted(
    filteredRows,
    sort,
    (n) => c.label(n.name),
    (n) => runtimeByName.get(n.name)?.probe_ms,
  );
  const vNodes = useVirtualRows(nodeScrollRef, nodes.length, 52);
  const makeCopyName = (orig: string) => copyNodeName(orig, existingNames);
  const runtimeNames = Array.from(runtimeByName.keys());
  const editable = c.connected && !c.doc.saving;

  const remove = async () => {
    if (!deleting) return;
    if (
      await c.edit((d) => {
        removeEntity(d, deleting.kind, deleting.name);
        validateGraph(d, runtimeNames);
      })
    )
      setDeleting(null);
  };

  return (
    <div className="nodes-page">
      <PageBar
        tabs={
          <Segmented
            value={view}
            onChange={setView}
            options={[
              { value: 'nodes', label: `节点 ${rows.length}` },
              { value: 'subs', label: `订阅 ${subs.length + providers.length}` },
            ]}
          />
        }
        search={view === 'nodes' ? <SearchInput value={search} onChange={setSearch} ariaLabel="搜索节点" /> : undefined}
        filtered={view === 'nodes' && (hideUnavailable || sort !== 'config')}
        menu={
          view === 'nodes' ? (
            <>
              <MenuField label="排序">
                <DisplaySortSelect value={sort} onChange={setSort} ariaLabel="节点显示排序" />
              </MenuField>
              <MenuField label="隐藏不可用">
                <SettingSwitch ariaLabel="隐藏不可用" on={hideUnavailable} onToggle={setHideUnavailable} />
              </MenuField>
          <button
                type="button"
                className={'btn' + (c.probeAllProgress ? ' spin' : '')}
                aria-label={c.probeAllProgress ? `测速中 ${c.probeAllProgress.done}/${c.probeAllProgress.total}` : undefined}
                disabled={
                  c.status?.runtime.state !== 'running' ||
                  !!c.probeAllProgress ||
                  [...c.busy].some((k) => k.startsWith('probe.node:') || k.startsWith('probe.group:'))
                }
                onClick={() => void c.probeAll()}
              >
                <Icon name={c.probeAllProgress ? 'refresh' : 'bolt'} size={16} />
                <StableText
                  current={c.probeAllProgress ? `${c.probeAllProgress.done}/${c.probeAllProgress.total}` : '全部测速'}
                  items={['全部测速', '999/999']}
                />
              </button>
            </>
          ) : (
            <button
              type="button"
              className="btn"
              disabled={!editable || !subs.length || [...c.busy].some((k) => k.startsWith('subscription:'))}
              onClick={() => void c.updateAllSubscriptions()}
            >
              <Icon name="refresh" size={14} />
              全部更新
            </button>
          )
        }
        action={
          <button
            type="button"
            className="btn primary"
            disabled={!editable || (view === 'subs' && c.busy.has('subscription:new'))}
            onClick={() =>
              view === 'nodes'
                ? setNode({ previous: null, value: { name: '', type: 'anytls', server: '', port: 0 } })
                : setFull({ initialText: '' })
            }
          >
            <Icon name="plus" size={14} />
            添加
          </button>
        }
      />
      <Swap id={view} order={view === 'nodes' ? 0 : 1}>
      {view === 'subs' && (
      <div className="subs-strip">
        {subs.map((s) => (
          <SubscriptionCard
            key={s.id}
            c={c}
            s={s}
            view={() => setViewing(s)}
            edit={() => setFull({ id: s.id, initialMode: s.url ? 'remote' : 'local' })}
            update={() => {
              if (!s.url) setFull({ id: s.id, initialMode: 'local' });
              else
                void c.updateSubscription(s.id).then((outcome) => {
                  if (outcome === 'confirmation') setFull(current => current ?? { id: s.id, refresh: true });
                });
            }}
          />
        ))}

        {providers.map((p) => (
          <section key={p.name} className="card sub-card legacy-sub-card">
            <header className="sub-head">
              <h3 {...tip(p.name, true)}>{p.name}</h3>
              <span className="ktag">待转换</span>
            </header>
            <p className="legacy-sub-note" {...tip('旧节点订阅 · ' + (c.legacyNotices[p.name] ?? '等待转换'), true)}>
              旧节点订阅 · {c.legacyNotices[p.name] ?? '等待转换'}
            </p>
            <div className="sub-card-footer">
              <button
                type="button"
                className="btn sm"
                disabled={!editable || c.busy.has('migration')}
                onClick={() => void c.migrate(p.name)}
              >
                重试转换
              </button>
              <button
                type="button"
                className="ib danger"
                {...tip('删除待转换订阅')}
                aria-label="删除待转换订阅"
                disabled={!editable}
                onClick={() => setDeleting({ kind: 'providers', name: p.name })}
              >
                <Icon name="trash" size={14} />
              </button>
            </div>
          </section>
        ))}

        <section className="card quick-import-card" aria-label="添加订阅或导入链接">
          <header className="qi-head">
            <span className="qi-title">
              <Icon name="plus" size={15} />
              添加订阅
            </span>
          </header>
          <form
            className="quick-import-form"
            onSubmit={(e) => {
              e.preventDefault();
              void quickImport();
            }}
          >
            <div className="qi-input-wrap">
              <input
                className="inp sm"
                type={showQuickURL ? 'text' : 'password'}
                aria-label="粘贴订阅链接"
                placeholder="粘贴订阅链接"
                autoComplete="off"
                spellCheck={false}
                readOnly={c.busy.has('subscription:new')}
                value={quickURL}
                onChange={(e) => setQuickURL(e.target.value)}
              />
              <button
                type="button"
                className="ib qi-eye"
                {...tip(showQuickURL ? '隐藏链接' : '显示链接')}
                aria-label={showQuickURL ? '隐藏链接' : '显示链接'}
                onClick={() => setShowQuickURL((v) => !v)}
              >
                <Icon name={showQuickURL ? 'eyeOff' : 'eye'} size={13} />
              </button>
            </div>
            <button
              type="submit"
              className="btn sm primary"
              disabled={!editable || !quickURL.trim() || c.busy.has('subscription:new')}
            >
              <StableText current={c.busy.has('subscription:new') ? '导入中…' : '导入'} items={['导入', '导入中…']} />
            </button>
          </form>
          <div className="qi-foot">
            <span>快捷导入 · {intervalLabel(quickInterval)}</span>
            <button type="button" className="link-btn" disabled={c.busy.has('subscription:new')} onClick={() => setFull({ initialText: quickURL })}>
              本地文件 / 更多选项
            </button>
          </div>
        </section>
      </div>
      )}

      {view === 'nodes' && (
      <section className="card table-card" aria-label="节点列表">
        <div className="node-table-scroll" ref={nodeScrollRef}>
          <div className="flow-head has-acts">
            <span />
            <span>名称 · 协议</span>
            <span>地址 · 来源</span>
            <span />
            <span className="r">延迟</span>
          </div>
          {vNodes.topPad > 0 && <div style={{ height: vNodes.topPad }} aria-hidden="true" />}
          {(vNodes.virtual ? nodes.slice(vNodes.start, vNodes.end) : nodes).map((n) => {
            const region = regionOf(c.label(n.name)) ?? regionOf(n.name);
            const manual = n.manual;
            const copy = n.copy;
            const shareUri = copy ? formatNodeUri(copy, c.label(n.name)) : null;
            const runtime = runtimeByName.get(n.name);
            const interruption = c.nodeProbeFeedback?.(n.name, runtime?.probe_at);
            const busy = c.busy.has('probe.node:' + n.name) || !!c.probeAllProgress?.names.includes(n.name);
            return (
              <div key={n.name} className="row flow-row has-acts" data-node={n.name}>
                {region ? (
                  <span className="lead is-flag">{isoToFlag(region.iso)}</span>
                ) : (
                  <span className="lead">
                    <Icon name="nodes" size={17} />
                  </span>
                )}
                <span className="row-text">
                  <span className="row-t" {...tip(c.label(n.name), true)}>{region ? bareName(c.label(n.name)) : c.label(n.name)}</span>
                  <span className="row-s">{protocolInfo(n.type).label}</span>
                </span>
                <span className="row-text">
                  <span className="row-t num" {...tip(n.address ?? '—', true)}>{n.address ?? '—'}</span>
                  <span className="row-s">{n.source ?? '—'}</span>
                </span>
                <div className="row-actions">
                  <span className="row-more">
                    {shareUri && (
                      <CopyButton
                        variant="icon"
                        icon="link"
                        text={shareUri}
                        label="复制节点链接"
                        copiedLabel="已复制链接"
                      />
                    )}
                    {manual && (
                      <button
                        type="button"
                        className="ib"
                        data-slot="2"
                        {...tip('编辑节点')}
                        disabled={!editable}
                        onClick={() => setNode({ value: manual, previous: n.name })}
                        aria-label="编辑节点"
                      >
                        <Icon name="edit" size={14} />
                      </button>
                    )}
                    {copy && (
                      <button
                        type="button"
                        className="ib"
                        data-slot="3"
                        {...tip('复制为手动节点')}
                        disabled={!editable}
                        onClick={() => setNode({ value: { ...structuredClone(copy), name: makeCopyName(copy.name) }, previous: null })}
                        aria-label="复制节点"
                      >
                        <Icon name="copy" size={14} />
                      </button>
                    )}
                    {manual && (
                      <button
                        type="button"
                        className="ib danger"
                        data-slot="4"
                        {...tip('删除节点')}
                        disabled={!editable}
                        onClick={() => setDeleting({ kind: 'outbounds', name: n.name })}
                        aria-label="删除节点"
                      >
                        <Icon name="trash" size={14} />
                      </button>
                    )}
                  </span>
                  <button
                    type="button"
                    className={'ib' + (busy ? ' spin' : '')}
                    data-slot="1"
                    {...tip('节点测速')}
                    disabled={c.status?.runtime.state !== 'running' || busy || !!c.probeAllProgress}
                    onClick={() => void c.probe('node', n.name)}
                    aria-label="节点测速"
                  >
                    <Icon name="bolt" size={14} />
                  </button>
                </div>
                <span
                  {...tip(interruption ? interruption + (runtime?.probe_at ? ' · 上次 ' + probeLabel(runtime.probe_ms, runtime.probe_error) + ' · ' + probeTime(runtime.probe_at) : '') : runtime?.probe_at ? '最近测速 ' + probeTime(runtime.probe_at) : '最近测速 —')}
                  className={
                    'row-num num' +
                    (busy || interruption
                      ? ''
                      : runtime?.probe_error
                        ? ' lat-bad'
                        : runtime?.probe_ms == null
                          ? ' muted'
                          : ' lat-' + latencyTone(runtime.probe_ms))
                  }
                >
                  {busy ? '测速中…' : interruption ?? probeLabel(runtime?.probe_ms, runtime?.probe_error)}
                </span>
              </div>
            );
          })}
          {vNodes.bottomPad > 0 && <div style={{ height: vNodes.bottomPad }} aria-hidden="true" />}
          {!nodes.length && (
            <Empty>
              {!c.connected ? (
                '未连接'
              ) : rows.length ? (
                '没有匹配的节点'
              ) : (
                <button type="button" className="btn" onClick={() => setView('subs')}>
                  暂无节点，去添加订阅
                </button>
              )}
            </Empty>
          )}
        </div>
      </section>
      )}
      </Swap>

      {viewing && <SubscriptionViewer s={viewing} close={() => setViewing(null)} />}
      {full && <SubscriptionImport c={c} {...full} close={() => setFull(null)} />}
      {node && <NodeEditor key={node.previous ?? 'new'} c={c} item={node.value} previous={node.previous} close={() => setNode(null)} />}
      {deleting && (
        <ConfirmModal
          danger
          confirmLabel="删除"
          title={'删除' + (deleting.kind === 'providers' ? '订阅' : '节点') + '「' + c.label(deleting.name) + '」？'}
          close={() => setDeleting(null)}
          onConfirm={() => void remove()}
          busy={c.doc.saving || c.busy.has('save')}
        >
          <span>{c.label(deleting.name)}</span>
          <LocalError text={c.error} />
        </ConfirmModal>
      )}
    </div>
  );
}

function NodeEditor({
  c,
  item,
  previous,
  close,
}: {
  c: Client;
  item: Outbound;
  previous: string | null;
  close: () => void;
}) {
  const [n, setN] = useState<Outbound>(() => structuredClone(item));
  const [saveError, setSaveError] = useState('');
  const { raw, setRaw, error, setError, fieldErrors, setFieldErrors, parseFromRaw, prepareForSave, toggleRaw } = useEntityRawToggle<Outbound>({
    jsonLabel: '节点 JSON',
    invalidMessage: '原文不是有效的节点配置',
    sourceText: c.doc.saved,
    sourceFormat: c.doc.savedFormat,
    entityPath: previous ? ['kernel', 'outbounds', 'name:' + previous] : undefined,
    toFormValue: () => n,
    fromFormValue: nodeFormValue,
    onExitRaw: (next) => setN(next),
  });

  const fieldLabelMap: Record<string, string> = {
    name: '名称',
    server: '服务器',
    port: '端口',
    method: '加密方式',
    password: '密码',
    key: '密钥',
    via: '前置出站',
  };
  const set = (key: string, value: any) => {
    setN((old) => {
      const next = structuredClone(old);
      setField(next, key, value);
      return next;
    });
    const label = fieldLabelMap[key];
    if (label && fieldErrors[label]) {
      setFieldErrors((old) => {
        const next = { ...old };
        delete next[label];
        return next;
      });
    }
    if (saveError) setSaveError('');
  };
  const tls = (key: string, value: any) => {
    const next = { ...(n.tls ?? {}) };
    setField(next, key, value);
    set('tls', next);
  };

  const save = async () => {
    setError('');
    setSaveError('');
    setFieldErrors({});
    let value: Outbound;
    try {
      value = raw === null ? prepareForSave(structuredClone(n)) : parseFromRaw(raw);
    } catch {
      setFieldErrors({ '节点 JSON': '原文不是有效的节点配置' });
      return;
    }
    const errors: Record<string, string> = {};
    if (!validName(value.name)) errors['名称'] = '名称无效（1–64 字节，无空白）';
    else if (c.source?.kernel.outbounds?.some((x) => x.name === value.name && x.name !== previous)) errors['名称'] = '名称重复';
    const server = String(value.server ?? '').trim();
    if (!server) errors['服务器'] = '请填写服务器';
    else if (server.includes('://') || /\s/.test(server)) errors['服务器'] = '服务器地址不能包含协议前缀或空格';
    if (!Number.isInteger(value.port) || value.port < 1 || value.port > 65535) errors['端口'] = '端口须为 1–65535';
    if (value.type === 'shadowsocks') {
      if (!value.method) errors['加密方式'] = '请选择加密方式';
      else if (value.method.startsWith('2022-') && !String(value.key ?? '').trim()) errors['密钥'] = '请填写密钥';
      else if (!value.method.startsWith('2022-') && !String(value.password ?? '').trim()) errors['密码'] = '请填写密码';
    } else if ((value.type === 'trojan' || value.type === 'anytls') && !String(value.password ?? '').trim()) {
      errors['密码'] = '请填写密码';
    }
    if (Object.keys(errors).length) {
      setFieldErrors(raw === null ? errors : { '节点 JSON': Object.values(errors).join('；') });
      return;
    }
    try {
      const d = structuredClone(c.source!);
      putEntity(d, 'outbounds', previous, value);
      validateGraph(
        d,
        (c.status?.nodes ?? []).map((x) => x.name),
      );
    } catch (e) {
      setFieldErrors({ [raw === null ? '前置出站' : '节点 JSON']: errorText(e) });
      return;
    }
    if (
      await c.edit(
        (d) => {
          putEntity(d, 'outbounds', previous, value);
          validateGraph(
            d,
            (c.status?.nodes ?? []).map((x) => x.name),
          );
        },
        (e) => setSaveError(errorText(e)),
      )
    )
      close();
  };

  return (
    <Modal
      className="node-editor-modal"
      fieldErrors={fieldErrors}
      title={previous ? '编辑节点' : '添加节点'}
      close={close}
      save={() => void save()}
      busy={c.doc.saving || c.busy.has('save')}
      wide
      headerExtra={
        <RawJsonToggle
          active={raw !== null}
          onToggle={() => {
            setSaveError('');
            toggleRaw();
          }}
        />
      }
    >
      {raw !== null ? (
        <RawJsonField label="节点 JSON" value={raw} onChange={setRaw} />
      ) : (
        <div className="form-grid">
          <Field label="名称">
            <input className="inp" placeholder="例如 hk-01" value={n.name} onChange={(e) => set('name', e.target.value)} />
          </Field>
          <Field label="类型">
            <Select
              className="inp"
              value={n.type}
              disabled={!!previous}
              onChange={(v) => {
                setN({ name: n.name, type: v, server: n.server, port: n.port });
                setFieldErrors({});
                setSaveError('');
              }}
              options={[...new Set([...PROTOCOLS, n.type])].map((t) => ({ value: t, label: protocolInfo(t).label }))}
            />
          </Field>
          <Field label="服务器">
            <input className="inp" placeholder="域名或 IP" value={n.server} onChange={(e) => set('server', e.target.value)} />
          </Field>
          <Field label="端口">
            <input
              className="inp"
              type="number"
              min="1"
              max="65535"
              placeholder="1–65535"
              value={n.port || ''}
              onChange={(e) => set('port', Number(e.target.value))}
            />
          </Field>
          {n.type === 'socks5' && (
            <Field label="用户名">
              <input className="inp" autoComplete="off" value={n.username ?? ''} onChange={(e) => set('username', e.target.value)} />
            </Field>
          )}
          {n.type === 'shadowsocks' && (
            <Field label="加密方式">
              <Select
                className="inp"
                value={n.method ?? ''}
                onChange={(v) => {
                  const next: Outbound = { ...n, method: v };
                  delete next.password;
                  delete next.key;
                  setN(next);
                  setFieldErrors((old) => {
                    const nextErrors = { ...old };
                    delete nextErrors['加密方式'];
                    delete nextErrors['密码'];
                    delete nextErrors['密钥'];
                    return nextErrors;
                  });
                  setSaveError('');
                }}
                options={[{ value: '', label: '未选择' }, ...METHODS.map((m) => ({ value: m, label: m }))]}
              />
            </Field>
          )}
          {n.type === 'shadowsocks' && n.method?.startsWith('2022-') ? (
            <Secret label="密钥" value={n.key ?? ''} onChange={(v) => set('key', v)} />
          ) : (
            <Secret label="密码" value={n.password ?? ''} onChange={(v) => set('password', v)} />
          )}
          <Field label="前置出站">
            <Select
              className="inp"
              value={n.via ?? ''}
              onChange={(v) => set('via', v)}
              options={[
                { value: '', label: '默认' },
                ...(c.source ? names(c.source) : [])
                  .filter((x) => x !== n.name)
                  .map((x) => ({ value: x, label: c.label(x) })),
              ]}
            />
          </Field>
          <Field label="UDP">
            <Select
              className="inp"
              value={n.udp === undefined ? 'default' : String(n.udp)}
              onChange={(v) => set('udp', v === 'default' ? undefined : v === 'true')}
              options={[
                { value: 'default', label: '默认' },
                { value: 'true', label: '启用' },
                { value: 'false', label: '禁用' },
              ]}
            />
          </Field>
          {(n.type === 'trojan' || n.type === 'anytls') && (
            <>
              <Field label="TLS 服务器名">
                <input className="inp" placeholder="留空则使用服务器地址" value={n.tls?.server_name ?? ''} onChange={(e) => tls('server_name', e.target.value)} />
              </Field>
              <Field label="证书 CA 路径">
                <input className="inp" placeholder="可选" value={n.tls?.ca ?? ''} onChange={(e) => tls('ca', e.target.value)} />
              </Field>
              <Field label="证书 SHA256">
                <input className="inp" placeholder="可选" value={n.tls?.pin_sha256 ?? ''} onChange={(e) => tls('pin_sha256', e.target.value)} />
              </Field>
              <Field label="TLS 验证">
                <Select
                  className="inp"
                  value={n.tls?.insecure ? 'insecure' : 'verify'}
                  onChange={(v) => tls('insecure', v === 'insecure' ? true : undefined)}
                  options={[
                    { value: 'verify', label: '验证证书' },
                    { value: 'insecure', label: '不验证（不安全）' },
                  ]}
                />
              </Field>
            </>
          )}
        </div>
      )}
      <LocalError text={saveError || error} />
    </Modal>
  );
}

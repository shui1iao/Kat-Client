import { Icon } from './Icon';
import { tip } from './Tooltip';
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { useFormDraft } from '../lib/formDraft';
import { Card, CopyButton, Empty, MoveButtons, SettingSwitch, StableText } from './ui';
import { LocalError } from './Editors';
import {
  dnsCacheError,
  MAX_TUN_EXCLUDE_CIDRS,
  networkDraft,
  parseTunExcludeCidrs,
  patchNetwork,
  patchTunExcludeCidrs,
  tunExcludeText,
  type DNSMode,
} from '../client/daily';
import { canClearDnsCache, useClearDnsCache } from '../client/dnsCacheAction';
import { host } from '../client/ipc';
import { moveItem } from '../client/presentation';
import { errorText } from '../lib/errors';
import { formatHostPort } from '../lib/netAddr';
import type { Client } from '../client/useClient';

// Two cards share one draft model: 'ports' (HTTP/SOCKS/Mixed/AllowLAN/IPv6) and 'dns' (servers/respect_rules/cache).
// Each saves only its own changed fields.
export function NetworkSettings({
  c,
  section = 'ports',
  bare = false,
  children,
}: {
  c: Client;
  section?: 'ports' | 'dns';
  bare?: boolean;
  children?: ReactNode;
}) {
  const { cleared, clearCache } = useClearDnsCache(c);
  if (bare) {
    return (
      <div className="dns-bare-form">
        {c.source ? <NetworkForm c={c} section={section} /> : <Empty>未连接</Empty>}
        {children}
      </div>
    );
  }
  const running = c.status?.runtime.state === 'running';
  return (
    <Card
      extra={
        section === 'dns' ? (
          <div className="dns-clear-actions">
            <button
              type="button"
              className="btn sm"
              disabled={!canClearDnsCache(running, c.busy)}
              onClick={() => void clearCache()}
            >
              <StableText
                current={cleared !== null ? `已清除 ${cleared} 条` : '清除缓存'}
                items={['清除缓存', '已清除 4096 条']}
              />
            </button>
          </div>
        ) : undefined
      }
      title={section === 'dns' ? 'DNS 策略与上游' : '本地监听入口'}
      className={section === 'dns' ? 'dns-card' : ''}
    >
      {c.source ? <NetworkForm c={c} section={section} /> : <Empty>未连接</Empty>}
      {children}
    </Card>
  );
}

function NetworkForm({ c, section }: { c: Client; section: 'ports' | 'dns' }) {
  const accepted = useMemo(() => networkDraft(c.source!), [c.source]);
  const draft = useFormDraft(accepted);
  const { value, changed, set } = draft;
  const [error, setError] = useState('');
  const [lanIps, setLanIps] = useState<string[]>([]);
  const [lanLoading, setLanLoading] = useState(false);

  useEffect(() => {
    if (section !== 'ports' || !value.allow_lan || !c.hasHost) {
      setLanIps([]);
      setLanLoading(false);
      return;
    }
    let alive = true;
    setLanLoading(true);
    void host<unknown>('lan_addresses')
      .then((res) => {
        if (!alive) return;
        setLanIps(Array.isArray(res) ? res.filter((x): x is string => typeof x === 'string' && x.trim().length > 0) : []);
      })
      .catch(() => {
        if (alive) setLanIps([]);
      })
      .finally(() => {
        if (alive) setLanLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [section, value.allow_lan, c.hasHost]);

  const save = async () => {
    setError('');
    try {
      await draft.save((val, ch) => c.edit((d) => patchNetwork(d, val, ch), (e) => setError(errorText(e))));
    } catch (e) {
      setError(errorText(e));
    }
  };
  const move = (i: number, dir: -1 | 1) => {
    set('servers', moveItem(value.servers, i, dir));
  };

  const effHttpPort = Number(value.http_port) || c.status?.local?.http.port || 7890;
  const effSocksPort = Number(value.socks_port) || c.status?.local?.socks.port || 7891;
  const effMixedPort = Number(value.mixed_port) || 0;

  return (
    <form
      className="set-form"
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      {section === 'ports' && (
        <>
          <label className="set-row">
            <span className="set-row-copy">
              <b>HTTP 端口</b>
              <small>本地 HTTP 与系统代理监听端口</small>
            </span>
            <input
              className="inp num set-inp-xs"
              aria-label="HTTP 端口"
              type="number"
              min="1"
              max="65535"
              value={value.http_port}
              onChange={(e) => set('http_port', e.target.value)}
            />
          </label>
          <label className="set-row">
            <span className="set-row-copy">
              <b>SOCKS 端口</b>
              <small>本地 SOCKS5 代理监听端口</small>
            </span>
            <input
              className="inp num set-inp-xs"
              aria-label="SOCKS 端口"
              type="number"
              min="1"
              max="65535"
              value={value.socks_port}
              onChange={(e) => set('socks_port', e.target.value)}
            />
          </label>
          <label className="set-row">
            <span className="set-row-copy">
              <b>混合端口（可选）</b>
              <small>可选单端口同时支持 HTTP 与 SOCKS5，留空为关闭</small>
            </span>
            <input
              className="inp num set-inp-xs"
              aria-label="混合端口"
              type="number"
              min="0"
              max="65535"
              placeholder="关闭"
              value={value.mixed_port}
              onChange={(e) => set('mixed_port', e.target.value)}
            />
          </label>
          <div className="set-row">
            <div className="set-row-copy">
              <b>允许 IPv6</b>
              <small>开启后本地入站与节点解析支持 IPv6</small>
            </div>
            <SettingSwitch
              ariaLabel="IPv6"
              on={value.ipv6}
              locked={!c.connected}
              onToggle={(next) => set('ipv6', next)}
            />
          </div>
          <div className="set-row">
            <div className="set-row-copy">
              <b>允许局域网连接</b>
              <small>允许同局域网设备通过本机 IP 接入代理</small>
            </div>
            <SettingSwitch
              ariaLabel="允许局域网连接"
              on={value.allow_lan}
              locked={!c.connected}
              onToggle={(next) => set('allow_lan', next)}
            />
          </div>
          {value.allow_lan && (
            <div className="set-block lan-entries">
              <div className="set-block-head">
                <span>局域网接入地址</span>
                {(lanLoading || changed.has('allow_lan')) && (
                  <span className="muted">
                    {lanLoading && changed.has('allow_lan')
                      ? '检测中… · 保存后生效'
                      : lanLoading
                        ? '检测中…'
                        : '保存后生效'}
                  </span>
                )}
              </div>
              {lanIps.length > 0 ? (
                <div className="lan-addr-list">
                  {lanIps.map((ip) => {
                    const primaryPort = effMixedPort > 0 ? effMixedPort : effHttpPort;
                    const primaryLabel = effMixedPort > 0 ? 'Mixed' : 'HTTP';
                    const primaryAddr = formatHostPort(ip, primaryPort);
                    const secondaryAddr = effMixedPort > 0 ? formatHostPort(ip, effHttpPort) : formatHostPort(ip, effSocksPort);
                    const secondaryLabel = effMixedPort > 0 ? 'HTTP' : 'SOCKS5';
                    return (
                      <div className="lan-addr-row" key={ip}>
                        <span className="lan-addr-tag">{primaryLabel}</span>
                        <code className="mono num">{primaryAddr}</code>
                        <CopyButton variant="icon" text={primaryAddr} label={'复制 ' + primaryAddr} />
                        <span className="lan-addr-sep" aria-hidden="true">·</span>
                        <span className="lan-addr-tag">{secondaryLabel}</span>
                        <code className="mono num">{secondaryAddr}</code>
                        <CopyButton variant="icon" text={secondaryAddr} label={'复制 ' + secondaryAddr} />
                      </div>
                    );
                  })}
                </div>
              ) : (
                !lanLoading && <span className="lan-hint">未检测到可用局域网 IPv4 地址</span>
              )}
              <span className="lan-hint">若局域网设备无法连接，请检查 Windows 防火墙入站规则</span>
            </div>
          )}
        </>
      )}

      {section === 'dns' && (
        <>
          <label className="set-row">
            <span className="set-row-copy">
              <b>DNS 模式</b>
              <small>TUN 开启时接管普通 DNS 并返回真实 IP；仅系统代理时不接管应用 DNS</small>
            </span>
            <select
              className="inp set-inp-md"
              aria-label="DNS 模式"
              value={value.advanced_dns ? '' : value.dns_mode === 'default' || value.dns_mode === 'system' ? 'system' : 'custom'}
              onChange={(e) => {
                set('dns_mode', e.target.value as DNSMode);
                if (accepted.advanced_dns) set('advanced_dns', false);
              }}
            >
              {value.advanced_dns && (
                <option value="" disabled>
                  请选择 DNS
                </option>
              )}
              <option value="system">系统 DNS</option>
              <option value="custom">自定义 DNS</option>
            </select>
          </label>

          {value.advanced_dns && <LocalError text="此配置包含已停用的高级 DNS，请选择系统 DNS 或自定义 DNS 后保存" raw />}

          {value.dns_mode === 'custom' && (
            <>
              <div className="set-block">
                <div className="set-block-head">
                  <span>上游 DNS 服务器</span>
                  <button type="button" className="btn sm" onClick={() => set('servers', [...value.servers, ''])}>
                    <Icon name="plus" size={13} />
                    添加 DNS
                  </button>
                </div>
                <div className="dns-servers">
                  {value.servers.map((server, i) => (
                    <div className="dns-server" key={i}>
                      <input
                        className="inp mono"
                        aria-label={'DNS 服务器 ' + (i + 1)}
                        placeholder="例如 1.1.1.1、tls://dns.google 或 https://dns.google/dns-query"
                        value={server}
                        onChange={(e) => set('servers', value.servers.map((s, j) => (j === i ? e.target.value : s)))}
                      />
                      <MoveButtons subject=" DNS" index={i} count={value.servers.length} onMove={(dir) => move(i, dir)} />
                      <button
                        type="button"
                        className="ib danger"
                        {...tip('删除 DNS')}
                        onClick={() => set('servers', value.servers.filter((_, j) => j !== i))}
                        aria-label="删除 DNS"
                      >
                        <Icon name="x" size={14} />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
              <div className="set-row">
                <div className="set-row-copy">
                  <b>上游 DNS 遵循分流规则</b>
                  <small>自定义 DNS 上游按路由规则走代理或直连，避免海外解析超时</small>
                </div>
                <SettingSwitch
                  ariaLabel="上游 DNS 遵循分流规则"
                  on={value.respect_rules}
                  locked={!c.connected}
                  onToggle={(next) => set('respect_rules', next)}
                />
              </div>
            </>
          )}

          <label className="set-row">
            <span className="set-row-copy">
              <b>DNS 缓存条数</b>
              <small>内核解析缓存容量上限（0–4096）</small>
            </span>
            <input
              className="inp num set-inp-xs"
              aria-label="DNS 缓存条数"
              type="number"
              min="0"
              max="4096"
              value={value.cache_entries}
              onChange={(e) => set('cache_entries', e.target.value)}
            />
          </label>
        </>
      )}

      <LocalError text={dnsCacheError(value) || error} />
      {c.doc.dirty && <LocalError text="原文有未保存草稿" raw />}

      <div className="set-form-foot">
        <button
          className="btn sm"
          type="button"
          disabled={!changed.size || c.doc.saving}
          onClick={() => {
            draft.reset();
            setError('');
          }}
        >
          取消更改
        </button>
        <button className="btn sm primary" type="submit" disabled={!changed.size || c.doc.saving || c.doc.dirty}>
          <StableText
            current={changed.size && c.doc.saving ? '保存中…' : section === 'dns' ? '保存 DNS' : '保存网络参数'}
            items={section === 'dns' ? ['保存 DNS', '保存中…'] : ['保存网络参数', '保存中…']}
          />
        </button>
      </div>
    </form>
  );
}

export function TunExcludeSettings({ c }: { c: Client }) {
  return (
    <Card
      title="TUN 排除网段"
      extra={<span className="card-note">最多 {MAX_TUN_EXCLUDE_CIDRS} 条，下次启用或重载生效</span>}
    >
      {c.source ? <TunExcludeForm c={c} /> : <Empty>未连接</Empty>}
    </Card>
  );
}

function TunExcludeForm({ c }: { c: Client }) {
  const accepted = useMemo(() => ({ text: tunExcludeText(c.source!) }), [c.source]);
  const draft = useFormDraft(accepted);
  const { value, changed, set } = draft;
  const dirty = changed.size > 0;
  const [error, setError] = useState('');
  const parsed = useMemo(() => parseTunExcludeCidrs(value.text), [value.text]);

  return (
    <form
      className="set-form bypass-settings"
      onSubmit={async (e) => {
        e.preventDefault();
        setError('');
        if (parsed.error) {
          setError(parsed.error);
          return;
        }
        try {
          await draft.save((val) => c.edit((d) => patchTunExcludeCidrs(d, val.text), (err) => setError(errorText(err))));
        } catch (err) {
          setError(errorText(err));
        }
      }}
    >
      <div className="set-block">
        <div className="set-block-head">
          <span>排除 CIDR 网段（每行或逗号分隔，支持 IPv4 / IPv6，不含默认路由）</span>
          <span className="muted num">
            {parsed.cidrs.length} / {MAX_TUN_EXCLUDE_CIDRS}
          </span>
        </div>
        <textarea
          className="inp mono"
          aria-label="TUN 排除网段"
          spellCheck={false}
          placeholder={'10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16'}
          value={value.text}
          onChange={(e) => {
            set('text', e.target.value);
            if (error) setError('');
          }}
        />
      </div>

      <LocalError text={parsed.error || error} />
      {c.doc.dirty && <LocalError text="原文有未保存草稿" raw />}

      <div className="set-form-foot">
        <button
          className="btn sm"
          type="button"
          disabled={!dirty || c.doc.saving}
          onClick={() => {
            draft.reset();
            setError('');
          }}
        >
          取消更改
        </button>
        <button
          className="btn sm primary"
          type="submit"
          disabled={!dirty || c.doc.saving || c.doc.dirty || !!parsed.error}
        >
          <StableText current={dirty && c.doc.saving ? '保存中…' : '保存排除网段'} items={['保存排除网段', '保存中…']} />
        </button>
      </div>
    </form>
  );
}

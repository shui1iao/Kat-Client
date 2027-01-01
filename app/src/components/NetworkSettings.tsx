import { Icon } from './Icon';
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { detachedSaveError, useFormDraft, useFormError } from '../lib/formDraft';
import { Card, SettingRow, CopyButton, Empty, MoveButtons, Select, SettingSwitch, StableText, IconButton } from './ui';
import { LocalError } from './Editors';
import {
  dnsCacheError,
  MAX_TUN_EXCLUDE_CIDRS,
  networkDraft,
  networkPorts,
  PORT_KEYS,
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
              disabled={c.checkingStatus || !canClearDnsCache(running, c.busy)}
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
      icon={section === 'dns' ? 'dns' : 'connections'}
      title={section === 'dns' ? 'DNS 策略与上游' : '本地代理'}
      className={section === 'dns' ? 'dns-card' : ''}
    >
      {c.source ? <NetworkForm c={c} section={section} /> : <Empty>未连接</Empty>}
      {children}
    </Card>
  );
}

// Keep errors inline only while the submitted input is still on screen. An
// older receipt belongs to the operation, not to a new edit or a remounted form.
function useNetworkSaveError(c: Client, action: string) {
  const [error, setError] = useFormError(c.doc);
  const revision = useRef(0);
  useLayoutEffect(() => () => { revision.current++; }, []);
  const clear = () => { revision.current++; setError(''); };
  const begin = () => {
    clear();
    const submitted = revision.current;
    return (e: unknown) => {
      if (revision.current === submitted && c.doc.source === c.source) setError(errorText(e));
      else c.reportOperationError(`上次${action}：${detachedSaveError(e)}`);
    };
  };
  return { error, clear, begin };
}

const customFields = ['servers', 'respect_rules'] as const;

const portLabels = {
  http_port: { title: 'HTTP 端口', hint: '系统代理使用此端口。' },
  socks_port: { title: 'SOCKS5 端口', hint: '' },
  mixed_port: { title: '混合端口', hint: '同时支持 HTTP 和 SOCKS5，留空或填 0 关闭。' },
};

function NetworkForm({ c, section }: { c: Client; section: 'ports' | 'dns' }) {
  const accepted = useMemo(() => networkDraft(c.source!), [c.source]);
  const inactive = section === 'dns' && accepted.dns_mode !== 'custom' ? customFields : undefined;
  const draft = useFormDraft(accepted, c.doc.formDrafts, section, inactive);
  const saving = c.doc.saving || c.busy.has('save');
  const { value, changed } = draft;
  const { error, clear, begin } = useNetworkSaveError(c, section === 'dns' ? '保存 DNS' : '保存网络参数');
  const set: typeof draft.set = (key, next) => { clear(); draft.set(key, next); };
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

  // Another page may have switched to system DNS while this form was away.
  // Only an explicit local mode change may discard custom-only edits on save.
  const hiddenCustom = value.dns_mode !== 'custom' && inactive?.some(key => changed.has(key));
  const portCheck = section === 'ports' ? networkPorts(c.source!.client, value, changed) : null;
  const save = async () => {
    if (hiddenCustom || portCheck?.firstError) return;
    const onError = begin();
    try {
      await draft.save((val, ch) => c.edit((d) => patchNetwork(d, val, ch), onError));
    } catch (e) {
      onError(e);
    }
  };
  const move = (i: number, dir: -1 | 1) => {
    set('servers', moveItem(value.servers, i, dir));
  };

  const lanPending = changed.has('allow_lan') || PORT_KEYS.some(key => changed.has(key));
  const effHttpPort = portCheck?.ports.http_port ?? 7890;
  const effSocksPort = portCheck?.ports.socks_port ?? 7891;
  const effMixedPort = portCheck?.ports.mixed_port ?? 0;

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
          {PORT_KEYS.map(key => {
            const { title, hint } = portLabels[key];
            const message = portCheck?.errors[key];
            const errorId = `port-error-${key}`;
            return (
              <SettingRow key={key} title={title} hint={message
                ? <span className="port-error" role="status" id={errorId}>{message}</span>
                : hint}>
                <input
                  className="inp num set-inp-xs"
                  aria-label={title}
                  aria-invalid={!!message}
                  aria-describedby={message ? errorId : undefined}
                  inputMode="numeric"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={key === 'mixed_port' ? '关闭' : undefined}
                  value={value[key]}
                  onChange={(e) => set(key, e.target.value)}
                />
              </SettingRow>
            );
          })}
          <SettingRow title="启用 IPv6">
            <SettingSwitch
              ariaLabel="启用 IPv6"
              on={value.ipv6}
              locked={!c.connected}
              onToggle={(next) => set('ipv6', next)}
            />
          </SettingRow>
          <SettingRow title="允许局域网连接" hint="同一网络的设备可通过本机 IP 使用代理。">
            <SettingSwitch
              ariaLabel="允许局域网连接"
              on={value.allow_lan}
              locked={!c.connected}
              onToggle={(next) => set('allow_lan', next)}
            />
          </SettingRow>
          {value.allow_lan && !portCheck?.firstError && (
            <div className="set-block lan-entries">
              <div className="set-block-head">
                <span>局域网接入地址</span>
                {(lanLoading || lanPending) && (
                  <span className="muted">
                    {lanLoading && lanPending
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
              <span className="lan-hint">无法连接？请检查 Windows 防火墙的入站规则。</span>
            </div>
          )}
        </>
      )}

      {section === 'dns' && (
        <>
          <SettingRow title="DNS 模式" hint="仅 TUN 接管普通 DNS 请求并返回真实 IP。">
            <Select
              className="inp set-inp-md"
              ariaLabel="DNS 模式"
              value={value.advanced_dns ? '' : value.dns_mode === 'default' || value.dns_mode === 'system' ? 'system' : 'custom'}
              onChange={(v) => {
                set('dns_mode', v as DNSMode);
                if (accepted.advanced_dns) set('advanced_dns', false);
              }}
              options={[
                ...(value.advanced_dns ? [{ value: '', label: '请选择 DNS', disabled: true }] : []),
                { value: 'system', label: '系统 DNS' },
                { value: 'custom', label: '自定义 DNS' },
              ]}
            />
          </SettingRow>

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
                      <IconButton icon="x" label="删除 DNS" danger onClick={() => set('servers', value.servers.filter((_, j) => j !== i))} />
                    </div>
                  ))}
                </div>
              </div>
              <SettingRow title="上游 DNS 遵循分流规则">
                <SettingSwitch
                  ariaLabel="上游 DNS 遵循分流规则"
                  on={value.respect_rules}
                  locked={!c.connected}
                  onToggle={(next) => set('respect_rules', next)}
                />
              </SettingRow>
            </>
          )}

          <SettingRow title="DNS 缓存上限（0–4096 条）">
            <input
              className="inp num set-inp-xs"
              aria-label="DNS 缓存条数"
              type="number"
              min="0"
              max="4096"
              value={value.cache_entries}
              onChange={(e) => set('cache_entries', e.target.value)}
            />
          </SettingRow>
        </>
      )}

      {hiddenCustom && <LocalError text="自定义 DNS 有未保存的更改，请选择自定义 DNS 或取消更改" raw />}
      <LocalError text={dnsCacheError(value) || error} />
      {c.doc.dirty && <LocalError text="配置草稿尚未保存" raw />}

      <div className="set-form-foot">
        <button
          className="btn sm"
          type="button"
          disabled={!changed.size || saving}
          onClick={() => {
            draft.reset();
            clear();
          }}
        >
          取消更改
        </button>
        <button className="btn sm primary" type="submit" disabled={!changed.size || saving || c.doc.dirty || hiddenCustom || !!portCheck?.firstError}>
          <StableText
            current={changed.size && saving ? '保存中…' : section === 'dns' ? '保存 DNS' : '保存网络参数'}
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
      icon="route" title="TUN 排除网段"
      extra={<span className="card-note">下次启用或重载 TUN 时生效</span>}
    >
      {c.source ? <TunExcludeForm c={c} /> : <Empty>未连接</Empty>}
    </Card>
  );
}

function TunExcludeForm({ c }: { c: Client }) {
  const accepted = useMemo(() => ({ text: tunExcludeText(c.source!) }), [c.source]);
  const draft = useFormDraft(accepted, c.doc.formDrafts, 'tun-exclude');
  const saving = c.doc.saving || c.busy.has('save');
  const { value, changed, set } = draft;
  const dirty = changed.size > 0;
  const { error, clear, begin } = useNetworkSaveError(c, '保存排除网段');
  const parsed = useMemo(() => parseTunExcludeCidrs(value.text), [value.text]);
  // Only the fixed local validation message can bypass host error filtering.
  const validation = parsed.error.split('：', 1)[0];

  return (
    <form
      className="set-form bypass-settings"
      onSubmit={async (e) => {
        e.preventDefault();
        if (parsed.error) return;
        const onError = begin();
        try {
          await draft.save((val) => c.edit((d) => patchTunExcludeCidrs(d, val.text), onError));
        } catch (err) {
          onError(err);
        }
      }}
    >
      <div className="set-block">
        <div className="set-block-head">
          <span>填写 IPv4 / IPv6 网段（CIDR），用逗号或换行分隔，不含默认路由</span>
          <span className="muted num">
            {parsed.cidrs.length} / {MAX_TUN_EXCLUDE_CIDRS}
          </span>
        </div>
        <textarea
          className="inp mono"
          aria-label="TUN 排除网段"
          aria-invalid={!!validation}
          spellCheck={false}
          placeholder={'10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16'}
          value={value.text}
          onChange={(e) => {
            set('text', e.target.value);
            clear();
          }}
        />
      </div>

      {validation ? <LocalError text={validation} raw /> : <LocalError text={error} />}
      {c.doc.dirty && <LocalError text="配置草稿尚未保存" raw />}

      <div className="set-form-foot">
        <button
          className="btn sm"
          type="button"
          disabled={!dirty || saving}
          onClick={() => {
            draft.reset();
            clear();
          }}
        >
          取消更改
        </button>
        <button
          className="btn sm primary"
          type="submit"
          disabled={!dirty || saving || c.doc.dirty || !!parsed.error}
        >
          <StableText current={dirty && saving ? '保存中…' : '保存排除网段'} items={['保存排除网段', '保存中…']} />
        </button>
      </div>
    </form>
  );
}

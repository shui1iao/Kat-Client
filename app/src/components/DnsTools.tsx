import { useEffect, useId, useRef, useState } from 'react';
import { Card, Select, SettingSwitch } from './ui';
import { LocalError } from './Editors';
import { tip } from './Tooltip';
import { KTag } from './labels';
import {
  DEFAULT_SKIP_DOMAINS,
  createSkipDomainController,
  parseSkipDomainInput,
  patchSniff,
  sniffInputError,
  sniffTimeoutInput,
  type SkipDomainMode,
  type SniffField,
} from '../client/sniff';
import type { SniffSettings } from '../client/types';
import type { Client } from '../client/useClient';

/** Only expose the options the existing generated inbound already supports. */
export function SniffSettingsCard({ c }: { c: Client }) {
  const cur: SniffSettings = patchSniff(c.source?.client.sniff, {});
  const disabled = !c.source || !c.connected || c.doc.dirty;
  const set = async (patch: Partial<SniffSettings>) =>
    c.edit((d) => {
      d.client.sniff = patchSniff(d.client.sniff, patch);
    }, c.reportOperationError);
  const off = disabled || !cur.enabled;
  const body = (
    <>
      <div className="set-row">
        <div className="set-row-copy">
          <b>启用流量域名嗅探</b>
          <small>从纯 IP 连接的首包握手中提取真实访问域名以匹配域名规则</small>
        </div>
        <SettingSwitch
          ariaLabel="启用域名嗅探"
          on={cur.enabled}
          locked={disabled}
          onToggle={(next) => set({ enabled: next })}
        />
      </div>
      <div className={'sniff-options' + (!cur.enabled ? ' is-off' : '')}>
        <div className="set-row sniff-protocols">
          <div className="set-row-copy">
            <b>支持协议</b>
            <small>内核自动识别以下握手头中的域名</small>
          </div>
          <div aria-label="内核支持的嗅探协议">
            <KTag label="TLS SNI" color="#4C8DFF" />
            <KTag label="HTTP Host" color="#10B981" />
            <KTag label="QUIC SNI" color="#A371F7" />
          </div>
        </div>
        <SniffInput
          field="tcp_ports"
          label="TCP 嗅探端口"
          sub="逗号分隔，可写范围 8000-8100；填 none 不嗅探 TCP"
          placeholder="80,443,8080,8443"
          saved={cur.tcp_ports ?? ''}
          disabled={off}
          save={set}
        />
        <SniffInput
          field="udp_ports"
          label="UDP 嗅探端口（QUIC）"
          sub="逗号分隔，可写范围；填 none 不嗅探 UDP"
          placeholder="443"
          saved={cur.udp_ports ?? ''}
          disabled={off}
          save={set}
        />
        <SniffInput
          field="timeout"
          label="首包等待上限"
          sub="超过此时长未收到协议首包则直接按目标 IP 转发"
          placeholder="300"
          saved={sniffTimeoutInput(cur.timeout)}
          disabled={off}
          save={set}
        />
        <div className="set-row">
          <div className="set-row-copy">
            <b>用嗅探域名覆盖目标地址</b>
            <small>开启后远端节点直接收到域名并由远端解析，避免本地 DNS 污染</small>
          </div>
          <SettingSwitch
            ariaLabel="用嗅探到的域名替换目标地址"
            on={cur.override_destination}
            locked={off}
            onToggle={(next) => set({ override_destination: next })}
          />
        </div>
        <SkipDomainInput
          rawSkip={cur.skip_domain}
          disabled={off || !cur.override_destination}
          save={set}
        />
      </div>
      {c.doc.dirty && <LocalError text="原文有未保存草稿" raw />}
    </>
  );
  return (
    <Card title="域名嗅探" className="sniff-card">
      {body}
    </Card>
  );
}

function SkipDomainInput({
  rawSkip,
  disabled,
  save,
}: {
  rawSkip: string[] | undefined;
  disabled: boolean;
  save: (patch: Partial<SniffSettings>) => Promise<boolean>;
}) {
  const saveRef = useRef(save);
  saveRef.current = save;
  const [, redraw] = useState(0);
  const ctrlRef = useRef<ReturnType<typeof createSkipDomainController> | null>(null);
  if (!ctrlRef.current) {
    ctrlRef.current = createSkipDomainController(
      rawSkip,
      (patch) => saveRef.current(patch),
      () => redraw((n) => n + 1),
    );
  }
  const ctrl = ctrlRef.current;
  const id = useId();
  const descId = id + '-desc';
  const errId = id + '-error';
  useEffect(() => {
    ctrl.syncExternal(rawSkip);
  }, [ctrl, rawSkip]);
  const { mode, value, error } = ctrl.getState();
  const customItems = mode === 'custom' ? (parseSkipDomainInput(value, 'custom') ?? []) : [];
  const subText =
    mode === 'default'
      ? `默认跳过：${DEFAULT_SKIP_DOMAINS.join(', ')}（局域网 IP 始终保留原地址）`
      : customItems.length === 0
        ? '空列表，不跳过任何域名（局域网 IP 仍不替换目标地址）'
        : '逗号分隔，支持 +.后缀；命中的域名与局域网 IP 不替换目标地址';
  return (
    <div className="sniff-row-wrap">
      <div className="set-row">
        <label className="set-row-copy" htmlFor={mode === 'default' ? id : id + '-mode'}>
          <b>跳过目标覆盖</b>
          <small id={descId} {...tip(subText, true)}>{subText}</small>
        </label>
        <div className="row-actions">
          <Select
            id={mode === 'default' ? id : id + '-mode'}
            className="inp set-inp-md"
            ariaLabel="跳过目标覆盖模式"
            ariaDescribedBy={mode === 'default' ? descId : undefined}
            disabled={disabled}
            value={mode}
            onChange={(v) => void ctrl.changeMode(v as SkipDomainMode, disabled)}
            options={[
              { value: 'default', label: '使用默认' },
              { value: 'custom', label: '自定义' },
            ]}
          />
        </div>
      </div>
      {mode === 'custom' && (
        <div className="set-block sniff-custom-block">
          <input
            id={id}
            className="inp mono sniff-skip-full"
            aria-label="跳过目标覆盖"
            placeholder="逗号分隔，支持 +.后缀（留空表示不跳过任何域名）"
            disabled={disabled}
            value={value}
            aria-invalid={!!error}
            aria-describedby={error ? `${descId} ${errId}` : descId}
            onChange={(e) => ctrl.editInput(e.target.value)}
            onBlur={() => void ctrl.commitBlur(disabled)}
            onKeyDown={(e) =>
              ctrl.keyDown({
                key: e.key,
                isComposing: e.nativeEvent.isComposing,
                keyCode: e.keyCode,
                preventDefault: () => e.preventDefault(),
                blur: () => e.currentTarget.blur(),
              })
            }
          />
        </div>
      )}
      {error && (
        <p id={errId} className="field-error" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

function SniffInput({
  field,
  label,
  sub,
  placeholder,
  saved,
  disabled,
  save,
}: {
  field: SniffField;
  label: string;
  sub?: string;
  placeholder: string;
  saved: string;
  disabled: boolean;
  save: (patch: Partial<SniffSettings>) => Promise<boolean>;
}) {
  const [value, setValue] = useState(saved);
  const [error, setError] = useState('');
  const id = useId();
  useEffect(() => {
    setValue(saved);
    setError('');
  }, [saved]);
  const commit = async () => {
    if (disabled || value === saved) return;
    const text = value.trim();
    const err = sniffInputError(field, text);
    setError(err);
    if (err) return;
    if (await save({ [field]: text === '' ? undefined : field === 'timeout' ? Number(text) + 'ms' : text })) {
      setValue(text);
    }
  };
  return (
    <div className="sniff-row-wrap">
      <div className="set-row">
        <label className="set-row-copy" htmlFor={id}>
          <b>{label}</b>
          {sub && <small>{sub}</small>}
        </label>
        <div className="sniff-input">
          <input
            id={id}
            className={'inp mono ' + (field === 'timeout' ? 'set-inp-xs num' : 'set-inp-md')}
            aria-label={label}
            disabled={disabled}
            value={value}
            placeholder={placeholder}
            type={field === 'timeout' ? 'number' : 'text'}
            min={field === 'timeout' ? 1 : undefined}
            max={field === 'timeout' ? 2000 : undefined}
            step="any"
            aria-invalid={!!error}
            aria-describedby={error ? id + '-error' : undefined}
            onChange={(e) => {
              setValue(e.target.value);
              setError('');
            }}
            onBlur={() => void commit()}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.nativeEvent.isComposing) {
                e.preventDefault();
                e.currentTarget.blur();
              }
            }}
          />
          {field === 'timeout' && <span className="sniff-unit">ms</span>}
        </div>
      </div>
      {error && (
        <p id={id + '-error'} className="field-error" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

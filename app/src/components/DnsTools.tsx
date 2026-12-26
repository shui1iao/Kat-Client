import { useLayoutEffect, useId, useRef, useState, type ChangeEvent, type KeyboardEvent } from 'react';
import { Card, SettingRow, Select, SettingSwitch } from './ui';
import { LocalError } from './Editors';
import { tip } from './Tooltip';
import { KTag } from './labels';
import {
  DEFAULT_SKIP_DOMAINS,
  shouldBlurOnSniffKeyDown,
  skipDomainError,
  parseSkipDomainInput,
  patchSniff,
  sniffInputError,
  sniffTimeoutInput,
  type SniffField,
  type SkipDomainMode,
} from '../client/sniff';
import type { Client } from '../client/useClient';

/** Only expose the options the existing generated inbound already supports. */
export function SniffSettingsCard({ c }: { c: Client }) {
  const { set, projected } = c.sniffWrites;
  const cur = patchSniff(c.source?.client.sniff, projected());
  const disabled = !c.source || !c.connected || c.doc.dirty || !!c.doc.draftFilename;
  const off = disabled || !cur.enabled;
  const body = (
    <>
      <SettingRow title="启用域名嗅探" hint="从连接首包识别域名，用于匹配分流规则。">
        <SettingSwitch
          ariaLabel="启用域名嗅探"
          on={cur.enabled}
          locked={disabled}
          onToggle={(next) => set('enabled', next)}
        />
      </SettingRow>
      <div className={'sniff-options' + (!cur.enabled ? ' is-off' : '')}>
        <SettingRow title="支持的协议" className="sniff-protocols">
          <div aria-label="内核支持的嗅探协议">
            <KTag label="TLS SNI" color="#4C8DFF" />
            <KTag label="HTTP Host" color="#10B981" />
            <KTag label="QUIC SNI" color="#A371F7" />
          </div>
        </SettingRow>
        <SniffInput
          field="tcp_ports"
          label="TCP 嗅探端口"
          sub="用逗号分隔，如 80,8000-8100。填 none 关闭。"
          placeholder="80,443,8080,8443"
          saved={cur.tcp_ports ?? ''}
          disabled={off}
          save={set}
        />
        <SniffInput
          field="udp_ports"
          label="UDP 嗅探端口（QUIC）"
          sub="用逗号分隔，支持端口范围。填 none 关闭。"
          placeholder="443"
          saved={cur.udp_ports ?? ''}
          disabled={off}
          save={set}
        />
        <SniffInput
          field="timeout"
          label="首包超时"
          sub="超时后按原 IP 转发。"
          placeholder="300"
          saved={sniffTimeoutInput(cur.timeout)}
          disabled={off}
          save={set}
        />
        <SettingRow title="用域名替换目标 IP" hint="将识别出的域名交给远端节点解析。">
          <SettingSwitch
            ariaLabel="用嗅探到的域名替换目标地址"
            on={cur.override_destination}
            locked={off}
            onToggle={(next) => set('override_destination', next)}
          />
        </SettingRow>
        <SkipDomainInput
          rawSkip={cur.skip_domain}
          disabled={off || !cur.override_destination}
          save={set}
        />
      </div>
      {(c.doc.dirty || c.doc.draftFilename) && <LocalError text="配置草稿尚未保存" raw />}
    </>
  );
  return (
    <Card icon="dns" title="域名嗅探" className="sniff-card">
      {body}
    </Card>
  );
}

// Local typing wins over an older acknowledgement, even after editing back
// to the original text. Only an unchanged, successful submission clears it.
function useSniffDraft(saved: string, disabled: boolean, validate: (value: string) => string, submit: (value: string) => Promise<boolean>) {
  const [draft, setDraft] = useState<{ text: string } | null>(null);
  const [error, setError] = useState('');
  const needsBlur = useRef(false);
  const reset = () => {
    needsBlur.current = false;
    setDraft(null);
    setError('');
  };
  const commit = async () => {
    needsBlur.current = false;
    if (disabled || !draft) return;
    const text = draft.text.trim();
    const err = validate(text);
    setError(err);
    if (err) return;
    if (await submit(text)) setDraft(current => current === draft ? null : current);
  };
  // Hash/keyboard navigation can remove a focused input without a blur event.
  const latest = useRef(commit);
  useLayoutEffect(() => { latest.current = commit; });
  useLayoutEffect(() => () => { if (needsBlur.current) void latest.current(); }, []);
  return {
    reset, error, editing: !!draft,
    input: {
      value: draft?.text ?? saved,
      onChange: (e: ChangeEvent<HTMLInputElement>) => {
        needsBlur.current = true;
        setDraft({ text: e.target.value });
        setError('');
      },
      onBlur: () => void commit(),
      onKeyDown: (e: KeyboardEvent<HTMLInputElement>) => {
        if (shouldBlurOnSniffKeyDown(e.nativeEvent)) {
          e.preventDefault();
          e.currentTarget.blur();
        } else if (e.key === 'Escape' && !e.nativeEvent.isComposing) reset();
      },
    },
  };
}

function SkipDomainInput({
  rawSkip,
  disabled,
  save,
}: {
  rawSkip: string[] | undefined;
  disabled: boolean;
  save: Client['sniffWrites']['set'];
}) {
  const { input, error, editing, reset } = useSniffDraft(
    rawSkip?.join(', ') ?? '', disabled,
    text => skipDomainError(parseSkipDomainInput(text)),
    text => save('skip_domain', parseSkipDomainInput(text)),
  );
  const id = useId();
  const descId = id + '-desc';
  const errId = id + '-error';
  const mode: SkipDomainMode = rawSkip === undefined && !editing ? 'default' : 'custom';
  const customItems = mode === 'custom' ? (parseSkipDomainInput(input.value) ?? []) : [];
  const subText =
    mode === 'default'
      ? `默认跳过：${DEFAULT_SKIP_DOMAINS.join(', ')}（局域网 IP 始终保留原地址）`
      : customItems.length === 0
        ? '未设置例外域名。局域网 IP 始终不变。'
        : '用逗号分隔，支持 +.后缀。局域网 IP 始终不变。';
  return (
    <div className="sniff-row-wrap">
      <div className="set-row">
        <div className="set-row-copy">
          <b>域名例外</b>
          <small id={descId} {...tip(subText, true)}>{subText}</small>
        </div>
        <div className="row-actions">
          <Select
            id={mode === 'default' ? id : id + '-mode'}
            className="inp set-inp-md"
            ariaLabel="域名例外设置"
            ariaDescribedBy={mode === 'default' ? descId : undefined}
            disabled={disabled}
            value={mode}
            onChange={v => {
              if (disabled || v === mode) return;
              reset();
              void save('skip_domain', v === 'default' ? undefined : []);
            }}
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
            aria-label="域名例外"
            placeholder="逗号分隔，支持 +.后缀（留空表示不跳过任何域名）"
            disabled={disabled}
            {...input}
            aria-invalid={!!error}
            aria-describedby={error ? `${descId} ${errId}` : descId}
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
  save: Client['sniffWrites']['set'];
}) {
  const id = useId();
  const { input, error } = useSniffDraft(
    saved, disabled,
    text => sniffInputError(field, text),
    text => save(field, text === '' ? undefined : field === 'timeout' ? Number(text) + 'ms' : text),
  );
  return (
    <div className="sniff-row-wrap">
      <div className="set-row">
        <div className="set-row-copy">
          <b>{label}</b>
          {sub && <small>{sub}</small>}
        </div>
        <div className="sniff-input">
          <input
            id={id}
            className={'inp mono ' + (field === 'timeout' ? 'set-inp-xs num' : 'set-inp-md')}
            aria-label={label}
            disabled={disabled}
            {...input}
            placeholder={placeholder}
            type={field === 'timeout' ? 'number' : 'text'}
            min={field === 'timeout' ? 1 : undefined}
            max={field === 'timeout' ? 2000 : undefined}
            step="any"
            aria-invalid={!!error}
            aria-describedby={error ? id + '-error' : undefined}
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

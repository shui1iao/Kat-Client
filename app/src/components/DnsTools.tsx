import { useLayoutEffect, useId, useMemo, useRef, useSyncExternalStore, type ChangeEvent, type KeyboardEvent } from 'react';
import { formDraft } from '../lib/formDraft';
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

type DraftField = SniffField | 'skip_domain';
type Drafts = Partial<Record<DraftField, { text: string; error?: string }>>;
type DraftStore = ReturnType<typeof formDraft<Drafts>>;

/** Only expose the options the existing generated inbound already supports. */
export function SniffSettingsCard({ c }: { c: Client }) {
  const { set, projected } = c.sniffWrites;
  const pending = projected();
  const cur = patchSniff(c.source?.client.sniff, pending);
  const drafts = useMemo(() => formDraft<Drafts>(c.doc.formDrafts, 'sniff'), [c.doc]);
  const fields = useSyncExternalStore(drafts.subscribe, drafts.snapshot);
  // Projected values are not receipts. Typing back to a previous value
  // during an apply must still be able to queue a second write.
  useLayoutEffect(() => {
    if (!c.source || c.source !== c.doc.source || fields !== drafts.snapshot()) return;
    for (const [key, draft] of fields) {
      if (key in pending) continue;
      const accepted = key === 'skip_domain' ? cur.skip_domain?.join(', ')
        : key === 'timeout' ? sniffTimeoutInput(cur.timeout) : cur[key] ?? '';
      if (draft?.text === accepted) drafts.set({}, key, undefined);
    }
  }, [c.doc, c.source, cur, drafts, fields, pending]);
  const disabled = !c.source || !c.connected || c.doc.dirty || !!c.doc.draftFilename;
  const off = disabled || !cur.enabled;
  const lockedDrafts = [...fields.keys()].filter(key =>
    !(key in pending) && (off || (key === 'skip_domain' && !cur.override_destination)));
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
          drafts={drafts}
          save={set}
        />
        <SniffInput
          field="udp_ports"
          label="UDP 嗅探端口（QUIC）"
          sub="用逗号分隔，支持端口范围。填 none 关闭。"
          placeholder="443"
          saved={cur.udp_ports ?? ''}
          disabled={off}
          drafts={drafts}
          save={set}
        />
        <SniffInput
          field="timeout"
          label="首包超时"
          sub="超时后按原 IP 转发。"
          placeholder="300"
          saved={sniffTimeoutInput(cur.timeout)}
          disabled={off}
          drafts={drafts}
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
          defaultPending={'skip_domain' in pending && cur.skip_domain === undefined}
          disabled={off || !cur.override_destination}
          drafts={drafts}
          save={set}
        />
      </div>
      {lockedDrafts.length > 0 && (
        <div className="set-form-foot">
          <button type="button" className="btn sm" onClick={() => {
            for (const key of lockedDrafts) drafts.set({}, key, undefined);
          }}>
            {off ? '取消嗅探更改' : '取消域名例外更改'}
          </button>
        </div>
      )}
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
function useSniffDraft(
  drafts: DraftStore, field: DraftField, saved: string, disabled: boolean,
  validate: (value: string) => string, submit: (value: string) => Promise<boolean>,
) {
  const draft = drafts.snapshot().get(field);
  const needsBlur = useRef(false);
  const reset = () => {
    if (!draft || drafts.snapshot().get(field) !== draft) return;
    needsBlur.current = false;
    drafts.set({}, field, undefined);
  };
  const commit = async () => {
    needsBlur.current = false;
    if (disabled || !draft || drafts.snapshot().get(field) !== draft) return;
    const text = draft.text.trim();
    const err = validate(text);
    if (err) {
      drafts.set({}, field, { text: draft.text, error: err });
      return;
    }
    // sniffWrites already coalesces by field; a form-wide save lock would
    // drop edits queued while another write is in flight.
    if (await submit(text)) reset();
  };
  // Hash/keyboard navigation can remove a focused input without a blur event.
  const latest = useRef(commit);
  useLayoutEffect(() => { latest.current = commit; });
  useLayoutEffect(() => () => { if (needsBlur.current) void latest.current(); }, []);
  return {
    reset, error: draft?.error, editing: !!draft,
    input: {
      value: draft?.text ?? saved,
      onChange: (e: ChangeEvent<HTMLInputElement>) => {
        needsBlur.current = true;
        drafts.set({}, field, { text: e.target.value });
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
  defaultPending,
  drafts,
  disabled,
  save,
}: {
  rawSkip: string[] | undefined;
  defaultPending: boolean;
  disabled: boolean;
  drafts: DraftStore;
  save: Client['sniffWrites']['set'];
}) {
  const { input, error, editing, reset } = useSniffDraft(
    drafts, 'skip_domain', rawSkip?.join(', ') ?? '', disabled,
    text => skipDomainError(parseSkipDomainInput(text)),
    text => save('skip_domain', parseSkipDomainInput(text)),
  );
  // Switching back in this editor restores the previous custom list. A
  // default selection still removes skip_domain from the saved document.
  const lastCustom = useRef<string[]>([]);
  const id = useId();
  const descId = id + '-desc';
  const errId = id + '-error';
  const mode: SkipDomainMode = rawSkip === undefined && (!editing || defaultPending) ? 'default' : 'custom';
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
              if (v === 'default') {
                if (rawSkip) lastCustom.current = rawSkip;
                // Keep an unsaved draft if switching to defaults fails.
                void save('skip_domain', undefined).then(ok => { if (ok) reset(); });
              } else {
                // Re-selecting custom before a default receipt is a new edit.
                const draft = drafts.snapshot().get('skip_domain');
                if (draft) drafts.set({}, 'skip_domain', { ...draft });
                void save('skip_domain', lastCustom.current);
              }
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
      {mode === 'custom' && error && (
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
  drafts,
  disabled,
  save,
}: {
  field: SniffField;
  label: string;
  sub?: string;
  placeholder: string;
  saved: string;
  disabled: boolean;
  drafts: DraftStore;
  save: Client['sniffWrites']['set'];
}) {
  const id = useId();
  const { input, error } = useSniffDraft(
    drafts, field, saved, disabled,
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

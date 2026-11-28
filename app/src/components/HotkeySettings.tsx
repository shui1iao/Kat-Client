import { useMemo, useState } from 'react';
import { useFormDraft } from '../lib/formDraft';
import { Card, Empty, StableText } from './ui';
import { Icon } from './Icon';
import { tip } from './Tooltip';
import { LocalError } from './Editors';
import { formatKeyboardEvent, HOTKEY_ACTIONS, normalizeHotkeys, validateHotkeys } from '../client/hotkeys';
import { errorText } from '../lib/errors';
import type { Hotkeys } from '../client/types';
import type { Client } from '../client/useClient';

export function HotkeySettings({ c }: { c: Client }) {
  const p = c.desktop?.preferences;
  return (
    <Card title="全局快捷键" extra={<span className="card-note">支持 Ctrl / Alt / Shift / Win 组合</span>}>
      {p ? <HotkeyForm c={c} /> : <Empty>未连接</Empty>}
    </Card>
  );
}

function HotkeyForm({ c }: { c: Client }) {
  const accepted = useMemo(() => normalizeHotkeys(c.desktop?.preferences?.hotkeys), [c.desktop]);
  const draft = useFormDraft(accepted);
  const { value, changed, set } = draft;
  const [recording, setRecording] = useState<keyof Hotkeys | null>(null);
  const [error, setError] = useState('');
  const dirty = changed.size > 0;
  const busy = c.busy.has('preferences');
  const validation = useMemo(() => validateHotkeys(value), [value]);
  const hostErrors = c.desktop?.hotkey_errors ?? {};

  return (
    <form
      className="set-form"
      onSubmit={async (e) => {
        e.preventDefault();
        setError('');
        if (!validation.valid) {
          setError(validation.error);
          return;
        }
        try {
          await draft.save(() => c.setPreferences({ hotkeys: validation.normalized }), true);
          setRecording(null);
        } catch (err) {
          setError(errorText(err));
        }
      }}
    >
      {HOTKEY_ACTIONS.map((action) => {
        const val = value[action.key];
        const isRec = recording === action.key;
        const rowError = validation.fieldErrors[action.key] || (changed.has(action.key) ? '' : hostErrors[action.key]) || '';
        return (
          <div className="set-row" key={action.key}>
            <span className="set-row-copy">
              <b>{action.label}</b>
              <small>{action.desc}</small>
              {rowError && <span className="hk-err">{rowError}</span>}
            </span>
            <div className="hk-control">
              <input
                type="text"
                readOnly
                className={'inp mono hk-inp' + (isRec ? ' is-rec' : '') + (rowError ? ' is-err' : '')}
                aria-label={action.label}
                aria-invalid={rowError ? 'true' : undefined}
                placeholder="点击录入"
                value={isRec ? '请按下组合键…' : val}
                disabled={busy}
                onFocus={() => setRecording(action.key)}
                onClick={() => setRecording(action.key)}
                onBlur={() => setRecording((cur) => (cur === action.key ? null : cur))}
                onKeyDown={(e) => {
                  if (e.key === 'Escape') {
                    e.preventDefault();
                    setRecording(null);
                    e.currentTarget.blur();
                    return;
                  }
                  if ((e.key === 'Backspace' || e.key === 'Delete') && !e.ctrlKey && !e.altKey && !e.shiftKey && !e.metaKey) {
                    e.preventDefault();
                    set(action.key, '');
                    setRecording(null);
                    return;
                  }
                  if (e.key === 'Tab') {
                    setRecording(null);
                    return;
                  }
                  e.preventDefault();
                  const formatted = formatKeyboardEvent(e);
                  if (formatted) {
                    set(action.key, formatted);
                    setRecording(null);
                  }
                }}
              />
              <button
                type="button"
                className="ib"
                aria-label={'清除 ' + action.label}
                disabled={!val || busy}
                {...tip('清除快捷键')}
                onClick={() => {
                  set(action.key, '');
                  if (recording === action.key) setRecording(null);
                }}
              >
                <Icon name="x" size={14} />
              </button>
            </div>
          </div>
        );
      })}

      <LocalError text={error} />

      <div className="set-form-foot">
        <button
          className="btn sm"
          type="button"
          disabled={!dirty || busy}
          onClick={() => {
            draft.reset();
            setRecording(null);
            setError('');
          }}
        >
          取消更改
        </button>
        <button className="btn sm primary" type="submit" disabled={!dirty || busy || !validation.valid}>
          <StableText current={dirty && busy ? '保存中…' : '保存快捷键'} items={['保存快捷键', '保存中…']} />
        </button>
      </div>
    </form>
  );
}

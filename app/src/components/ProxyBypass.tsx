import { useMemo, useState } from 'react';
import { useFormDraft } from '../lib/formDraft';
import { Card, SettingRow, Empty, Select } from './ui';
import { LocalError } from './Editors';
import { desktopExtras, validateBypass } from '../client/settings';
import type { Client } from '../client/useClient';

export function ProxyBypass({ c }: { c: Client }) {
  const p = c.desktop?.preferences;
  return (
    <Card icon="direct" title="系统代理例外" extra={<span className="card-note">下次启用系统代理时生效</span>}>
      {p ? <BypassForm c={c} /> : <Empty>未连接</Empty>}
    </Card>
  );
}

function BypassForm({ c }: { c: Client }) {
  const accepted = useMemo(() => {
    const p = desktopExtras(c.desktop!.preferences);
    return { mode: p.proxy_bypass_mode, value: p.proxy_bypass };
  }, [c.desktop]);
  const draft = useFormDraft(accepted, c.doc.formDrafts, 'proxy-bypass');
  const busy = c.busy.has('preferences');
  const { mode, value } = draft.value;
  const dirty = draft.changed.size > 0;
  const [error, setError] = useState('');

  return (
    <form
      className="set-form bypass-settings"
      onSubmit={async (e) => {
        e.preventDefault();
        setError('');
        try {
          await draft.save((v, changed) => {
            // Inherit is a mode-only patch. Never replace the saved custom list
            // with a hidden (possibly invalid) textarea draft.
            if (v.mode === 'inherit') return c.setPreferences({ proxy_bypass_mode: v.mode });
            validateBypass(v.value);
            return c.setPreferences({
              ...(changed.has('mode') ? { proxy_bypass_mode: v.mode } : {}),
              ...(changed.has('value') ? { proxy_bypass: v.value } : {}),
            });
          });
        } catch (err) {
          setError((err as Error).message);
        }
      }}
    >
      <SettingRow title="绕过模式" hint="沿用 Windows 设置时会自动添加 *.local。">
        <Select
          className="inp set-inp-md"
          ariaLabel="绕过模式"
          value={mode}
          disabled={busy}
          onChange={(v) => {
            setError('');
            if (v === 'inherit' && accepted.mode === 'inherit') draft.reset();
            else draft.set('mode', v);
          }}
          options={[
            { value: 'inherit', label: '沿用 Windows 设置' },
            { value: 'custom', label: '自定义绕过列表' },
          ]}
        />
      </SettingRow>

      {mode === 'custom' && (
        <div className="set-block">
          <div className="set-block-head">
            <span>用英文分号分隔，支持通配符 *</span>
          </div>
          <textarea
            className="inp mono"
            aria-label="绕过规则（分号 / 通配符）"
            maxLength={32768}
            spellCheck={false}
            placeholder="localhost;127.*;10.*;192.168.*;*.local;<local>"
            value={value}
            disabled={busy}
            onChange={(e) => {
              setError('');
              draft.set('value', e.target.value);
            }}
          />
        </div>
      )}

      <LocalError text={error} />

      <div className="set-form-foot">
        <button
          className="btn sm"
          type="button"
          disabled={!dirty || busy}
          onClick={() => {
            draft.reset();
            setError('');
          }}
        >
          取消更改
        </button>
        <button className="btn sm primary" type="submit" disabled={!dirty || busy}>
          保存绕过设置
        </button>
      </div>
    </form>
  );
}

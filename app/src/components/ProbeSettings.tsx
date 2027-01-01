import { useMemo, useState } from 'react';
import { useFormDraft } from '../lib/formDraft';
import { Card, SettingRow, Empty, SettingSwitch, StableText, Select } from './ui';
import { errorText } from '../lib/errors';
import { LocalError } from './Editors';
import { probeDraft, patchProbe, PROBE_URLS } from '../client/settings';
import type { Client } from '../client/useClient';

export function ProbeSettings({ c }: { c: Client }) {
  return <Card icon="bolt" title="节点切换与测速">{c.source ? <ProbeForm c={c} /> : <Empty>未连接</Empty>}</Card>;
}

function ProbeForm({ c }: { c: Client }) {
  const accepted = useMemo(() => probeDraft(c.source!), [c.source]);
  const draft = useFormDraft(accepted, c.doc.formDrafts, 'probe');
  const saving = c.doc.saving || c.busy.has('save');
  const { value, changed, set } = draft;
  const detected = Object.entries(PROBE_URLS).find(([, url]) => url === value.probe_url)?.[0] ?? 'custom';
  const [error, setError] = useState('');
  const [custom, setCustom] = useState(false);
  const preset = custom ? 'custom' : detected;

  return (
    <form
      className="set-form probe-settings"
      onSubmit={(e) => {
        e.preventDefault();
        setError('');
        void draft
          .save((val, ch) => c.edit((d) => patchProbe(d, val, ch), (err) => setError(errorText(err))))
          .catch((err) => setError(errorText(err)));
      }}
    >
      <SettingRow title="手动切换时断开旧连接" hint="切换节点、全局策略组或在规则与全局之间切换时，只断开受影响的旧连接。" className="close-on-switch">
        <SettingSwitch
          ariaLabel="手动切换时断开旧连接"
          on={value.close_on_switch}
          onToggle={(next) => set('close_on_switch', next)}
        />
      </SettingRow>

      <SettingRow title="统一延迟" hint="计入代理握手和 HTTP 往返时间。">
        <SettingSwitch
          ariaLabel="统一延迟"
          on={value.unified_delay}
          onToggle={(next) => set('unified_delay', next)}
        />
      </SettingRow>

      <SettingRow title="测速预设">
        <Select
          className="inp set-inp-md"
          ariaLabel="测速预设"
          value={preset}
          onChange={(v) => {
            setCustom(v === 'custom');
            if (v !== 'custom') set('probe_url', PROBE_URLS[v as keyof typeof PROBE_URLS]);
          }}
          options={[
            { value: 'gstatic', label: 'Gstatic HTTPS (204)' },
            { value: 'cloudflare', label: 'Cloudflare HTTPS (204)' },
            { value: 'custom', label: '自定义地址' },
          ]}
        />
      </SettingRow>

      <SettingRow title="测速地址">
        <input
          className="inp mono set-inp-lg"
          aria-label="手动测速 URL"
          placeholder={PROBE_URLS.gstatic}
          value={value.probe_url}
          onChange={(e) => {
            set('probe_url', e.target.value);
            setCustom(true);
          }}
          spellCheck={false}
        />
      </SettingRow>

      <SettingRow title="测速超时（单节点 / 含前置链）" hint="例如 5s 或 800ms。">
        <div className="row-actions">
          <input
            className="inp mono set-inp-xs"
            aria-label="单节点超时（s / ms）"
            placeholder="5s"
            value={value.probe_timeout}
            onChange={(e) => set('probe_timeout', e.target.value)}
          />
          <span className="muted">/</span>
          <input
            className="inp mono set-inp-xs"
            aria-label="单节点整轮时限（含依赖）"
            placeholder="10s"
            value={value.probe_round_timeout}
            onChange={(e) => set('probe_round_timeout', e.target.value)}
          />
        </div>
      </SettingRow>

      <SettingRow title="并发测速节点数（1–100）">
        <input
          className="inp num set-inp-xs"
          aria-label="手动测速并发"
          type="number"
          min="1"
          max="100"
          placeholder="100"
          value={value.probe_concurrency}
          onChange={(e) => set('probe_concurrency', e.target.value)}
        />
      </SettingRow>

      <LocalError text={error} />
      {c.doc.dirty && <LocalError text="配置草稿尚未保存" raw />}

      <div className="set-form-foot">
        <button
          type="button"
          className="btn sm"
          disabled={!changed.size || saving}
          onClick={() => {
            draft.reset();
            setCustom(false);
            setError('');
          }}
        >
          取消更改
        </button>
        <button className="btn sm primary" type="submit" disabled={!changed.size || saving || c.doc.dirty}>
          <StableText current={changed.size && saving ? '保存中…' : '保存测速设置'} items={['保存测速设置', '保存中…']} />
        </button>
      </div>
    </form>
  );
}

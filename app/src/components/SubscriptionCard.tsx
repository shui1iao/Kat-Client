import { metric } from './metric';
import { useState } from 'react';
import { tip } from './Tooltip';
import { Icon } from './Icon';
import { KState } from './labels';
import { Modal } from './Editors';
import { intervalLabel, routeLabel, subscriptionUsage } from '../client/subscription';
import { dateStr, shortDateTimeStr, showBytes } from '../client/display';
import { subscriptionFailureText, subscriptionFailureShort } from '../lib/errors';
import type { Client } from '../client/useClient';
import type { FullSubscription } from '../client/types';

function usageValue(bytes: number) {
  return metric(showBytes(bytes).replace(/(\.\d*[1-9])0+(?= )|\.0+(?= )/g, '$1'));
}

export function SubscriptionCard({
  c,
  s,
  view,
  edit,
  update,
}: {
  c: Client;
  s: FullSubscription;
  view?: () => void;
  edit: () => void;
  update: () => void;
}) {
  const [invalid, setInvalid] = useState(false);
  const usage = subscriptionUsage(s);
  const busy = c.busy.has('subscription:' + s.id);
  const editable = c.connected && !c.doc.saving;
  const result = c.subscriptionResults[s.id];
  const notice = c.subscriptionNotices[s.id];
  const needsConfirm = !!c.subscriptionReviews[s.id];
  const failure = needsConfirm ? undefined : notice ?? (result && !result.success ? subscriptionFailureText(result) : undefined);
  const updated = s.updated ? shortDateTimeStr(s.updated * 1000) : '—';
  const active = s.active !== false;
  const invalids = s.overlay?.invalid ?? [];

  return (
    <section className="card sub-card subscription-card" data-subscription={s.id}>
      <header className="sub-head">
        <h3 {...tip(s.name, true)}>{s.name}</h3>
        {active && <KState tone="ok" label="使用中" />}
        <div className="sub-actions">
          {!active && (
            <button
              type="button"
              className="btn sm"
              disabled={!editable || busy}
              onClick={() => void c.selectSubscription(s.id)}
            >
              启用
            </button>
          )}
          {view && (
            <button
              type="button"
              className="ib"
              {...tip('查看订阅文件')}
              aria-label="查看订阅文件"
              disabled={!c.connected}
              onClick={view}
            >
              <Icon name="doc" size={14} />
            </button>
          )}
          <button
            type="button"
            className={'ib' + (busy ? ' spin' : '')}
            {...tip('更新订阅')}
            aria-label="更新订阅"
            disabled={!editable || busy}
            onClick={update}
          >
            <Icon name="refresh" size={14} />
          </button>
          <button
            type="button"
            className="ib"
            {...tip('编辑订阅')}
            aria-label="编辑订阅"
            disabled={!editable || busy}
            onClick={edit}
          >
            <Icon name="edit" size={14} />
          </button>
        </div>
      </header>
      <div className="sub-counts num">
        <span className="sub-node-count"><b>{s.counts?.outbounds ?? s.snapshot.outbounds?.length ?? 0}</b> 个节点</span>
        <span>{s.counts?.groups ?? s.snapshot.groups?.length ?? 0} 组 · {s.counts?.rules ?? s.snapshot.rules?.length ?? 0} 规则</span>
      </div>

      {usage ? (
        <div className="sub-usage">
          {usage.percent !== undefined && (
            <div
              className="sub-usage-track"
              role="progressbar"
              aria-label="订阅流量用量"
              aria-valuenow={Math.min(100, Math.round(usage.percent))}
              aria-valuemin={0}
              aria-valuemax={100}
            >
              <i
                className={usage.tone === 'bad' ? 'usage-bad' : usage.tone === 'warn' ? 'usage-warn' : 'usage-normal'}
                style={{ width: Math.min(100, usage.percent) + '%' }}
              />
            </div>
          )}
          <div
            className="sub-usage-summary num"
            {...tip(
              `已用 ${showBytes(usage.used)}${usage.total ? ' / ' + showBytes(usage.total) : ''}${
                s.userinfo?.expire ? ' · 到期 ' + dateStr(s.userinfo.expire * 1000) : ''
              }`,
              true,
            )}
          >
            <span>
              已用 {usageValue(usage.used)}
              {usage.total ? <> / {usageValue(usage.total)}</> : ''}
            </span>
            {s.userinfo?.expire && (
              <span
                className={
                  usage.expired ? 'sub-expiry bad' : usage.days !== undefined && usage.days <= 7 ? 'sub-expiry warn' : 'sub-expiry'
                }
              >
                {usage.expired ? '已过期' : `剩 ${usage.days} 天`}
              </span>
            )}
          </div>
        </div>
      ) : (
        <div className="sub-usage">
          <div className="sub-usage-summary">
            <span>{s.url ? (s.auto_update === false ? '手动同步' : intervalLabel(s.interval)) : '本地导入快照'}</span>
            <span>{routeLabel(s.last_route)}</span>
          </div>
        </div>
      )}

      <footer className="sub-card-footer">
        <div
          className="sub-status"
          {...tip(failure ?? `${routeLabel(s.last_route)}${!usage ? ' · 未提供流量/到期信息' : ''}`)}
        >
          {failure ? (
            <button
              type="button"
              className="sub-failure"
              onClick={() => c.showSubscriptionFailure(notice ? failure : result && !result.success ? result : failure)}
            >
              {failure.startsWith('配置已提交') ? '已提交，请检查网络' : failure.startsWith('配置提交后') ? '正在核对配置' : `更新失败：${subscriptionFailureShort(failure)}`}
            </button>
          ) : (
            <span className="sub-updated num">
              <Icon name="clock" size={12} />
              更新于 {updated}
              {usage ? ` · ${s.url ? (s.auto_update === false ? '手动' : intervalLabel(s.interval)) : '本地'}` : ''}
            </span>
          )}
        </div>
        {needsConfirm ? (
          <button type="button" className="sub-invalid" onClick={edit}>
            待确认
          </button>
        ) : invalids.length > 0 ? (
          <button type="button" className="sub-invalid" onClick={() => setInvalid(true)}>
            {invalids.length} 条覆盖失效
          </button>
        ) : null}
      </footer>

      {invalid && (
        <Modal className="overlay-list-modal" title="失效的本地修改" close={() => setInvalid(false)}>
          <p className="sub-help">订阅已移除相关内容，更新时会跳过这些修改。</p>
          <ul className="sub-invalid-list">
            {invalids.map((entry) => (
              <li key={entry}>
                <span>{entry}</span>
                <button
                  type="button"
                  className="btn sm"
                  disabled={busy}
                  onClick={() =>
                    void c.selectSubscription(s.id, { remove_invalid: entry, edit_only: true }).then((ok) => {
                      if (ok) setInvalid(false);
                    })
                  }
                >
                  删除
                </button>
              </li>
            ))}
          </ul>
        </Modal>
      )}
    </section>
  );
}

import { useCallback, useEffect, useRef, useState } from 'react';
import { Card, StableText } from './ui';
import { KState } from './labels';
import { Icon } from './Icon';
import { tip } from './Tooltip';
import { LocalError } from './Editors';
import { core } from '../client/ipc';
import { normalizeResources } from '../client/normalize';
import { shortDateTimeStr, showBytes } from '../client/display';
import { errorText, resourceRefreshError, resourceStateReason } from '../lib/errors';
import type { Client } from '../client/useClient';
import type { DocumentReply, ResourceItem } from '../client/types';

const DB_META: Record<'geoip' | 'asn', { title: string; file: string; desc: string }> = {
  geoip: {
    title: 'GeoIP 国家数据库',
    file: 'country.mmdb',
    desc: '用于 GEOIP / SRC-GEOIP 国家地区分流规则，所有订阅共用同一份',
  },
  asn: {
    title: 'ASN 数据库',
    file: 'asn.mmdb',
    desc: '用于 IP-ASN / SRC-IP-ASN 运营商分流规则，所有订阅共用同一份',
  },
};

export function RoutingDatabases({ c }: { c: Client }) {
  const [items, setItems] = useState<ResourceItem[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [busyKind, setBusyKind] = useState<string | null>(null);
  const [error, setError] = useState('');
  const gen = useRef(0);

  const load = useCallback(() => {
    const epoch = ++gen.current;
    if (!c.hasHost || !c.connected) {
      setItems(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    void core<unknown>('resources.list')
      .then(normalizeResources)
      .then((r) => {
        if (gen.current !== epoch) return;
        setItems(r.items.filter((x) => x.kind === 'geoip' || x.kind === 'asn'));
      })
      .catch((e) => {
        if (gen.current === epoch) setError(errorText(e));
      })
      .finally(() => {
        if (gen.current === epoch) setLoading(false);
      });
  }, [c.hasHost, c.connected]);

  useEffect(() => {
    load();
  }, [load, c.doc.revision, c.status?.runtime.state]);

  const byKind = new Map((items ?? []).map((x) => [x.kind, x]));
  const rows: ('geoip' | 'asn')[] = ['geoip', 'asn'];

  const refresh = async (kinds: ('geoip' | 'asn')[]) => {
    if (!c.hasHost || !c.connected || busyKind) return;
    setError('');
    setBusyKind(kinds.length > 1 ? 'all' : kinds[0]);
    const errors: string[] = [];
    const revision = c.doc.revision;
    try {
      for (const kind of kinds) {
        try {
          await core('resources.refresh', { kind, name: kind });
        } catch (e) {
          errors.push(`${DB_META[kind].title}：${resourceRefreshError(e)}`);
        }
      }
      c.doc.markUncertain(revision);
      try {
        const reply = await core<DocumentReply>('document.get');
        if (!c.doc.reconcileAccepted(reply)) throw new Error('CORE_MUTATION_UNCERTAIN');
      } catch (e) {
        errors.push(resourceRefreshError(e));
      }
      await load();
      if (errors.length) setError(errors.join('；'));
    } finally {
      setBusyKind(null);
    }
  };

  return (
    <Card
      title="路由数据库"
      className="routing-db-card"
      extra={
        <button
          type="button"
          className={'btn sm' + (busyKind === 'all' ? ' spin' : '')}
          disabled={!c.hasHost || !c.connected || busyKind !== null || loading}
          onClick={() => void refresh(rows)}
        >
          <Icon name="refresh" size={13} />
          <StableText current={busyKind === 'all' ? '更新中…' : '全部更新'} items={['全部更新', '更新中…']} />
        </button>
      }
    >
      <p className="sub-help">全局共享数据库，所有订阅自动共用同一份，切换或删除订阅不会移除。</p>
      <LocalError text={error} />
      <div className="db-list">
        {rows.map((kind) => {
          const meta = DB_META[kind];
          const item = byKind.get(kind);
          const state = item?.state ?? 'missing';
          const isBusy = busyKind === kind || busyKind === 'all';
          const tone = state === 'ok' ? 'ok' : state === 'pending' ? 'warn' : state === 'missing' ? 'muted' : 'bad';
          const label = state === 'ok' ? '已就绪' : state === 'pending' ? '加载中' : state === 'missing' ? '未下载' : '异常';
          const reason = state === 'error' ? resourceStateReason(item?.code) : '';
          return (
            <div className="db-row" key={kind} data-db={kind}>
              <div className="db-info">
                <div className="db-title-line">
                  <b>{meta.title}</b>
                  <span className="db-file num">{meta.file}</span>
                  <KState tone={tone} label={label} title={item?.code} />
                </div>
                <p className="db-desc">{reason ? `${meta.desc}（${reason}）` : meta.desc}</p>
                <div className="db-meta num">
                  <span>大小：{item?.size_bytes ? showBytes(item.size_bytes) : '—'}</span>
                  <span>更新于：{item?.updated_at ? shortDateTimeStr(item.updated_at) : '—'}</span>
                </div>
              </div>
              <button
                type="button"
                className={'btn sm' + (isBusy ? ' spin' : '')}
                {...tip(state === 'ok' ? `更新 ${meta.title}` : `下载 ${meta.title}`)}
                disabled={!c.hasHost || !c.connected || busyKind !== null}
                onClick={() => void refresh([kind])}
              >
                <Icon name={state === 'ok' ? 'refresh' : 'download'} size={13} />
                <StableText
                  current={isBusy ? '处理中…' : state === 'ok' ? '更新' : '下载'}
                  items={['下载', '更新', '处理中…']}
                />
              </button>
            </div>
          );
        })}
      </div>
    </Card>
  );
}

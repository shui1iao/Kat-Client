import { useEffect, useState } from 'react';
import { tip } from './Tooltip';
import type { Client } from '../client/useClient';

/**
 * Shown on every page while the core cannot be reached (IPC failure, invalid
 * status reply). A core that is merely stopped, starting, or restarting never
 * shows this banner.
 */
export function CoreFaultBanner({ c }: { c: Client }) {
  const [startupGrace, setStartupGrace] = useState(true);
  useEffect(() => {
    const t = window.setTimeout(() => setStartupGrace(false), 3500);
    return () => window.clearTimeout(t);
  }, []);

  const starting =
    c.kernelRestarting ||
    c.appRestarting ||
    c.busy.has('core') ||
    c.status?.runtime.state === 'starting';

  if (startupGrace || starting || !(c.coreUnreachable || c.networkStale || c.rateStale)) return null;
  const title = c.coreUnreachable ? 'Kat 内核未响应' : c.networkStale ? '网络状态已过期' : '速率数据已过期';
  const reason = c.coreUnreachable ? c.statusError || c.error || '内核没有响应状态请求'
    : c.networkStale ? '正在重新读取系统代理和 TUN 状态' : '正在等待内核返回新的速率样本';
  const retrying = c.busy.has('connect');
  return (
    <div className="core-fault" role="alert">
      <span className="core-fault-dot" aria-hidden="true" />
      <div className="core-fault-text">
        <b>{title}</b>
        <span className="core-fault-reason" {...tip(reason, true)}>{reason}</span>
      </div>
      {c.coreUnreachable && (
        <button type="button" className="btn sm" disabled={retrying} onClick={() => void c.connect()}>
          {retrying ? '连接中…' : '重新连接'}
        </button>
      )}
    </div>
  );
}

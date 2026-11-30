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
    c.busy.has('connect') ||
    c.status?.runtime.state === 'starting';

  if (startupGrace || starting || !c.coreUnreachable) return null;
  const reason = c.statusError || c.error || '内核没有响应状态请求';
  const retrying = c.busy.has('connect');
  return (
    <div className="core-fault" role="alert">
      <span className="core-fault-dot" aria-hidden="true" />
      <div className="core-fault-text">
        <b>无法连接 Kat 内核</b>
        <span className="core-fault-reason" {...tip(reason, true)}>{reason}</span>
      </div>
      <button type="button" className="btn sm" disabled={retrying} onClick={() => void c.connect()}>
        {retrying ? '连接中…' : '重新连接'}
      </button>
    </div>
  );
}

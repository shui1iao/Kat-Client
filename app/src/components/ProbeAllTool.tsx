import type { Client } from '../client/useClient';
import { BarTool } from './PageBar';
import { StableText } from './ui';

/** Measures every node; the same button on the policies and the nodes page. */
export function ProbeAllTool({ c }: { c: Client }) {
  const p = c.probeAllProgress;
  return (
    <BarTool
      icon={p ? 'refresh' : 'bolt'}
      spin={!!p}
      label={p ? `测速中 ${p.done}/${p.total}` : '全部测速'}
      text={<StableText current={p ? `${p.done}/${p.total}` : '全部测速'} items={['全部测速', '999/999']} />}
      disabled={c.probeLocked || [...c.busy].some((k) => k.startsWith('probe.node:') || k.startsWith('probe.group:'))}
      onClick={() => void c.probeAll()}
    />
  );
}

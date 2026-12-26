import type {CoreStatus, MemberStatus, ProbeResult} from './types';

type PolicyProbe = Pick<MemberStatus, 'probe_ms' | 'probe_at' | 'probe_error'>;
const measured = (p?: PolicyProbe): p is PolicyProbe => !!p && (p.probe_ms != null || !!p.probe_error);

// The group-name sample describes an earlier route. Follow the acknowledged
// choice at each level, requiring a current membership edge even at the leaf.
function leafMember(status: CoreStatus | null | undefined, owner: string, member: string, seen = new Set<string>()): MemberStatus | undefined {
  const groups = status?.groups ?? [];
  while (!seen.has(owner)) {
    seen.add(owner);
    const scoped = groups.find(g => g.name === owner)?.members?.find(m => m.name === member);
    if (!scoped) return;
    const nested = groups.find(g => g.name === member);
    if (!nested) {
      // A missing child group is not a terminal, even if an old route has a reading.
      if (['select', 'smart', 'url-test', 'fallback', 'load-balance'].includes(scoped.protocol ?? '')) return;
      return scoped;
    }
    if (!nested.current) return;
    owner = member;
    member = nested.current;
  }
}

// Group headers, sorting and tray badges must never take a newer measurement
// from another target URL or expected status. The core already matches these.
export function scopedMemberProbe(status: CoreStatus | null | undefined, owner: string, member: string): PolicyProbe | undefined {
  const scoped = leafMember(status, owner, member);
  return measured(scoped) ? scoped : undefined;
}

// Independent latest leaf reading, for the explicitly labelled node value only.
export function policyMemberProbe(status: CoreStatus | null | undefined, owner: string, member: string, seen = new Set<string>()): PolicyProbe | undefined {
  const scoped = leafMember(status, owner, member, new Set(seen));
  if (!scoped) return;
  const node = status?.nodes?.find(n => n.name === scoped.name);
  if (!measured(scoped)) return measured(node) ? node : undefined;
  if (measured(node) && (Date.parse(node.probe_at ?? '') || 0) > (Date.parse(scoped.probe_at ?? '') || 0)) return node;
  return scoped;
}

// Transport and admission failures say nothing about target health. Keep the
// reply separate from status: it can cover the old reading but never replace it.
export function probeInterruption(result: ProbeResult): string | undefined {
  if (result.error_code === 'PROBE_CANCELED') return '本次已取消';
  if (result.error_stage === 'queue' || result.error_code === 'PROBE_QUEUE_TIMEOUT') return '本次排队超时';
  if (result.error_stage === 'dependency' || result.error_code === 'PROBE_DEPENDENCY_UNREADY') return '依赖未就绪';
  if (result.probe_ms == null && !result.error_code && !result.error) return '本次无读数';
}

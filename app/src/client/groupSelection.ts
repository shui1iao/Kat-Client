import { durationMS } from './settings';
import type { Group, GroupStatus } from './types';
// A site's choices are not the group-level default. Most-used is real runtime
// usage; probe labels always remain policyMemberProbe data in the view.
export function smartHeaderMember(runtime: GroupStatus | undefined, cfg?: Group): string | null | undefined {
  const site = cfg
    ? cfg.type === 'smart' && (runtime?.selection_mode ?? cfg.smart?.scope ?? 'site') === 'site'
    : runtime?.selection_mode === 'site';
  const valid = (name?: string | null) => name && runtime?.members?.some(m => m.name === name) ? name : null;
  if (!runtime) return undefined;
  if (site && !runtime.fixed && !cfg?.fixed) {
    return valid(runtime.most_used_member) ?? valid(runtime.default_member) ?? valid(runtime.current);
  }
  return valid(runtime.current);
}

/** Selections are queued. Toggle the pin shown to the user, which may be
 * one write ahead of the accepted group, without changing the runtime route. */
export function pinChoice(member: string, fixed: string | undefined, pending?: { member: string; unpin: boolean }) {
  const unpin = pending ? !pending.unpin && pending.member === member : fixed === member;
  // The queue needs the identity of the pin being removed, even if it isn't accepted yet.
  return { member, unpin };
}

export function durationNumber(v:string|number|undefined,unit:'ms'|'s'):number|''{
 if(v===undefined)return '';if(typeof v==='number')return unit==='ms'?v:v/1000;
 const ms=v==='0'?0:durationMS(v);if(!Number.isFinite(ms))return '';
 return unit==='ms'?ms:ms/1000;
}


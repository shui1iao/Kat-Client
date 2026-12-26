import { groupTypeLabel } from './groupDisplay';
import type { CoreStatus, Group, GroupStatus, MemberStatus } from './types';

// The original lookups used find(), including for malformed duplicate names.
// A member belongs to its owner; the same node can have different readings.
function firstByName<T extends { name: string }>(items?: readonly T[]) {
  const byName = new Map<string, T>();
  if (Array.isArray(items)) {
    for (const item of items) if (!byName.has(item.name)) byName.set(item.name, item);
  }
  return byName;
}

export class PolicyIndex {
  readonly groups = new Map<string, { runtime: GroupStatus; members: Map<string, MemberStatus> }>();
  readonly nodes: Map<string, CoreStatus['nodes'][number]>;

  constructor(groups?: GroupStatus[], nodes?: CoreStatus['nodes']) {
    this.nodes = firstByName(nodes);
    if (!Array.isArray(groups)) return;
    for (const runtime of groups) {
      if (!this.groups.has(runtime.name)) {
        this.groups.set(runtime.name, { runtime, members: firstByName(runtime.members) });
      }
    }
  }
}

// An empty group may itself match. Only a member-only search narrows the rows.
export function matchingMembers(g: Group, names: string[], needle: string, label: (name: string) => string) {
  const matches = (name: string) => name.toLowerCase().includes(needle) || label(name).toLowerCase().includes(needle);
  if (!needle || matches(g.name) || g.type.toLowerCase().includes(needle) || groupTypeLabel(g.type).toLowerCase().includes(needle)) return names;
  const hits = names.filter(matches);
  return hits.length ? hits : null;
}

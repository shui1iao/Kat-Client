import { dynamic, pinnable, weighted } from './operations';
import type { DocumentSource, FullSubscription, Group, SourceObject } from './types';

/** One changed field of a subscription group. Nested settings use a dotted key. */
export interface FieldChange {
  key: string;
  before: unknown;
  after: unknown;
  /** Members only. */
  added?: string[];
  removed?: string[];
}
interface GroupChange {
  name: string;
  current: Group;
  original: Group;
  fields: FieldChange[];
}
type RuleState = 'added' | 'edited' | 'moved' | 'disabled' | 'deleted';
export interface RuleChange {
  /** Position in the overlay; the core addresses it by this number. */
  index: number;
  state: RuleState;
  rule: SourceObject;
  original?: SourceObject;
}
export interface LocalChanges {
  owner?: FullSubscription;
  groups: GroupChange[];
  rules: RuleChange[];
  final?: { before: string; after: string };
}

const NESTED = ['probe', 'damping', 'smart'];
const same = (a: unknown, b: unknown) => JSON.stringify(sorted(a)) === JSON.stringify(sorted(b));
const sorted = (v: unknown): unknown =>
  Array.isArray(v) ? v.map(sorted)
    : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, x]) => [k, sorted(x)]))
      : v ?? null;
export const object = (v: unknown): SourceObject => (v && typeof v === 'object' && !Array.isArray(v) ? (v as SourceObject) : {});
const list = (v: unknown): string[] => (Array.isArray(v) ? v : []);

function groupFields(patch: SourceObject, current: Group, original: Group): FieldChange[] {
  const out: FieldChange[] = [];
  for (const key of Object.keys(patch)) {
    if (key.startsWith('members')) {
      if (out.some((f) => f.key === 'members')) continue;
      const [before, after] = [list(original.members), list(current.members)];
      if (same(before, after)) continue;
      const [had, has] = [new Set(before), new Set(after)];
      out.push({ key: 'members', before, after, added: after.filter((n) => !had.has(n)), removed: before.filter((n) => !has.has(n)) });
    } else if (NESTED.includes(key)) {
      const [before, after] = [object(original[key]), object(current[key])];
      for (const field of new Set([...Object.keys(before), ...Object.keys(after)])) {
        if (!same(before[field], after[field])) out.push({ key: `${key}.${field}`, before: before[field], after: after[field] });
      }
    } else if (!same(original[key], current[key])) out.push({ key, before: original[key], after: current[key] });
  }
  return out;
}

/** What this computer changed on top of the subscription in use. The subscription itself is never rewritten. */
export function localChanges(source: DocumentSource | null): LocalChanges {
  if (!source) return { groups: [], rules: [] };
  let found = cache.get(source);
  if (!found) cache.set(source, (found = compare(source)));
  return found;
}
const cache = new WeakMap<DocumentSource, LocalChanges>();

function compare(source: DocumentSource): LocalChanges {
  const owner = source.subscriptions?.find((s) => s.active !== false);
  if (!owner) return { groups: [], rules: [] };
  // The core keeps these but does not apply them; they have a list of their own.
  const invalid = new Set(owner.overlay?.invalid);
  const groups = Object.entries(owner.overlay?.groups ?? {}).flatMap(([name, patch]) => {
    const current = source.kernel.groups?.find((g) => g.name === name);
    const original = list(owner.snapshot.groups).map(object).find((g) => g.name === name) as Group | undefined;
    if (!current || !original || invalid.has('group:' + name)) return [];
    const fields = groupFields(object(patch), current, original);
    return fields.length ? [{ name, current, original, fields }] : [];
  });
  const rules = (owner.overlay?.rules ?? []).flatMap((p, index): RuleChange[] => {
    if (invalid.has('rule:' + index)) return [];
    const original = p.original ? object(p.original) : undefined;
    const rule = object(p.value ?? p.original);
    const state = p.deleted ? 'deleted' : p.disabled ? 'disabled' : !original ? 'added' : same(rule, original) ? 'moved' : 'edited';
    // Switched off and on again, it is where and what it was.
    if (state === 'moved' && same(original, list(owner.snapshot.rules)[p.position])) return [];
    return [{ index, state, rule, original }];
  });
  const before = owner.snapshot.final as string | undefined;
  const after = owner.overlay?.final;
  return { owner, groups, rules, final: before && after && before !== after && !invalid.has('final') ? { before, after } : undefined };
}

/** The group with one field as the subscription has it. */
export function restoreField(group: Group, original: Group, key: string): Group {
  const next = structuredClone(group);
  const [head, field] = key.split('.');
  const put = (target: SourceObject, name: string, value: unknown) => {
    if (value === undefined) delete target[name];
    else target[name] = structuredClone(value);
  };
  if (!field) put(next, head, original[head]);
  else {
    const nested = { ...object(next[head]) };
    put(nested, field, object(original[head])[field]);
    put(next, head, Object.keys(nested).length || original[head] ? nested : undefined);
  }
  return fit(next);
}

/** The whole group as the subscription has it. The chosen node, the pin and the weights are the user's, not a change to it. */
export function restoreGroup({ current, original }: Pick<GroupChange, 'current' | 'original'>): Group {
  const next = structuredClone(original);
  for (const key of ['selected', 'fixed', 'priority'] as const) {
    if (current[key] === undefined) delete next[key];
    else (next as SourceObject)[key] = structuredClone(current[key]);
  }
  return fit(next);
}

/** Drops what refers to members that are gone. A dynamic group also takes members that are not written down. */
function fit(group: Group): Group {
  if (!weighted(group.type)) delete group.priority;
  if (!pinnable(group.type)) delete group.fixed;
  if (dynamic(group)) return group;
  const members = new Set(list(group.members));
  if (group.selected && !members.has(group.selected)) delete group.selected;
  if (group.fixed && !members.has(group.fixed)) delete group.fixed;
  if (group.priority) {
    const kept = Object.entries(group.priority).filter(([n]) => members.has(n));
    if (kept.length) group.priority = Object.fromEntries(kept);
    else delete group.priority;
  }
  return group;
}

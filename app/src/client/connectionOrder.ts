import type { captureCloseTargets } from './normalize';

type Identity = { id: number; member_ids?: number[] };
export interface DisplayOrder {
  instance?: string;
  scope: string;
  rows: readonly Identity[];
  groups: string[];
}

/** A member can identify a successor only if both sides have a single
 * counterpart. These IDs are display slots, never targets for a close. */
export function retainedOrder(previous: DisplayOrder | null, instance: string | undefined, scope: string,
  rows: readonly Identity[], selected: number | null, moved?: Map<number, number>) {
  if (!previous || previous.instance !== instance || previous.scope !== scope) return { selected };
  const groups = previous.groups;
  if (!instance) return { ids: previous.rows.map(row => row.id), groups, selected };

  const owner = new Map<number, number>();
  const successor = new Map<number, number | null>();
  for (const row of previous.rows) {
    if (!row.member_ids?.length) successor.set(row.id, row.id); // Legacy: exact key only.
    for (const member of row.member_ids ?? []) {
      const other = owner.get(member);
      if (other !== undefined && other !== row.id) {
        successor.set(other, null);
        successor.set(row.id, null);
      }
      owner.set(member, row.id);
    }
  }
  for (const row of rows) {
    let first: number | undefined;
    for (const member of row.member_ids ?? []) {
      const prior = owner.get(member);
      if (prior === undefined || prior === first) continue;
      if (first === undefined) {
        first = prior;
        // A split invalidates even the child that kept the representative ID.
        successor.set(prior, successor.has(prior) ? null : row.id);
      } else {
        successor.set(first, null);
        successor.set(prior, null);
      }
    }
  }
  const ids: number[] = [];
  let expanded = selected;
  for (const row of previous.rows) {
    const id = successor.get(row.id);
    if (id != null) {
      ids.push(id);
      if (id !== row.id) moved?.set(row.id, id);
    }
    if (row.id === selected) expanded = id ?? null;
  }
  return { ids, groups, selected: expanded };
}

export interface CloseIntent {
  target: NonNullable<ReturnType<typeof captureCloseTargets>>;
  prompt?: { label?: string; matched: boolean };
}

export interface ConnectionPress {
  element: HTMLElement;
  kind: 'pointer' | 'keyboard' | 'menu';
  intent: CloseIntent | null;
}

/** A click without a down event is allowed only for non-pointer activation.
 * Release may revoke a gesture but cannot replace its members or prompt. */
export function pressedIntent(down: ConnectionPress | null, element: HTMLElement, kind: ConnectionPress['kind'],
  current: CloseIntent | null, assistive = false) {
  if (!down) return assistive ? current : null;
  if (down.element !== element || down.kind !== kind || !current ||
      down.intent?.target.connection_instance !== current.target.connection_instance) return null;
  return down.intent;
}

/** Existing rows keep their relative order and
 * use the latest values; only the incoming batch needs to be sorted. */
export function connectionOrder<T, K extends number | string>(
  rows: readonly T[],
  previous: readonly K[] | undefined,
  keyOf: (row: T) => K,
  compare: (a: T, b: T) => number,
): T[] {
  if (!previous?.length) return [...rows].sort(compare);

  const incoming = new Map<K, T>();
  for (const row of rows) incoming.set(keyOf(row), row);
  const ordered: T[] = [];
  for (const key of previous) {
    const row = incoming.get(key);
    if (row === undefined) continue;
    ordered.push(row);
    incoming.delete(key);
  }
  return incoming.size ? ordered.concat([...incoming.values()].sort(compare)) : ordered;
}

import { useState } from 'react';

const HIDE_UNAVAILABLE_KEY = 'kat.hideUnavailable';

export function readHideUnavailable(storage: Pick<Storage, 'getItem'> | null = typeof localStorage !== 'undefined' ? localStorage : null): boolean {
  try {
    return storage?.getItem(HIDE_UNAVAILABLE_KEY) === '1';
  } catch {
    return false;
  }
}

export function writeHideUnavailable(value: boolean, storage: Pick<Storage, 'setItem'> | null = typeof localStorage !== 'undefined' ? localStorage : null) {
  try {
    storage?.setItem(HIDE_UNAVAILABLE_KEY, value ? '1' : '0');
  } catch {
    /* ignore unavailable storage */
  }
}

export function useHideUnavailable(): [boolean, (v: boolean) => void] {
  const [value, setValue] = useState<boolean>(() => readHideUnavailable());
  return [
    value,
    (next) => {
      setValue(next);
      writeHideUnavailable(next);
    },
  ];
}

export function shouldHideMember(args: {
  name: string;
  available?: boolean | null;
  probeError?: string;
  isSelected?: boolean;
  isPinned?: boolean;
  isGroup?: boolean;
}): boolean {
  if (args.name === 'direct' || args.name === 'reject') return false;
  if (args.isGroup || args.isSelected || args.isPinned) return false;
  // Legacy callers may pass only a probe error. Explicit unknown is never down.
  return 'available' in args ? args.available === false : Boolean(args.probeError);
}

export function shouldHideNodeRow(args: {
  name: string;
  type: string;
  probeError?: string;
  protectedNames?: ReadonlySet<string>;
}): boolean {
  if (args.name === 'direct' || args.name === 'reject' || args.type === 'direct' || args.type === 'reject') return false;
  if (args.protectedNames?.has(args.name)) return false;
  return Boolean(args.probeError);
}

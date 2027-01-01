import { useLayoutEffect, useMemo, useState, useSyncExternalStore } from 'react';
import type { DocumentSession } from '../client/session';
import { errorText, isMutationUncertain } from './errors';

// A stable document.get ends the wait, not the underlying post-commit warning.
// A later, unrelated write must not revive an older wait message.
export function formErrorText(text: string, pending: boolean) {
  if (pending) return text;
  if (isMutationUncertain(text) || text.endsWith('（诊断码：DOCUMENT_REPLY_INVALID）')) return '';
  return text.startsWith('配置已提交，') ? text.replace('正在重新读取配置，', '') : text;
}

export function useFormError(doc: DocumentSession) {
  const [notice, setNotice] = useState({ text: '', version: 0 });
  const pending = doc.uncertain && doc.uncertainVersion === notice.version;
  return [formErrorText(notice.text, pending), (text: string) => setNotice({ text, version: doc.uncertainVersion })] as const;
}

// Queued dialogs cannot update in place. Describe the receipt, not a live wait.
export function detachedSaveError(error: unknown) {
  const text = errorText(error);
  const code = text.match(/（诊断码：[A-Z0-9_]+）$/)?.[0] ?? '';
  return formErrorText(text, false) || `未收到有效的保存回执，请核对最新配置${code}`;
}

const same = (a: unknown, b: unknown) => Object.is(a, b) ||
  (Array.isArray(a) && Array.isArray(b) && JSON.stringify(a) === JSON.stringify(b));

// Only dirty fields belong to the session. The current accepted values are
// supplied at read/save time, never kept as a second copy of the document.
export function formDraft<T extends object>(cache: Map<string, unknown>, name: string) {
  type Fields = Map<keyof T, T[keyof T]>;
  let fields: Fields = new Map();
  let pending: Fields | null = null;
  const listeners = new Set<() => void>();
  const publish = (next: Fields) => {
    fields = next;
    if (fields.size) cache.set(name, store);
    else if (cache.get(name) === store) cache.delete(name);
    for (const notify of listeners) notify();
  };
  const store = {
    subscribe(notify: () => void) {
      listeners.add(notify);
      return () => { listeners.delete(notify); };
    },
    snapshot: () => fields,
    read: (accepted: T): T => fields.size ? { ...accepted, ...Object.fromEntries(fields) } : accepted,
    reconcile(accepted: T, inactive?: readonly (keyof T)[]) {
      const next = new Map(fields);
      for (const [key, value] of fields) {
        // A disabled mode's defaults (e.g. no DNS servers) aren't a save receipt.
        if (!inactive?.includes(key) && !pending?.has(key) && same(value, accepted[key])) next.delete(key);
      }
      if (next.size !== fields.size) publish(next);
    },
    set<K extends keyof T>(accepted: T, key: K, value: T[K]) {
      const next = new Map(fields);
      // Typing back to the old value during a save is itself a new edit.
      if (!pending?.has(key) && same(value, accepted[key])) next.delete(key);
      else next.set(key, value);
      publish(next);
    },
    reset: () => publish(new Map()),
    async save(accepted: T, task: (value: T, changed: ReadonlySet<keyof T>) => Promise<boolean>, inactive?: readonly (keyof T)[]) {
      if (pending || !fields.size) return false;
      const submitted = pending = fields;
      let ok = false;
      try {
        ok = await task(store.read(accepted), new Set(submitted.keys()));
        return ok;
      } finally {
        pending = null;
        const next = new Map(fields);
        for (const [key, value] of submitted) {
          if (!ok && inactive?.includes(key)) continue;
          if (same(fields.get(key), ok ? value : accepted[key])) next.delete(key);
        }
        // A remounted form must observe this receipt too, without losing new input.
        publish(next);
      }
    },
  };
  return (cache.get(name) as typeof store | undefined) ?? store;
}

export function useFormDraft<T extends object>(accepted: T, cache: Map<string, unknown>, name: string, inactive?: readonly (keyof T)[]) {
  const draft = useMemo(() => formDraft<T>(cache, name), [cache, name]);
  const fields = useSyncExternalStore(draft.subscribe, draft.snapshot);
  useLayoutEffect(() => draft.reconcile(accepted, inactive), [draft, accepted, fields, inactive]);
  return {
    value: useMemo(() => draft.read(accepted), [draft, accepted, fields]),
    changed: useMemo(() => new Set(fields.keys()), [fields]),
    set: <K extends keyof T>(key: K, value: T[K]) => draft.set(accepted, key, value),
    reset: draft.reset,
    save: (task: Parameters<typeof draft.save>[1]) => draft.save(accepted, task, inactive),
  };
}

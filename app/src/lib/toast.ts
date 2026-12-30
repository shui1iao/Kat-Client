// One short message at a time, at the top of the window. A newer one replaces it.
export interface ToastMessage {
  id: number;
  text: string;
  tone: 'done' | 'note';
  undo?: () => void;
}

let current: ToastMessage | null = null;
let serial = 0;
const listeners = new Set<() => void>();

function show(next: ToastMessage | null) {
  current = next;
  listeners.forEach((fn) => fn());
  return next?.id ?? 0;
}

export const currentToast = () => current;

export function subscribeToast(fn: () => void) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

/** Clears this message only; one that has replaced it stays. */
export function clearToast(id: number) {
  if (current?.id === id) show(null);
}

export const toast = {
  /** Something finished. With `undo`, the message stays longer and offers to take it back. */
  done: (text: string, undo?: () => void) => show({ id: ++serial, text, tone: 'done', undo }),
  /** Nothing was changed, or something needs attention. */
  note: (text: string) => show({ id: ++serial, text, tone: 'note' }),
};

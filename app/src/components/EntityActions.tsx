import type { KeyboardEvent, MouseEvent } from 'react';
import type { Client } from '../client/useClient';

// Rows with role="button" also invoke actions directly, without native disabled handling.
const disabledAction = { disabled: true, onClick: () => {} };

export function entityAction(disabled: boolean, onClick: () => void) {
  return disabled ? disabledAction : { disabled, onClick };
}

export function probeAction(c: Client, kind: 'node' | 'group', target: string | null, busy: boolean) {
  if (target === null) return disabledAction;
  return entityAction(c.probeLocked || busy, () => void c.probe(kind, target));
}

// Only nested buttons stop bubbling. Menu items must still reach the menu's dismiss handler.
export function insideRow({ disabled, onClick }: ReturnType<typeof entityAction>) {
  return {
    disabled,
    onClick: (e: MouseEvent) => {
      e.stopPropagation();
      onClick();
    },
    onKeyDown: (e: KeyboardEvent) => e.stopPropagation(),
  };
}

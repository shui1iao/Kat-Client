import { useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Icon, type IconName } from './Icon';
import { clearToast, currentToast, subscribeToast, type ToastMessage } from '../lib/toast';

type Tone = ToastMessage['tone'] | 'info';
const MARK: Record<Tone, IconName> = { done: 'check', note: 'info', info: 'download' };

/** The one look of everything that appears at the top of the window. */
export function ToastBar({ tone, leaving = false, onGone, children }: {
  tone: Tone;
  leaving?: boolean;
  onGone?: () => void;
  children: ReactNode;
}) {
  return (
    <div
      className={'toast is-' + tone + (leaving ? ' is-leaving' : '')}
      role="status"
      onAnimationEnd={(e) => {
        if (leaving && e.target === e.currentTarget) onGone?.();
      }}
    >
      <span className="toast-mark" aria-hidden="true">
        <Icon name={MARK[tone]} size={15} stroke={2.4} />
      </span>
      {children}
    </div>
  );
}

function Message({ m }: { m: ToastMessage }) {
  const [leaving, setLeaving] = useState(false);
  const timer = useRef(0);
  const held = useRef(new Set<'pointer' | 'focus'>());
  const stop = () => window.clearTimeout(timer.current);
  const hold = (by: 'pointer' | 'focus') => {
    held.current.add(by);
    stop();
  };
  const release = (by: 'pointer' | 'focus') => {
    held.current.delete(by);
    if (!held.current.size) arm();
  };
  const arm = () => {
    stop();
    timer.current = window.setTimeout(() => setLeaving(true), m.undo ? 5200 : m.tone === 'note' ? 3600 : 2400);
  };
  useEffect(() => {
    arm();
    return stop;
  }, []);
  return (
    <ToastBar tone={m.tone} leaving={leaving} onGone={() => clearToast(m.id)}>
      <span className="toast-text">{m.text}</span>
      {m.undo && (
        <button
          type="button"
          className="btn sm"
          disabled={leaving}
          // The offer never disappears under the pointer or the keyboard focus.
          onPointerEnter={() => hold('pointer')}
          onPointerLeave={() => release('pointer')}
          onFocus={() => hold('focus')}
          onBlur={() => release('focus')}
          onClick={() => {
            stop();
            m.undo!();
            // The undo may itself report something; clearing by id leaves that in place.
            clearToast(m.id);
          }}
        >
          撤销
        </button>
      )}
    </ToastBar>
  );
}

/** Update notices come first and stay until answered; the passing message sits below them. */
export function ToastHost({ children }: { children?: ReactNode }) {
  const m = useSyncExternalStore(subscribeToast, currentToast);
  return createPortal(
    <div className="toast-stack">
      {children}
      {m && <Message key={m.id} m={m} />}
    </div>,
    document.body,
  );
}

import { useEffect, useEffectEvent } from 'react';
import { SUSPEND_EVENT } from '../client/useClient';

/** The webview can lose the pointer without a mouseleave. Keep focus and explicit pauses separate. */
export function useResetHover(clear: () => void) {
  const reset = useEffectEvent(clear);
  useEffect(() => {
    window.addEventListener('blur', reset);
    window.addEventListener(SUSPEND_EVENT, reset);
    document.addEventListener('visibilitychange', reset);
    return () => {
      window.removeEventListener('blur', reset);
      window.removeEventListener(SUSPEND_EVENT, reset);
      document.removeEventListener('visibilitychange', reset);
    };
  }, []);
}

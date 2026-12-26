import { useState } from 'react';

const KEY = 'kat.motion';

/** Whether the backdrop's routes move. Off leaves the same picture, drawn once. */
export function useMotion(): [boolean, (on: boolean) => void] {
  const [on, setOn] = useState(() => {
    try {
      return localStorage.getItem(KEY) !== 'off';
    } catch {
      return true;
    }
  });
  const set = (next: boolean) => {
    setOn(next);
    try {
      localStorage.setItem(KEY, next ? 'on' : 'off');
    } catch {
      /* The choice still applies to this session. */
    }
  };
  return [on, set];
}

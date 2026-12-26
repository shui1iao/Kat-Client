import { useEffect, useRef, useState } from 'react';
import { core } from './ipc';
import { MAIN_WINDOW_SHOWN_EVENT } from './useClient';

export type OrbitOrigin = { city: string; lat: number; lon: number };
const PREF = 'kat.orbit.directCity';
const HOUR = 3_600_000;
const RETRY = 10 * 60_000;

function cityOf(raw: unknown): OrbitOrigin | null {
  if (!raw || typeof raw !== 'object') return null;
  const { city, lat, lon } = raw as Partial<OrbitOrigin>;
  if (typeof city !== 'string' || !city.trim() || city.length > 120 ||
      typeof lat !== 'number' || !Number.isFinite(lat) || Math.abs(lat) > 90 ||
      typeof lon !== 'number' || !Number.isFinite(lon) || Math.abs(lon) > 180) return null;
  return { city: city.trim(), lat, lon };
}

// Only the preference is persistent. Never put the IP, coordinates or city in storage.
export function useOrbitOrigin(active: boolean) {
  const [enabled, setEnabled] = useState(() => {
    try { return localStorage.getItem(PREF) !== 'off'; } catch { return false; }
  });
  const [origin, setOrigin] = useState<OrbitOrigin | null>(null);
  const [pending, setPending] = useState(false);
  const expires = useRef(0);
  const flight = useRef<Promise<OrbitOrigin | null> | null>(null);
  const toggle = (on: boolean) => {
    try { localStorage.setItem(PREF, on ? 'on' : 'off'); } catch { /* applies to this session */ }
    if (!on) {
      flight.current = null;
      expires.current = 0;
      setOrigin(null);
      setPending(false);
    }
    setEnabled(on);
  };
  useEffect(() => {
    if (!enabled) return;
    let done = false;
    let timer = 0;
    const refresh = () => {
      if (done) return;
      clearTimeout(timer);
      const left = expires.current - performance.now();
      if (left > 0) {
        timer = window.setTimeout(refresh, Math.ceil(left));
        return;
      }
      // A navigation may detach the first listener. Settle its original flight
      // even off-page so returning later never restarts the TTL of an old reply.
      if (!flight.current && (!active || document.hidden || document.documentElement.dataset.katWindowHidden === 'true')) {
        setOrigin(null);
        return;
      }
      setOrigin(null);
      setPending(true);
      const query = flight.current ??= core<unknown>('diagnostics.network', { kind: 'origin', run: true })
        .then(cityOf).catch(() => null);
      void query.then(result => {
        if (done || flight.current !== query) return;
        flight.current = null;
        expires.current = performance.now() + (result ? HOUR : RETRY);
        setOrigin(result);
        setPending(false);
        refresh();
      });
    };
    const online = () => { flight.current = null; setPending(false); expires.current = 0; refresh(); };
    refresh();
    window.addEventListener('online', online);
    window.addEventListener(MAIN_WINDOW_SHOWN_EVENT, refresh);
    document.addEventListener('visibilitychange', refresh);
    return () => {
      done = true;
      clearTimeout(timer);
      window.removeEventListener('online', online);
      window.removeEventListener(MAIN_WINDOW_SHOWN_EVENT, refresh);
      document.removeEventListener('visibilitychange', refresh);
    };
  }, [active, enabled]);
  return { origin, pending, enabled, toggle };
}

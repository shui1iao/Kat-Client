import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { core } from './ipc';
import { errorText } from '../lib/errors';
import { createEpochGuard } from '../lib/epochGuard';
import { useWindowPoll } from './useClient';
import type { CoreMethod } from './types';

const STREAM_KEEP = 2000;

interface SeqLogReply<T> {
  instance: number;
  entries: T[];
  next_seq: number;
  dropped: number;
}

/** Advance the cursor and publish companion data in the same accepted batch.
 * A pause, clear or newer read (e.g. after a DNS query) fences both replies. */
export function createLogCursor() {
  const epoch = createEpochGuard();
  let instance = 0, after = 0;
  return {
    invalidate: epoch.bump,
    async read<T>(
      load: (params: { instance: number; after: number; limit: number }) => Promise<SeqLogReply<T>>,
      extra: (() => Promise<() => void>) | undefined,
      publish: (entries: T[], reset: boolean) => void,
      fail: (error: unknown) => void,
    ) {
      const token = epoch.bump();
      try {
        const [reply, publishExtra] = await Promise.all([load({ instance, after, limit: 500 }), extra?.()]);
        if (!epoch.isCurrent(token)) return;
        const reset = instance !== reply.instance;
        instance = reply.instance;
        after = reply.next_seq ?? 0;
        publishExtra?.();
        publish(reply.entries, reset);
      } catch (e) {
        if (epoch.isCurrent(token)) fail(e);
      }
    },
  };
}

export function useSeqLogStream<T>({
  method,
  active,
  pollMs = 1000,
  keep = STREAM_KEEP,
  normalize,
  merge,
  onReset,
  onPollExtra,
}: {
  method: CoreMethod;
  active: boolean;
  pollMs?: number;
  keep?: number;
  normalize: (raw: unknown) => SeqLogReply<T>;
  merge?: (old: T[], incoming: T[]) => T[];
  onReset?: () => void;
  /** Stage companion data. Publish it only with the matching log batch. */
  onPollExtra?: () => Promise<() => void>;
}) {
  const [entries, setEntries] = useState<T[]>([]);
  const [error, setError] = useState('');
  const [paused, setPaused] = useState(false);

  const [cursor] = useState(createLogCursor);
  const readable = useRef(false);
  useLayoutEffect(() => {
    readable.current = active && !paused;
    return () => {
      readable.current = false;
      cursor.invalidate();
    };
  }, [cursor, method, active, paused]);

  const togglePause = useCallback(() => {
    setPaused((p) => !p);
  }, [setPaused]);

  const clear = useCallback(() => {
    cursor.invalidate();
    setEntries([]);
  }, [cursor]);

  const pullNow = useCallback(async () => {
    if (!readable.current) return;
    await cursor.read(
      (params) => core<unknown>(method, params).then(normalize),
      onPollExtra,
      (incoming, reset) => {
        if (merge) {
          setEntries((old) => merge(reset ? [] : old, incoming));
        } else if (reset || incoming.length) {
          setEntries((old) => [...(reset ? [] : old), ...incoming].slice(-keep));
        }
        if (reset) onReset?.();
        setError('');
      },
      (e) => setError(errorText(e)),
    );
  }, [cursor, method, normalize, merge, keep, onReset, onPollExtra]);

  useWindowPoll(active && !paused, pollMs, pullNow);

  return { entries, setEntries, error, paused, setPaused, togglePause, clear, pullNow };
}

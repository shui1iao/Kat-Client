import { cachedIcon, validCachedImage } from './iconCache';
import { normalizeNetworkDiagnostic } from './normalize';
import { ReadLane } from './realtime';
import type { DiagnosticKind, NetworkDiagnosticReply } from './types';

export const networkChecks = ['unlock', 'exit'] as const satisfies readonly DiagnosticKind[];
export type Check = (typeof networkChecks)[number];
export const unlockServices = ['ChatGPT', 'Gemini', 'Google', 'Netflix'];

/** Never pass a fetchable URL to a group icon while showing saved diagnostic results. */
export function diagnosticIcon(value?: string) {
  if (!value) return undefined;
  return validCachedImage(value) ? value : cachedIcon(value) || undefined;
}

/** Older cores can return retired services even on a fresh run. This is a
 * display projection only; keep the core's original timestamps and verdicts. */
function visibleUnlockCache(reply: NetworkDiagnosticReply | null) {
  return reply && { ...reply, items: reply.items.filter(item => unlockServices.includes(item.name)) };
}

/** The window owns the round, even while the panel is closed. Cache reads are
 * independent. Only a successful newer result supersedes an earlier read. */
export function createNetworkChecks(
  request: (params: { kind: Check; run: boolean }) => Promise<unknown>,
  publish: (kind: Check, reply: NetworkDiagnosticReply | null) => void,
  setBusy: (kind: Check | null) => void,
) {
  const lanes = { unlock: new ReadLane(), exit: new ReadLane() };
  let pending: Check | null = null;

  async function read(kind: Check, run: boolean) {
    const lane = lanes[kind];
    const token = lane.begin();
    const raw = await request({ kind, run });
    // null means no saved result, never a successful explicit check.
    const reply = !run && raw === null ? null : normalizeNetworkDiagnostic(raw);
    if (lane.accept(token)) publish(kind, kind === 'unlock' ? visibleUnlockCache(reply) : reply);
  }

  return {
    async cached(kind: Check) {
      if (pending !== kind) await read(kind, false);
    },
    async detect(only?: Check) {
      if (pending) return;
      try {
        for (const kind of only ? [only] : networkChecks) {
          pending = kind;
          setBusy(kind);
          await read(kind, true);
        }
      } finally {
        pending = null;
        setBusy(null);
      }
    },
  };
}

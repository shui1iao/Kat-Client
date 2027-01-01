/** A read cannot cancel an IPC call that has already left the WebView. Keep
 * one such call and only the last explicitly requested replacement. The owner
 * still checks its epoch before publishing results or starting queued work. */
export function latestRead() {
  type Read = () => Promise<void>;
  let active = false;
  let next: Read | undefined;
  async function run(read: Read): Promise<void> {
    next = read;
    if (active) return;
    active = true;
    try {
      while (next) {
        const current: Read = next;
        next = undefined;
        await current(); // Each reader handles its own error and busy state.
      }
    } finally {
      active = false;
    }
  }
  return { run, discard: () => { next = undefined; } };
}

interface EpochGuard {
  capture: () => number;
  bump: () => number;
  isCurrent: (token: number) => boolean;
}

export function createEpochGuard(): EpochGuard {
  let epoch = 0;
  return {
    capture: () => epoch,
    bump: () => ++epoch,
    isCurrent: (token: number) => token === epoch,
  };
}

import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from 'react';

interface VirtualRowsOptions {
  overscan?: number;
  threshold?: number;
  enabled?: boolean;
}

interface VirtualWindow {
  virtual: boolean;
  start: number;
  end: number;
  topPad: number;
  bottomPad: number;
}

export function useVirtualRows(
  scrollRef: RefObject<HTMLElement | null>,
  totalCount: number,
  rowHeight: number,
  options?: VirtualRowsOptions,
): VirtualWindow {
  const overscan = options?.overscan ?? 12;
  const threshold = options?.threshold ?? 80;
  const enabled = (options?.enabled ?? true) && totalCount > threshold && rowHeight > 0;
  const [metrics, setMetrics] = useState<{ scrollTop: number; viewHeight: number }>({
    scrollTop: 0,
    viewHeight: 680,
  });
  // A tab can replace the element while keeping both the ref and the row count.
  // Compare actual nodes after every commit, but bind listeners only on identity changes.
  const binding = useRef<{ node: HTMLElement; detach: () => void } | null>(null);
  const bindCurrent = () => {
    const el = enabled ? scrollRef.current : null;
    if (binding.current?.node === el) return;
    binding.current?.detach();
    binding.current = null;
    if (!el) return;
    let raf = 0;
    let attached = true;
    const sync = () => {
      raf = 0;
      if (!attached || el !== scrollRef.current) return;
      const st = Math.max(0, el.scrollTop);
      const vh = el.clientHeight > 0 ? el.clientHeight : 680;
      setMetrics((prev) => (Math.abs(prev.scrollTop - st) < 4 && prev.viewHeight === vh ? prev : { scrollTop: st, viewHeight: vh }));
    };
    sync();
    const onScroll = () => {
      if (attached && !raf) raf = window.requestAnimationFrame(sync);
    };
    el.addEventListener('scroll', onScroll, { passive: true });
    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(onScroll) : null;
    ro?.observe(el);
    binding.current = {
      node: el,
      detach() {
        attached = false;
        if (raf) window.cancelAnimationFrame(raf);
        el.removeEventListener('scroll', onScroll);
        ro?.disconnect();
      },
    };
  };
  useLayoutEffect(bindCurrent);
  // FlatConnRows and KernelLogRows can mount before their parent attaches its ref.
  useEffect(bindCurrent);
  useLayoutEffect(() => () => {
    binding.current?.detach();
    binding.current = null;
  }, []);

  return visibleRowRange(totalCount, rowHeight, metrics, enabled, overscan);
}

export function visibleRowRange(totalCount: number, rowHeight: number,
  metrics: { scrollTop: number; viewHeight: number }, enabled: boolean, overscan: number): VirtualWindow {
  if (!enabled) {
    return { virtual: false, start: 0, end: totalCount, topPad: 0, bottomPad: 0 };
  }

  const { scrollTop: rawScrollTop, viewHeight } = metrics;

  const maxScroll = Math.max(0, totalCount * rowHeight - viewHeight);
  const clampedTop = Math.min(rawScrollTop, maxScroll);
  const firstVisible = Math.floor(clampedTop / rowHeight);
  const visibleCount = Math.ceil(viewHeight / rowHeight);
  const start = Math.max(0, firstVisible - overscan);
  const end = Math.min(totalCount, firstVisible + visibleCount + overscan);
  return {
    virtual: true,
    start,
    end,
    topPad: start * rowHeight,
    bottomPad: Math.max(0, (totalCount - end) * rowHeight),
  };
}

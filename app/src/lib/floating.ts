import { useCallback, useEffect, useLayoutEffect, useRef, useState, type RefObject } from 'react';

interface AppRect {
  top: number;
  left: number;
  right: number;
  bottom: number;
  width: number;
  height: number;
}

export function getAppRect(): AppRect {
  const el = document.getElementById('root');
  if (el) {
    const r = el.getBoundingClientRect();
    if (r.width > 0 && r.height > 0) {
      return { top: r.top, left: r.left, right: r.right, bottom: r.bottom, width: r.width, height: r.height };
    }
  }
  return {
    top: 0,
    left: 0,
    right: window.innerWidth,
    bottom: window.innerHeight,
    width: window.innerWidth,
    height: window.innerHeight,
  };
}

interface DropdownPos {
  left: number;
  width: number;
  maxHeight: number;
  up: boolean;
  top?: number;
  bottom?: number;
}

/** Shared dropdown/listbox anchor math with automatic upward flip when space below is tight. */
export function measureDropdown(
  el: HTMLElement,
  opts: { gap?: number; margin?: number; minBelow?: number; minMaxH?: number; capMaxH?: number; minWidth?: number; beside?: boolean } = {},
): DropdownPos | null {
  const r = el.getBoundingClientRect();
  if (!r.width && !r.height) return null;
  const gap = opts.gap ?? 6;
  const margin = opts.margin ?? 10;
  const minBelow = opts.minBelow ?? 200;
  const minMaxH = opts.minMaxH ?? 120;
  const capMaxH = opts.capMaxH ?? 300;
  if (opts.beside) {
    const top = Math.round(r.top);
    return { left: Math.round(r.right + gap), top, width: opts.minWidth ?? r.width, maxHeight: Math.min(capMaxH, window.innerHeight - top - margin), up: false };
  }
  const below = window.innerHeight - r.bottom - gap - margin;
  const above = r.top - gap - margin;
  const up = below < minBelow && above > below;
  const width = Math.max(r.width, opts.minWidth ?? 0);
  const maxHeight = Math.max(minMaxH, Math.min(capMaxH, up ? above : below));
  const left = Math.max(margin, Math.min(r.left, window.innerWidth - margin - width));
  return {
    left,
    width,
    maxHeight,
    up,
    ...(up ? { bottom: window.innerHeight - r.top + gap } : { top: r.bottom + gap }),
  };
}

/** The menu and select use one live panel, including on a quick reversal. */
export function usePopup<T>() {
  const [panel, setPanel] = useState<{ value: T; closing: boolean } | null>(null);
  const show = useCallback((value: T) => setPanel({ value, closing: false }), []);
  const close = useCallback(() => setPanel(old => old && !old.closing ? { ...old, closing: true } : old), []);
  const release = useCallback(() => setPanel(old => old?.closing ? null : old), []);
  return { value: panel?.value, open: !!panel && !panel.closing, closing: !!panel?.closing, show, close, release };
}

/** Start after placement, not while measuring an upward-opening menu. Keep
 * scroll and animation progress on the original element until it has closed. */
export function usePopupMotion(up: boolean | undefined, closing: boolean, release: () => void) {
  const ref = useRef<HTMLDivElement>(null);
  const motion = useRef<Animation | null>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || up == null || window.matchMedia('(prefers-reduced-motion: reduce)').matches ||
        document.documentElement.dataset.katWindowHidden === 'true') return;
    const clipPath = up ? 'inset(100% -48px -48px -48px)' : 'inset(-48px -48px 100% -48px)';
    const animation = el.animate([{ opacity: 0, clipPath }, { opacity: 1, clipPath: 'inset(-48px)' }], {
      duration: 190, easing: 'cubic-bezier(0.22, 1, 0.36, 1)', fill: 'both',
    });
    motion.current = animation;
    return () => { animation.cancel(); motion.current = null; };
  }, [up]);
  useLayoutEffect(() => {
    const animation = motion.current;
    if (closing && (!animation || document.hidden || document.documentElement.dataset.katWindowHidden === 'true' ||
        window.matchMedia('(prefers-reduced-motion: reduce)').matches)) {
      release();
      return;
    }
    if (!animation) return;
    if (!closing && animation.playbackRate >= 0) return;
    animation.playbackRate = closing ? -190 / 160 : 1;
    animation.play();
    if (!closing) return;
    let active = true;
    void animation.finished.then(() => { if (active) release(); }, () => {});
    return () => { active = false; };
  }, [closing, release, up]);
  return ref;
}

/** Shared dismissal listeners for portaled popups (outside mousedown, Escape refocus, resize & window blur). */
export function useDismissablePopup(
  open: boolean,
  triggerRef: RefObject<HTMLElement | null>,
  popRef: RefObject<HTMLElement | null>,
  close: () => void,
  returnRef = triggerRef,
) {
  const closeRef = useRef(close);
  closeRef.current = close;
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node | null;
      const trig = triggerRef.current;
      if (trig?.contains(t) || popRef.current?.contains(t)) return;
      // Clicking a <label> bound to this trigger (wrapping or htmlFor) forwards a click
      // to the trigger itself, so let the trigger's own toggle handler close cleanly without
      // a close-on-mousedown + reopen-on-click bounce.
      if (t instanceof Element && trig) {
        const lbl = t.closest('label');
        if (lbl && (lbl.contains(trig) || (trig.id && lbl.htmlFor === trig.id))) return;
      }
      closeRef.current();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        closeRef.current();
        returnRef.current?.focus({ preventScroll: true });
      }
    };
    const dismiss = () => closeRef.current();
    document.addEventListener('mousedown', onDown, true);
    document.addEventListener('keydown', onKey, true);
    window.addEventListener('resize', dismiss);
    window.addEventListener('blur', dismiss);
    return () => {
      document.removeEventListener('mousedown', onDown, true);
      document.removeEventListener('keydown', onKey, true);
      window.removeEventListener('resize', dismiss);
      window.removeEventListener('blur', dismiss);
    };
  }, [open, triggerRef, popRef, returnRef]);
}

interface PopoverRectPos {
  top: number;
  left: number;
  width: number;
  maxHeight: number;
}

/** Anchors a fixed-geometry floating card directly below a trigger button, clamped to the Kat window. */
export function useCardAnchor(
  active: boolean,
  triggerRef: RefObject<HTMLElement | null>,
  cardRef: RefObject<HTMLElement | null>,
  desiredWidth: number,
): PopoverRectPos | null {
  const [pos, setPos] = useState<PopoverRectPos | null>(null);
  useLayoutEffect(() => {
    if (!active) {
      setPos(null);
      return;
    }
    const update = () => {
      const app = getAppRect();
      const card = cardRef.current?.getBoundingClientRect();
      const trig = triggerRef.current?.getBoundingClientRect();
      const width = Math.min(desiredWidth, Math.max(300, Math.round((card?.width ?? app.width) - 28)));
      const rightEdge = card ? card.right - 14 : trig ? trig.right : app.right - 20;
      const top = card ? Math.round(card.top + 54) : trig ? Math.round(trig.bottom + 8) : Math.round(app.top + 104);
      const minLeft = Math.round(app.left + 14);
      const maxLeft = Math.round(app.right - width - 14);
      const left = Math.max(minLeft, Math.min(maxLeft, Math.round(rightEdge - width)));
      const bottomLimit = Math.min(app.bottom, window.innerHeight);
      const maxHeight = Math.max(180, Math.round(bottomLimit - top - 16));
      const next: PopoverRectPos = { top, left, width, maxHeight };
      setPos((prev) =>
        prev && prev.top === next.top && prev.left === next.left && prev.width === next.width && prev.maxHeight === next.maxHeight
          ? prev
          : next,
      );
    };
    update();
    window.addEventListener('resize', update);
    window.addEventListener('scroll', update, true);
    return () => {
      window.removeEventListener('resize', update);
      window.removeEventListener('scroll', update, true);
    };
  }, [active, desiredWidth, triggerRef, cardRef]);
  return pos;
}

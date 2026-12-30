import { useExitFrame } from '../lib/exitGhost';
import { IconButton } from './ui';
import { createPortal } from 'react-dom';
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from 'react';
import { getAppRect, useCardAnchor } from '../lib/floating';
import { Icon, type IconName } from './Icon';
import { tip } from './Tooltip';

/** Unified frosted popover (shared by Rules Judge, DNS Quick Query, and DNS +N Address List). */
export function ToolPopover({
  open,
  btnRef,
  anchorEl,
  cardRef,
  focusRef,
  width = 448,
  estHeight = 220,
  closeOnScroll = false,
  icon,
  title,
  ariaLabel,
  titleMono = false,
  hint,
  headExtra,
  closeLabel = '关闭',
  className = '',
  close,
  children,
}: {
  open: boolean;
  btnRef?: RefObject<HTMLElement | null>;
  anchorEl?: HTMLElement | null;
  cardRef?: RefObject<HTMLElement | null>;
  focusRef?: RefObject<HTMLElement | null>;
  width?: number;
  estHeight?: number;
  closeOnScroll?: boolean;
  icon?: IconName;
  title: string;
  ariaLabel?: string;
  titleMono?: boolean;
  hint?: string;
  headExtra?: ReactNode;
  closeLabel?: string;
  className?: string;
  close: () => void;
  children: ReactNode;
}) {
  const popRef = useRef<HTMLElement>(null);
  const attach = useExitFrame(popRef);
  const dummyBtnRef = useRef<HTMLElement>(null);
  const dummyCardRef = useRef<HTMLElement>(null);
  const closeRef = useRef(close);
  closeRef.current = close;

  const dismiss = () => {
    closeRef.current();
    btnRef?.current?.focus({ preventScroll: true });
  };
  const useCard = !!cardRef && !!btnRef;
  const cardPos = useCardAnchor(open && useCard, btnRef ?? dummyBtnRef, cardRef ?? dummyCardRef, width);
  const [elemPos, setElemPos] = useState<{ top: number; left: number; width: number; maxHeight: number } | null>(null);

  useLayoutEffect(() => {
    // A standalone toolbar button anchors at its leading edge. Inline DNS
    // address lists keep the existing offset; card tools keep useCardAnchor.
    const anchor = anchorEl ?? btnRef?.current;
    if (!open || useCard || !anchor) {
      setElemPos(null);
      return;
    }
    const update = () => {
      if (!anchor.isConnected) {
        closeRef.current();
        return;
      }
      const r = anchor.getBoundingClientRect();
      const app = getAppRect();
      const bottomLimit = Math.min(app.bottom, window.innerHeight);
      const w = Math.min(width, Math.max(240, app.width - 28));
      const minLeft = app.left + 12;
      const maxLeft = Math.max(minLeft, app.right - w - 16);
      const left = Math.max(minLeft, Math.min(maxLeft, anchorEl ? Math.round(r.left - 120) : r.left));
      const measured = anchorEl ? popRef.current?.getBoundingClientRect().height : undefined;
      const actualH = measured && measured > 0 ? Math.round(measured) : estHeight;
      const spaceBelow = bottomLimit - r.bottom - 12;
      const spaceAbove = r.top - app.top - 12;
      const below = spaceBelow >= actualH + (anchorEl ? 0 : 8) || spaceBelow >= spaceAbove;
      let top: number, maxHeight: number;
      if (anchorEl) {
        top = below
          ? Math.round(Math.max(app.top + 12, Math.min(bottomLimit - actualH - 12, r.bottom + 8)))
          : Math.round(Math.max(app.top + 12, r.top - actualH - 8));
        maxHeight = Math.max(160, Math.round(bottomLimit - top - 12));
      } else {
        maxHeight = Math.max(0, Math.floor((below ? spaceBelow : spaceAbove) - 8));
        top = below ? r.bottom + 8 : r.top - 8 - Math.min(actualH, maxHeight);
        if (popRef.current) {
          const x = Math.max(0, Math.min(w, r.left + r.width / 2 - left));
          popRef.current.style.transformOrigin = `${x}px ${below ? 'top' : 'bottom'}`;
        }
      }
      setElemPos((prev) =>
        prev && prev.top === top && prev.left === left && prev.width === w && prev.maxHeight === maxHeight
          ? prev
          : { top, left, width: w, maxHeight },
      );
    };
    update();
    const raf = window.requestAnimationFrame(update);
    window.addEventListener('resize', update);
    if (!anchorEl) window.addEventListener('kat-sidebar-settled', update);
    return () => {
      window.cancelAnimationFrame(raf);
      window.removeEventListener('resize', update);
      if (!anchorEl) window.removeEventListener('kat-sidebar-settled', update);
    };
  }, [open, useCard, anchorEl, btnRef, width, estHeight, anchorEl ? children : null]);

  useEffect(() => {
    if (!open) return;
    const frame = focusRef && requestAnimationFrame(() => focusRef.current?.focus({ preventScroll: true }));

    const trigger = anchorEl ?? btnRef?.current ?? null;
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node | null;
      if (!t) return;
      if (popRef.current?.contains(t) || trigger?.contains(t)) return;
      if (t instanceof Element && t.closest('.kat-pop:not(.kat-leaving)')) return;
      closeRef.current();
    };
    const onKey = (e: KeyboardEvent) => {
      if (
        e.key === 'Escape' &&
        !e.defaultPrevented &&
        !e.isComposing &&
        !document.querySelector('[role="dialog"]:not(.kat-leaving *), [role="alertdialog"]:not(.kat-leaving *), .kat-pop:not(.kat-leaving)')
      ) {
        dismiss();
      }
    };
    const onScroll = (e: Event) => {
      if (!closeOnScroll) return;
      const t = e.target as Node | null;
      if (t && popRef.current?.contains(t)) return;
      closeRef.current();
    };

    document.addEventListener('mousedown', onDown, true);
    window.addEventListener('keydown', onKey);
    if (closeOnScroll) document.addEventListener('scroll', onScroll, true);
    return () => {
      if (frame !== undefined) cancelAnimationFrame(frame);
      document.removeEventListener('mousedown', onDown, true);
      window.removeEventListener('keydown', onKey);
      if (closeOnScroll) document.removeEventListener('scroll', onScroll, true);
    };
  }, [open, anchorEl, btnRef, focusRef, closeOnScroll]);

  const pos = useCard ? cardPos : elemPos;
  if (!open || !pos) return null;

  return createPortal(
    <aside
      ref={attach}
      className={'rule-judge-pop' + (className ? ' ' + className : '')}
      role="region"
      aria-label={ariaLabel ?? title}
      style={{ top: pos.top, left: pos.left, width: pos.width, maxHeight: pos.maxHeight }}
    >
      <div className="rule-judge-head">
        <div className="rule-judge-title-wrap">
          {icon && <Icon name={icon} size={14} />}
          <span className={'rule-judge-title ell' + (titleMono ? ' mono' : '')} {...tip(title, true)}>
            {title}
          </span>
          {hint && <span className="rule-judge-hint num">{hint}</span>}
        </div>
        {headExtra}
        <IconButton icon="x" label={closeLabel} onClick={dismiss} />
      </div>
      {children}
    </aside>,
    document.body,
  );
}

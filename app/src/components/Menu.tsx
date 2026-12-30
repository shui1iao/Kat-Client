import { useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type MouseEvent, type ReactNode, type RefObject } from 'react';
import { createPortal } from 'react-dom';
import { useDismissablePopup, usePopup, usePopupMotion } from '../lib/floating';

interface Point {
  x: number;
  y: number;
}

const EDGE = 10;
const GAP = 6;

/** The one floating menu: under a button, above it when there is no room below, or at the pointer. */
function MenuPanel({ release, closing, label, anchor, trigger, back = trigger, align = 'end', close, children }: {
  label: string;
  release: () => void;
  closing: boolean;
  anchor: HTMLElement | Point;
  trigger: RefObject<HTMLElement | null>;
  /** Where Escape returns the focus to. */
  back?: RefObject<HTMLElement | null>;
  align?: 'start' | 'end';
  close: () => void;
  children: ReactNode;
}) {
  const [pos, setPos] = useState<{ left: number; offset: number; up: boolean } | null>(null);
  const panel = usePopupMotion(pos?.up, closing, release);
  // A select inside the menu opens its own popup; dismissing that one must not close this one too.
  useDismissablePopup(!closing, trigger, panel, () => {
    if (!document.querySelector('.kat-pop[role="listbox"]:not(.kat-leaving)')) close();
  }, back);

  useLayoutEffect(() => {
    const el = panel.current!;
    // A live menu can change height (e.g. Start becomes Restart + Stop).
    // Keep the same edge attached even if it is reopened during its exit.
    const place = () => {
      const w = el.offsetWidth;
      const h = el.offsetHeight;
      const at = anchor instanceof HTMLElement ? anchor.getBoundingClientRect() : null;
      const gap = at ? GAP : 0;
      const top = at ? at.top : (anchor as Point).y;
      const bottom = at ? at.bottom : top;
      const x = at ? (align === 'end' ? at.right - w : at.left) : (anchor as Point).x;
      const up = bottom + gap + h > window.innerHeight - EDGE && top - gap - h >= EDGE;
      const next = {
        left: Math.round(Math.max(EDGE, Math.min(x, window.innerWidth - w - EDGE))),
        offset: Math.round(up ? window.innerHeight - top + gap : Math.max(EDGE, Math.min(bottom + gap, window.innerHeight - h - EDGE))),
        up,
      };
      setPos(old => old && old.left === next.left && old.offset === next.offset && old.up === next.up ? old : next);
    };
    place();
    const observer = new ResizeObserver(place);
    observer.observe(el);
    if (anchor instanceof HTMLElement) observer.observe(anchor);
    return () => observer.disconnect();
  }, [anchor, align]);

  const items = () => [...panel.current!.querySelectorAll<HTMLElement>('button:not(:disabled), input:not(:disabled)')];
  const placed = !!pos && !closing;
  useEffect(() => {
    if (placed) items()[0]?.focus({ preventScroll: true });
  }, [placed]);

  // Leaving by keyboard ends the visit; a select opened from here is still part of it.
  useEffect(() => {
    if (closing) return;
    const left = (e: FocusEvent) => {
      const to = e.target;
      if (to instanceof Element && !trigger.current?.contains(to) && !to.closest('.kat-pop')) close();
    };
    document.addEventListener('focusin', left);
    return () => document.removeEventListener('focusin', left);
  });

  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    // A select or a field keeps its own arrow keys.
    if (!(e.target instanceof HTMLElement) || !e.target.matches('.menu-item, .menu-pop')) return;
    e.preventDefault();
    const all = items();
    const step = e.key === 'ArrowDown' ? 1 : -1;
    const from = all.indexOf(e.target);
    all[(from + step + all.length) % all.length]?.focus({ preventScroll: true });
  };

  return createPortal(
    <div
      ref={panel}
      inert={closing}
      aria-hidden={closing || undefined}
      className={'kat-pop menu-pop' + (closing ? ' kat-leaving' : '')}
      role={closing ? undefined : 'dialog'}
      aria-label={label}
      style={pos ? { left: pos.left, ...(pos.up ? { bottom: pos.offset } : { top: pos.offset }) } : { left: 0, top: 0, visibility: 'hidden' }}
      onKeyDown={onKeyDown}
      onClick={(e) => {
        // Actions finish the visit; switches and selects keep the menu open.
        if (e.target instanceof Element && e.target.closest('.menu-item:not([data-keep-menu-open])')) close();
      }}
    >
      {children}
    </div>,
    document.body,
  );
}

interface MenuTrigger {
  ref: RefObject<HTMLButtonElement | null>;
  'aria-haspopup': 'dialog';
  'aria-expanded': boolean;
  onClick: () => void;
}

/** A button and the menu it opens. */
export function Menu({ label, align, trigger, children }: {
  label: string;
  align?: 'start' | 'end';
  trigger: (props: MenuTrigger) => ReactNode;
  children: ReactNode;
}) {
  const button = useRef<HTMLButtonElement>(null);
  const popup = usePopup<HTMLElement>();
  return (
    <>
      {trigger({ ref: button, 'aria-haspopup': 'dialog', 'aria-expanded': popup.open, onClick: () => popup.open ? popup.close() : button.current && popup.show(button.current) })}
      {popup.value && (
        <MenuPanel release={popup.release} closing={popup.closing} label={label} anchor={popup.value} trigger={button} align={align} close={popup.close}>
          {children}
        </MenuPanel>
      )}
    </>
  );
}

/** The same menu at the pointer. `on` belongs to a row: while its menu is open, each render of the row
 *  hands over what it offers now. The menu closes with the row, and when `version` changes.
 *  Render `element` after the rows. */
export function useContextMenu(version?: unknown) {
  const { value: menu, release, closing, show, close } = usePopup<{ label: string; at: Point; version: unknown }>();
  const row = useRef<HTMLElement | null>(null);
  const back = useRef<HTMLElement | null>(null);
  const offered = useRef<{ key: string; version: unknown; content: () => ReactNode } | null>(null);
  useEffect(close, [version]);
  useEffect(() => {
    if (menu && !row.current?.isConnected) close();
    if (closing && menu?.version !== version) release();
  });
  const open = (key: string, label: string, at: Point, from: HTMLElement | null, content?: () => ReactNode) => {
    row.current = from;
    // Escape returns to the row, or to its first button when the row itself takes no focus.
    back.current = from && from.tabIndex < 0 && !from.matches('button') ? from.querySelector<HTMLElement>('button:not(:disabled)') : from;
    offered.current = { key, version, content: content ?? (() => null) };
    show({ label: `${label}的操作`, at, version });
  };
  return {
    open,
    on: (key: string, label: string, content: () => ReactNode) => {
      if (offered.current?.key === key && offered.current.version === version) offered.current.content = content;
      return (e: MouseEvent<HTMLElement>) => {
        e.preventDefault();
        open(key, label, { x: e.clientX, y: e.clientY }, e.currentTarget, content);
      };
    },
    // Never for a moment the actions of a namesake from another version.
    element: menu && menu.version === version && <RowMenu release={release} closing={closing} label={menu.label} at={menu.at} offered={offered} back={back} close={close} />,
  };
}

/** A component of its own, so that it is rendered after the rows have handed over their contents. */
function RowMenu({ release, closing, label, at, offered, back, close }: {
  release: () => void;
  closing: boolean;
  label: string;
  at: Point;
  offered: RefObject<{ content: () => ReactNode } | null>;
  back: RefObject<HTMLElement | null>;
  close: () => void;
}) {
  const none = useRef<HTMLElement>(null);
  return (
    <MenuPanel key={`${at.x},${at.y}`} release={release} closing={closing} label={label} anchor={at} trigger={none} back={back} close={close}>
      {offered.current?.content()}
    </MenuPanel>
  );
}

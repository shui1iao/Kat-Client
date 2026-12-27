import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useDismissablePopup } from '../lib/floating';
import { Icon } from './Icon';
import { tip } from './Tooltip';

/**
 * The one toolbar. Tabs, search, filter and the main action own fixed slots on
 * every page; a page without one of them leaves the slot empty, nothing shifts.
 * Everything secondary lives in the filter menu.
 */
export interface PageBarSlots {
  search: HTMLElement | null;
  filter: HTMLElement | null;
  action: HTMLElement | null;
}

interface PageBarParts {
  resume?: () => void;
  search?: ReactNode;
  menu?: ReactNode;
  /** The menu holds actions only; it must not look like a filter. */
  menuActions?: boolean;
  /** Marks the filter button while a non-default filter is in effect. */
  filtered?: boolean;
  action?: ReactNode;
}

function Paused({ resume }: { resume?: () => void }) {
  return resume ? (
    <button type="button" className="resume-stream" onClick={resume} aria-label="已暂停，点击继续刷新" {...tip('继续刷新')}>
      已暂停
    </button>
  ) : null;
}

export function PageBar({ tabs, resume, search, menu, menuActions, filtered = false, action, onSlots }: PageBarParts & {
  tabs?: ReactNode;
  /** For pages whose tabs are separate components: the bar stays, each tab fills it through PageBarFill. */
  onSlots?: (slots: PageBarSlots) => void;
}) {
  const bar = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    const at = (name: string) => bar.current!.querySelector<HTMLElement>('.pb-' + name);
    onSlots?.({ search: at('search'), filter: at('filter'), action: at('action') });
  }, []);
  // Jump bars (settings) own the whole row. Portal targets stay mounted even
  // before a child fills them, but an unused slot must never intercept a click.
  const tabsOnly = !onSlots && !search && !resume && !menu && !action;
  if (tabsOnly) return <header className="page-bar" ref={bar}><div className="pb-tabs">{tabs}</div></header>;
  return (
    <header className="page-bar" ref={bar}>
      <div className="pb-tabs">{tabs}</div>
      <div className="pb-search"><Paused resume={resume} />{search}</div>
      <div className="pb-filter">{menu && <FilterMenu filtered={filtered} actions={menuActions}>{menu}</FilterMenu>}</div>
      <div className="pb-action">{action}</div>
    </header>
  );
}

export function PageBarFill({ slots, resume, search, menu, menuActions, filtered = false, action }: PageBarParts & { slots: PageBarSlots | null }) {
  if (!slots?.search || !slots.filter || !slots.action) return null;
  return (
    <>
      {createPortal(<><Paused resume={resume} />{search}</>, slots.search)}
      {menu && createPortal(<FilterMenu filtered={filtered} actions={menuActions}>{menu}</FilterMenu>, slots.filter)}
      {createPortal(action, slots.action)}
    </>
  );
}

function FilterMenu({ filtered, actions = false, children }: { filtered: boolean; actions?: boolean; children: ReactNode }) {
  const label = actions ? '更多操作' : '筛选与操作';
  const button = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ right: number; top: number } | null>(null);
  const close = () => setPos(null);
  // A select inside the menu opens its own popup; dismissing that one must not close this one too.
  useDismissablePopup(!!pos, button, panel, () => {
    if (!document.querySelector('.kat-pop:not(.kat-leaving)')) close();
  });

  useEffect(() => {
    if (!pos) return;
    panel.current?.querySelector<HTMLElement>('button:not(:disabled), input')?.focus({ preventScroll: true });
  }, [!!pos]);

  const toggle = () => {
    if (pos || !button.current) return close();
    const r = button.current.getBoundingClientRect();
    setPos({ right: Math.round(window.innerWidth - r.right), top: Math.round(r.bottom + 6) });
  };

  return (
    <>
      <button
        ref={button}
        type="button"
        className={'pb-square' + (filtered ? ' is-on' : '')}
        aria-label={label}
        aria-haspopup="dialog"
        aria-expanded={!!pos}
        onClick={toggle}
        {...tip(label)}
      >
        <Icon name={actions ? 'more' : 'filter'} size={16} />
      </button>
      {pos &&
        createPortal(
          <div
            ref={panel}
            className="filter-pop"
            role="dialog"
            aria-label={label}
            style={pos}
            onClick={(e) => {
              // Actions finish the visit; switches and selects keep the menu open.
              if (e.target instanceof Element && e.target.closest('.btn:not([data-keep-menu-open])')) close();
            }}
          >
            {children}
          </div>,
          document.body,
        )}
    </>
  );
}

/** A labelled control inside the filter menu. */
export function MenuField({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="menu-field">
      <span>{label}</span>
      {children}
    </div>
  );
}

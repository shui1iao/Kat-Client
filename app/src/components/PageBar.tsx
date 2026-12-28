import { useEffect, useLayoutEffect, useRef, useState, type ComponentProps, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useDismissablePopup } from '../lib/floating';
import { Icon, type IconName } from './Icon';
import { tip } from './Tooltip';

/**
 * The one toolbar. Tabs, then everything that filters, sorts or refreshes the
 * list joined into a single group; search and the main action keep the right
 * end. List heads carry column names only.
 */
export interface PageBarSlots {
  search: HTMLElement | null;
  filter: HTMLElement | null;
  action: HTMLElement | null;
}

interface PageBarParts {
  search?: ReactNode;
  filters?: ReactNode;
  action?: ReactNode;
}

export function PageBar({ tabs, search, filters, menu, action, onSlots }: PageBarParts & {
  tabs?: ReactNode;
  /** Secondary actions, folded behind the “more” button. */
  menu?: ReactNode;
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
  const tabsOnly = !onSlots && !search && !filters && !menu && !action;
  if (tabsOnly) return <header className="page-bar" ref={bar}><div className="pb-tabs">{tabs}</div></header>;
  return (
    <header className="page-bar" ref={bar}>
      <div className="pb-tabs">{tabs}</div>
      <div className="pb-filter pb-group">{filters}{menu && <MoreMenu>{menu}</MoreMenu>}</div>
      <div className="pb-search">{search}</div>
      <div className="pb-action">{action}</div>
    </header>
  );
}

export function PageBarFill({ slots, search, filters, action }: PageBarParts & { slots: PageBarSlots | null }) {
  if (!slots?.search || !slots.filter || !slots.action) return null;
  return (
    <>
      {createPortal(filters, slots.filter)}
      {createPortal(search, slots.search)}
      {createPortal(action, slots.action)}
    </>
  );
}

/** A tool in the bar. `text` is dropped first when the bar gets narrow. */
export function BarTool({ icon, label, hint = label, text, on, spin = false, className = '', ...rest }: Omit<ComponentProps<'button'>, 'type' | 'children'> & {
  icon: IconName;
  label: string;
  hint?: string;
  text?: ReactNode;
  /** Set for toggles and for buttons that keep something open. */
  on?: boolean;
  spin?: boolean;
}) {
  const cls = ['btn pb-tool', on && 'is-on', spin && 'spin', className].filter(Boolean).join(' ');
  return (
    <button type="button" className={cls} aria-label={label} aria-pressed={rest['aria-haspopup'] ? undefined : on} {...tip(hint)} {...rest}>
      <Icon name={icon} size={16} />
      {text && <span>{text}</span>}
    </button>
  );
}

/** Pause for live lists. `held` marks the automatic pause while a row is being read. */
export function PauseTool({ paused, held = false, disabled, onToggle }: { paused: boolean; held?: boolean; disabled?: boolean; onToggle: () => void }) {
  return (
    <BarTool
      icon="pause"
      label="暂停刷新"
      hint={paused ? '已暂停，点击继续刷新' : held ? '查看时自动暂停' : '暂停刷新'}
      on={paused || held}
      aria-pressed={paused}
      disabled={disabled}
      onClick={onToggle}
    />
  );
}

/** Class of a filter in the bar; blue while it narrows or reorders the list. */
export const filterClass = (on: boolean) => 'inp pb-select' + (on ? ' is-on' : '');

function MoreMenu({ children }: { children: ReactNode }) {
  const label = '更多操作';
  const button = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ right: number; top: number } | null>(null);
  const close = () => setPos(null);
  // A select inside the menu opens its own popup; dismissing that one must not close this one too.
  useDismissablePopup(!!pos, button, panel, () => {
    if (!document.querySelector('.kat-pop[role="listbox"]:not(.kat-leaving)')) close();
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
      <BarTool ref={button} icon="more" label={label} aria-haspopup="dialog" aria-expanded={!!pos} onClick={toggle} />
      {pos &&
        createPortal(
          <div
            ref={panel}
            className="kat-pop menu-pop"
            role="dialog"
            aria-label={label}
            style={pos}
            onClick={(e) => {
              // Actions finish the visit; switches and selects keep the menu open.
              if (e.target instanceof Element && e.target.closest('.menu-item:not([data-keep-menu-open])')) close();
            }}
          >
            {children}
          </div>,
          document.body,
        )}
    </>
  );
}

/** A labelled control inside the menu. */
export function MenuField({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="menu-field">
      <span>{label}</span>
      {children}
    </div>
  );
}

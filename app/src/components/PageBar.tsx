import { useLayoutEffect, useRef, type ComponentProps, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Icon, type IconName } from './Icon';
import { Menu } from './Menu';
import { tip } from './Tooltip';

/**
 * The one toolbar. Tabs, search, then everything that filters, sorts or refreshes the
 * list; what changes something keeps the right end. List heads carry column names only.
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
      <div className="pb-search">{search}</div>
      <div className="pb-filter pb-group">{filters}{menu && <MoreMenu>{menu}</MoreMenu>}</div>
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
  icon?: IconName;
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
      {icon && <Icon name={icon} size={16} />}
      {text && <span>{text}</span>}
    </button>
  );
}

/** Only an explicit pause stops updates; keeping the row order stable is not a pause. */
export function PauseTool({ paused, disabled, onToggle }: { paused: boolean; disabled?: boolean; onToggle: () => void }) {
  return (
    <BarTool
      className="pb-pause"
      icon={paused ? 'play' : 'pause'}
      label={paused ? '继续刷新' : '暂停刷新'}
      text={paused ? '继续' : '暂停'}
      hint={paused ? '已暂停，点击继续刷新' : '暂停刷新'}
      on={paused}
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
  return (
    <Menu label={label} align="start" trigger={(props) => <BarTool icon="more" label={label} {...props} />}>
      {children}
    </Menu>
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

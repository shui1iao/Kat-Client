import { Component, createRef, useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type ButtonHTMLAttributes, type ComponentProps, type KeyboardEvent, type PointerEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { measureDropdown, useDismissablePopup, usePopup, usePopupMotion } from '../lib/floating';
import { Icon, type IconName } from './Icon';
import type { DisplaySort } from '../client/settings';
import { tip } from './Tooltip';
import { useClipboardCopy } from '../lib/clipboard';
import { pan, reducedMotion, snapshot } from '../lib/continuity';
import { GLIDE, sameBox, stretch, STRETCH, type Box } from '../lib/stretch';

export function Switch({ on }: { on: boolean }) {
  return <span className={'sw' + (on ? ' on' : '')} aria-hidden="true"><i /></span>;
}

type ButtonProps = Omit<ComponentProps<'button'>, 'type' | 'children'>;

/** Every icon-only button. The label is read aloud and doubles as the hint. */
export function IconButton({ icon, label, hint = label, xs = false, danger = false, spin = false, className = '', ...rest }: ButtonProps & {
  icon: IconName;
  label: string;
  hint?: string;
  xs?: boolean;
  danger?: boolean;
  spin?: boolean;
}) {
  const cls = ['ib', xs && 'ib-xs', danger && 'danger', spin && 'spin', className].filter(Boolean).join(' ');
  return (
    <button type="button" className={cls} aria-label={label} {...tip(hint)} {...rest}>
      <Icon name={icon} size={xs ? 12 : 14} />
    </button>
  );
}

/** One action in a menu. */
export function MenuItem({ icon, children, ...rest }: Omit<ButtonProps, 'className'> & { icon: IconName; children: ReactNode }) {
  return (
    <button type="button" className="kat-opt menu-item" {...rest}>
      <Icon name={icon} size={16} />
      <span>{children}</span>
    </button>
  );
}

/** Stacked grid slot so multi-state buttons keep the exact width of their widest label (0.00px shift). */
export function StableText({ current, items }: { current: string; items: string[] }) {
  const uniq = Array.from(new Set([...items, current]));
  return (
    <span className="stable-stack">
      {uniq.map((txt) =>
        txt === current ? (
          <span key={txt}>{txt}</span>
        ) : (
          <span key={txt} className="is-ghost" aria-hidden="true">
            {txt}
          </span>
        ),
      )}
    </span>
  );
}

/** Optimistic switch button that flips on Frame 0 without setting HTML disabled (eliminating 0.45 opacity flash). */
export function SettingSwitch({
  on,
  ariaLabel,
  locked = false,
  onToggle,
}: {
  on: boolean;
  ariaLabel: string;
  locked?: boolean;
  onToggle: (next: boolean) => Promise<unknown> | void;
}) {
  const [optimistic, setOptimistic] = useState<boolean | null>(null);
  const inflight = useRef(false);
  const shown = optimistic ?? on;

  useEffect(() => {
    if (!inflight.current) setOptimistic(null);
  }, [on]);

  const handleClick = async () => {
    if (locked || inflight.current) return;
    const next = !shown;
    inflight.current = true;
    setOptimistic(next);
    try {
      const res = await onToggle(next);
      if (res === false) setOptimistic(null);
    } catch {
      setOptimistic(null);
    } finally {
      inflight.current = false;
      setOptimistic(null);
    }
  };

  return (
    <button
      type="button"
      className="pref-toggle"
      role="switch"
      aria-label={ariaLabel}
      aria-checked={shown}
      aria-disabled={locked || undefined}
      onClick={() => void handleClick()}
    >
      <Switch on={shown} />
    </button>
  );
}

/** Unified checkbox control used for both form boolean options and wrapped candidate chips. */
export function Checkbox({
  checked,
  onChange,
  disabled = false,
  variant = 'field',
  className = '',
  children,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  variant?: 'field' | 'chip';
  className?: string;
  children: ReactNode;
}) {
  const base = variant === 'chip' ? 'check-chip' : 'check-field';
  return (
    <label className={base + (checked ? ' on' : '') + (disabled ? ' is-disabled' : '') + (className ? ' ' + className : '')}>
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span>{children}</span>
    </label>
  );
}

/** Unified search input across all toolbars and modal filters (magnifying glass + Esc/button clear). */
export function SearchInput({
  value,
  onChange,
  placeholder = '搜索',
  ariaLabel,
  className = '',
}: {
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
  ariaLabel?: string;
  className?: string;
}) {
  return (
    <label className={'search' + (className ? ' ' + className : '')}>
      <Icon name="search" size={14} />
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Escape' && value && !e.nativeEvent.isComposing) {
            e.preventDefault();
            e.stopPropagation();
            onChange('');
          }
        }}
        placeholder={placeholder}
        aria-label={ariaLabel ?? placeholder}
        autoComplete="off"
        spellCheck={false}
      />
      {value && (
        <button
          type="button"
          className="search-clear"
          aria-label="清空搜索"
          tabIndex={-1}
          onClick={(e) => {
            e.preventDefault();
            onChange('');
          }}
        >
          <Icon name="x" size={12} />
        </button>
      )}
    </label>
  );
}

const boxOf = (el: HTMLElement): Box => ({ x: el.offsetLeft, y: el.offsetTop, w: el.offsetWidth, h: el.offsetHeight });

// Size each plate once at rest. Only its transform moves; labels never scale.
// On a rapid second choice, resume from the visible plate rather than the last target.
function plateFrame(base: Box, at: Box) {
  return { transform: `translate3d(${at.x}px,${at.y}px,0) scale(${at.w / base.w},${at.h / base.h})` };
}

function visiblePlate(el: HTMLElement, base: Box): Box {
  const transform = getComputedStyle(el).transform;
  if (!transform || transform === 'none') return base;
  const m = new DOMMatrixReadOnly(transform);
  return { x: m.e, y: m.f, w: m.a * base.w, h: m.d * base.h };
}

function movePlate(el: HTMLElement, from: Box | null, to: Box, glide?: keyof typeof GLIDE) {
  const running = el.getAnimations();
  const opacity = glide === 'member' && from && running.length ? Number(getComputedStyle(el).opacity) : 1;
  running.forEach(a => a.cancel());
  if (!to.w || !to.h) { el.hidden = true; return; }
  const frame = (at: Box) => plateFrame(to, at);
  Object.assign(el.style, { width: `${to.w}px`, height: `${to.h}px`, ...frame(to) });
  el.hidden = false;
  if (!from || sameBox(from, to) || reducedMotion()) return;
  if (glide === 'member') {
    // Keep the plate intact. Dim it in transit across unrelated tiles, never their labels.
    const distance = Math.hypot((to.x - from.x) / to.w, (to.y - from.y) / to.h);
    const frames: Keyframe[] = [{ ...frame(from), opacity }];
    if (distance > 1.3) {
      // Fade within one tile at either end, even when jumping across many rows.
      const edge = Math.min(0.5, 0.85 / distance);
      frames.push({ opacity: 0.25, offset: edge });
      if (edge < 0.5) frames.push({ opacity: 0.25, offset: 1 - edge });
    }
    frames.push({ ...frame(to), opacity: 1 });
    el.animate(frames, GLIDE.member);
  } else if (glide === 'nav') el.animate([frame(from), frame(to)], GLIDE.nav);
  else el.animate(stretch(from, to, frame), STRETCH);
}

/** Selection that glides between items of a positioned container; the selected item carries `data-picked`. */
export function GlideThumb({ dep, motion }: {
  dep: unknown;
  motion: keyof typeof GLIDE;
}) {
  const ref = useRef<HTMLSpanElement>(null);
  const last = useRef<{ dep: unknown; box: Box } | null>(null);
  const current = useRef(dep);
  const measure = useRef<() => void>(() => {});
  useLayoutEffect(() => {
    const thumb = ref.current;
    const host = thumb?.parentElement;
    if (!thumb || !host) return;
    const place = () => {
      const on = host.querySelector<HTMLElement>('[data-picked]');
      if (!on) {
        thumb.hidden = true;
        last.current = null;
        return;
      }
      const box = boxOf(on);
      const dep = current.current;
      const old = last.current;
      if (old && old.dep === dep && sameBox(old.box, box)) return;
      const from = old && old.dep !== dep && !thumb.hidden ? visiblePlate(thumb, old.box) : null;
      movePlate(thumb, from, box, motion);
      last.current = { dep, box };
    };
    measure.current = place;
    const ro = new ResizeObserver(place);
    ro.observe(host);
    return () => ro.disconnect();
  }, [motion]);
  // Sorting and filtering can move the selected item without resizing its parent.
  useLayoutEffect(() => {
    current.current = dep;
    measure.current();
  });
  return <span ref={ref} className={motion === 'member' ? 'glide-thumb glide-member' : 'glide-thumb'} aria-hidden="true" hidden />;
}

/** The changing content of a surface that stays: the old view and the new one pan past as one strip, in the
 *  order of their tabs. The live view is never remounted. */
export class Swap extends Component<{ id: string; order: number; children: ReactNode }> {
  private view = createRef<HTMLDivElement>();

  getSnapshotBeforeUpdate(old: { id: string }) {
    return old.id === this.props.id ? null : snapshot(this.view.current);
  }

  componentDidUpdate(old: { order: number }, _: unknown, copy: HTMLElement | null) {
    if (copy && this.view.current) pan(this.view.current, copy, this.props.order < old.order ? -1 : 1);
  }

  render() {
    return (
      <div className="swap-stage">
        <div className="swap" ref={this.view}>{this.props.children}</div>
      </div>
    );
  }
}

interface SegmentedOption<T extends string> {
  value: T;
  label: ReactNode;
  tone?: 'ok' | 'warn' | 'bad';
  disabled?: boolean;
  checked?: boolean;
  itemProps?: ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown>;
}

/** Single unified segmented control. A second copy of the labels, already in the selected colour, is clipped to
 *  the thumb, so text turns exactly where the thumb's edge passes. The thumb can also be dragged. */
export function Segmented<T extends string>({
  value,
  options,
  onChange,
  block = false,
  role = 'tablist',
  itemRole,
  ariaLabel,
  busy,
  disabled = false,
  className = '',
}: {
  value: T | null | undefined;
  options: SegmentedOption<T>[];
  onChange: (v: T) => void;
  block?: boolean;
  role?: 'tablist' | 'radiogroup';
  itemRole?: 'tab' | 'radio' | 'menuitemradio';
  ariaLabel?: string;
  busy?: boolean;
  disabled?: boolean;
  className?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const fill = useRef<HTMLSpanElement>(null);
  const bounds = useRef({ width: 0, height: 0 });
  const ink = useRef<HTMLSpanElement>(null);
  const placed = useRef<{ value: unknown; box: Box } | null>(null);
  const grab = useRef<{ id: number; x: number; box: Box; at: Box; moved: boolean } | null>(null);
  const [slots, setSlots] = useState<Box[]>([]);

  const clip = (b: Box) => {
    const { width, height } = bounds.current;
    const r = Math.max(0, width - b.x - b.w);
    const bottom = Math.max(0, height - b.y - b.h);
    return { clipPath: `inset(${b.y}px ${r}px ${bottom}px ${b.x}px round var(--r-ctl))` };
  };
  const buttons = () => [...ref.current!.querySelectorAll<HTMLElement>(':scope > button')];
  const settle = (from: Box | null, to: Box) => {
    const el = ink.current!;
    el.getAnimations().forEach((a) => a.cancel());
    movePlate(fill.current!, from, to);
    el.hidden = !to.w || !to.h;
    if (el.hidden) return;
    Object.assign(el.style, clip(to));
    if (from && !sameBox(from, to) && !reducedMotion()) el.animate(stretch(from, to, clip), STRETCH);
  };

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => {
      const all = buttons();
      const next = all.map(boxOf);
      const width = el.clientWidth, height = el.clientHeight;
      const resized = width !== bounds.current.width || height !== bounds.current.height;
      bounds.current = { width, height };
      setSlots((old) => (old.length === next.length && old.every((b, i) => sameBox(b, next[i])) ? old : next));
      const on = all.findIndex((b) => b.classList.contains('on'));
      if (on < 0) {
        ink.current!.hidden = fill.current!.hidden = true;
        placed.current = null;
        return;
      }
      const old = placed.current;
      if (!resized && old && old.value === value && sameBox(old.box, next[on])) return;
      const from = old && old.value !== value && !fill.current!.hidden ? visiblePlate(fill.current!, old.box) : null;
      settle(from, next[on]);
      placed.current = { value, box: next[on] };
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    buttons().forEach((b) => ro.observe(b));
    return () => ro.disconnect();
  }, [value, options.length]);

  const cancelDrag = () => {
    const g = grab.current;
    if (!g) return;
    grab.current = null;
    const host = ref.current;
    if (host?.hasPointerCapture(g.id)) host.releasePointerCapture(g.id);
    if (g.moved && ink.current && placed.current) settle(g.at, placed.current.box);
  };
  useLayoutEffect(() => {
    cancelDrag();
    window.addEventListener('blur', cancelDrag);
    return () => window.removeEventListener('blur', cancelDrag);
  }, [value, disabled, busy, slots]);
  const onPointerDown = (e: PointerEvent<HTMLDivElement>) => {
    const on = placed.current?.box;
    if (!e.isPrimary || e.button !== 0 || grab.current || disabled || busy || !on || !slots.length) return;
    if (!(e.target instanceof Element) || !e.target.closest('button.on:not(:disabled)')) return;
    // Capture before the drag threshold: a vertical exit must not lose pointerup.
    e.currentTarget.setPointerCapture(e.pointerId);
    grab.current = { id: e.pointerId, x: e.clientX, box: on, at: on, moved: false };
  };
  const onPointerMove = (e: PointerEvent<HTMLDivElement>) => {
    const g = grab.current;
    if (!g || g.id !== e.pointerId) return;
    if (!(e.buttons & 1)) return cancelDrag();
    const dx = e.clientX - g.x;
    if (!g.moved) {
      if (Math.abs(dx) < 4) return;
      g.moved = true;
      ink.current!.getAnimations().forEach((a) => a.cancel());
      fill.current!.getAnimations().forEach((a) => a.cancel());
    }
    const last = slots.at(-1)!;
    const x = Math.max(slots[0].x, Math.min(last.x + last.w - g.box.w, g.box.x + dx));
    g.at = { ...g.box, x };
    if (!g.box.w || !g.box.h) return;
    fill.current!.style.transform = plateFrame(g.box, g.at).transform;
    ink.current!.style.clipPath = clip(g.at).clipPath;
  };
  const onPointerUp = (e: PointerEvent<HTMLDivElement>) => {
    const g = grab.current;
    if (!g || g.id !== e.pointerId) return;
    const r = e.currentTarget.getBoundingClientRect();
    if (disabled || busy || e.button !== 0 || e.clientY < r.top || e.clientY > r.bottom) return cancelDrag();
    grab.current = null;
    if (!g.moved) {
      // Capturing on the strip retargets the native click away from the active button.
      if (e.clientX >= r.left + g.box.x && e.clientX <= r.left + g.box.x + g.box.w) buttons().find(b => b.classList.contains('on'))?.click();
      return;
    }
    const mid = g.at.x + g.at.w / 2;
    const i = slots.findIndex((b) => mid <= b.x + b.w);
    const target = options[i < 0 ? options.length - 1 : i];
    if (!target || target.disabled || target.value === value) return settle(g.at, g.box);
    onChange(target.value);
    // A rejected/ignored change may never render. Never leave the thumb at an unconfirmed value.
    requestAnimationFrame(() => {
      const confirmed = placed.current;
      if (ink.current && !grab.current && confirmed && confirmed.value === value) settle(g.at, confirmed.box);
    });
  };
  const onAbort = (e: PointerEvent<HTMLDivElement>) => {
    if (grab.current?.id === e.pointerId) cancelDrag();
  };
  const btnRole = itemRole ?? (role === 'radiogroup' ? 'radio' : 'tab');
  const cls = [
    'seg',
    block ? 'seg-block' : '',
    className,
  ].filter(Boolean).join(' ');

  return (
    <div
      ref={ref}
      className={cls}
      role={role}
      aria-label={ariaLabel}
      aria-busy={busy || undefined}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerCancel={onAbort}
      onLostPointerCapture={onAbort}
    >
      {options.map((o) => {
        const isOn = o.value === value;
        const ariaState = btnRole === 'tab'
          ? { 'aria-selected': o.checked ?? isOn }
          : { 'aria-checked': o.checked ?? isOn };
        const btnCls = [
          isOn ? 'on' : '',
          o.tone ? 't-' + o.tone : '',
          o.itemProps?.className ?? '',
        ].filter(Boolean).join(' ');
        return (
          <button
            type="button"
            key={o.value}
            {...o.itemProps}
            role={btnRole}
            {...ariaState}
            disabled={disabled || o.disabled}
            className={btnCls}
            onClick={() => onChange(o.value)}
          >
            {o.label}
          </button>
        );
      })}
      <span ref={fill} className="seg-fill" aria-hidden="true" hidden />
      <span ref={ink} className="seg-ink" aria-hidden="true" hidden>
        {options.map((o, i) => (
          <span key={o.value} style={slots[i] && { left: slots[i].x, top: slots[i].y, width: slots[i].w, height: slots[i].h }}>
            {o.label}
          </span>
        ))}
      </span>
    </div>
  );
}

/** Copy never acts as a label or a second activation target. Controls keep their own accessible names. */
export function SettingRow({ title, hint, className, children }: {
  title: string; hint?: ReactNode; className?: string; children: ReactNode;
}) {
  return (
    <div className={'set-row' + (className ? ' ' + className : '')}>
      <div className="set-row-copy">
        <b>{title}</b>
        {hint && <small>{hint}</small>}
      </div>
      {children}
    </div>
  );
}

export function Card({ title, icon, extra, className, children }: { title?: ReactNode; icon?: IconName; extra?: ReactNode; className?: string; children?: ReactNode }) {
  return (
    <section className={'card ' + (className ?? '')}>
      {(title || extra) && (
        <header className="card-h">
          {title && <h3>{icon && <Icon name={icon} size={17} />}{title}</h3>}
          {extra && <div className="card-x">{extra}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

/** Unified clipboard button with 1.5s '已复制' / green-check feedback across buttons, links and icon buttons. */
export function CopyButton({
  text,
  label = '复制',
  copiedLabel = '已复制',
  variant = 'btn',
  icon,
  disabled = false,
  className = '',
  onError,
}: {
  text: string;
  label?: string;
  copiedLabel?: string;
  variant?: 'btn' | 'link' | 'icon' | 'menu';
  icon?: IconName;
  disabled?: boolean;
  className?: string;
  onError?: () => void;
}) {
  const { state, copy } = useClipboardCopy(1500);

  const handleCopy = async () => {
    if (disabled || !text) return;
    await copy(text, onError);
  };

  if (variant === 'icon') {
    const hint = state === 'ok' ? copiedLabel : state === 'fail' ? '复制失败' : label;
    return (
      <IconButton
        icon={state === 'ok' ? 'check' : icon ?? 'copy'}
        label={label}
        hint={hint}
        className={[state === 'ok' && 'is-copied', className].filter(Boolean).join(' ')}
        disabled={disabled || !text}
        onClick={() => void handleCopy()}
      />
    );
  }

  const cur = state === 'ok' ? copiedLabel : state === 'fail' ? '复制失败' : label;
  const caption = <StableText current={cur} items={[label, copiedLabel, '复制失败']} />;
  if (variant === 'menu') {
    return (
      <MenuItem icon={state === 'ok' ? 'check' : icon ?? 'copy'} data-keep-menu-open="" disabled={disabled || !text} onClick={() => void handleCopy()}>
        {caption}
      </MenuItem>
    );
  }
  const cls = [variant === 'link' ? 'link-btn' : 'btn sm', className].filter(Boolean).join(' ');
  return (
    <button type="button" className={cls} data-keep-menu-open="" disabled={disabled || !text} onClick={() => void handleCopy()}>
      {icon && <Icon name={state === 'ok' ? 'check' : icon} size={14} />}
      {caption}
    </button>
  );
}

/** Single unified empty-state placeholder across cards, tables and dialogs. */
export function Empty({
  title,
  hint,
  icon,
  className = '',
  children,
}: {
  title?: ReactNode;
  hint?: ReactNode;
  icon?: IconName;
  className?: string;
  children?: ReactNode;
}) {
  const rich = !!(icon || hint);
  const cls = ['empty', rich ? 'has-detail' : '', className].filter(Boolean).join(' ');
  return (
    <div className={cls}>
      {icon && (
        <span className="empty-mark" aria-hidden="true">
          <Icon name={icon} size={24} />
        </span>
      )}
      {rich ? (
        <>
          <b>{title ?? children}</b>
          {hint && <small>{hint}</small>}
        </>
      ) : (
        title ?? children
      )}
    </div>
  );
}

export function useSize<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [size, setSize] = useState({ w: 0, h: 0 });
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const commit = () => {
      const w = Math.round(el.clientWidth);
      const h = Math.round(el.clientHeight);
      setSize((old) => (old.w === w && old.h === h ? old : { w, h }));
    };
    const measure = () => {
      // Skip intermediate frame relayouts while the sidebar width glides;
      // commit once on 'kat-sidebar-settled' right as the 200ms transition lands.
      if (document.documentElement.dataset.sidebarAnimating) return;
      commit();
    };
    commit();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    window.addEventListener('kat-sidebar-settled', commit);
    return () => {
      window.removeEventListener('kat-sidebar-settled', commit);
      ro.disconnect();
    };
  }, []);
  return [ref, size] as const;
}

/** Unified display-order selector shared by Nodes and Policies pages. */
interface SelectOption<T extends string = string> {
  value: T;
  label: string;
  /** Quiet second text; read only for the current option or while the list is open. */
  hint?: () => string | null | undefined;
  disabled?: boolean;
  /** Runs instead of selecting; set apart at the end of the list. */
  action?: () => void;
}

/**
 * First-class native Kat dropdown combobox (zero browser <select> element, so
 * WebView2 can never spawn a conflicting native OS popup over our popover).
 */
export function Select<T extends string = string>({
  value,
  onChange,
  options,
  className = 'inp',
  id,
  disabled = false,
  ariaLabel,
  ariaInvalid,
  ariaDescribedBy,
  placeholder = '',
  trigger,
  tipText,
  beside = false,
  live = true,
}: {
  value: T;
  onChange: (next: T) => void;
  options: readonly SelectOption<T>[];
  className?: string;
  id?: string;
  disabled?: boolean;
  ariaLabel?: string;
  ariaInvalid?: boolean;
  ariaDescribedBy?: string;
  placeholder?: string;
  /** Replaces the field look with this content; the class name styles it. */
  trigger?: ReactNode;
  tipText?: string;
  /** Opens to the right of the control. */
  beside?: boolean;
  /** Arrow keys change a closed select at once. Off where each change reroutes traffic. */
  live?: boolean;
}) {
  const listId = useId();
  const btnRef = useRef<HTMLButtonElement>(null);
  const { open, value: pos, show, close: dismiss, closing, release } = usePopup<NonNullable<ReturnType<typeof measureDropdown>>>();
  const popRef = usePopupMotion(pos?.up, closing, release);
  // Kept by value: a live list may reorder or drop items while it is open.
  const [activeValue, setActiveValue] = useState<T | undefined>();

  const selectedIndex = options.findIndex((o) => o.value === value);
  const active = open ? options.findIndex((o) => o.value === activeValue) : -1;
  const setActive = (i: number) => setActiveValue(options[i]?.value);
  const selected = options[selectedIndex];
  const selectedHint = selected?.hint?.();
  const selectedLabel = selected ? selected.label + (selectedHint ? ` · ${selectedHint}` : '') : placeholder || (options[0]?.label ?? '');

  const close = useCallback((refocus = false) => {
    dismiss();
    if (refocus && btnRef.current?.isConnected) {
      btnRef.current.focus({ preventScroll: true });
    }
  }, [dismiss]);

  const openMenu = useCallback(() => {
    const el = btnRef.current;
    if (!el || disabled || !options.length) return;
    const measured = measureDropdown(el, { gap: 5, margin: 10, minBelow: 180, minMaxH: 112, capMaxH: 296, minWidth: options.some((o) => o.hint) ? 264 : beside ? 148 : 168, beside });
    if (!measured) return;
    show(measured);
    setActive(selectedIndex >= 0 ? selectedIndex : Math.max(0, options.findIndex((o) => !o.disabled)));
  }, [disabled, options, selectedIndex, beside, show]);

  useEffect(() => {
    if (disabled) dismiss();
  }, [disabled, dismiss]);

  useDismissablePopup(open, btnRef, popRef, () => close(false));

  useEffect(() => {
    if (!open) return;
    const onScroll = (e: Event) => {
      if (e.target instanceof Node && popRef.current?.contains(e.target)) return;
      close(false);
    };
    document.addEventListener('scroll', onScroll, true);
    return () => document.removeEventListener('scroll', onScroll, true);
  }, [open, close]);

  useLayoutEffect(() => {
    if (!open) return;
    if (!btnRef.current?.isConnected) {
      dismiss();
      return;
    }
    popRef.current?.querySelector<HTMLElement>('.kat-opt.active')?.scrollIntoView({ block: 'nearest' });
  }, [open, active]);

  const step = (from: number, dir: 1 | -1) => {
    for (let i = from + dir; i >= 0 && i < options.length; i += dir) {
      if (!options[i].disabled) return i;
    }
    return from;
  };

  const commit = (idx: number) => {
    const opt = options[idx];
    if (!opt || opt.disabled) return;
    close(true);
    if (opt.action) opt.action();
    else if (opt.value !== value) onChange(opt.value);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLButtonElement>) => {
    if (disabled || !options.length) return;
    if (!open) {
      if (e.key === ' ' || e.key === 'Enter' || e.key === 'F4' || ((e.altKey || !live) && (e.key === 'ArrowDown' || e.key === 'ArrowUp'))) {
        e.preventDefault();
        openMenu();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        const next = step(selectedIndex, 1);
        if (next >= 0 && next !== selectedIndex) onChange(options[next].value);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        const prev = step(selectedIndex < 0 ? options.length : selectedIndex, -1);
        if (prev >= 0 && prev !== selectedIndex) onChange(options[prev].value);
      }
      return;
    }
    const handled = () => {
      e.preventDefault();
      e.stopPropagation();
    };
    switch (e.key) {
      case 'ArrowDown':
        handled();
        setActive(step(active, 1));
        return;
      case 'ArrowUp':
        handled();
        if (e.altKey) commit(active);
        else setActive(step(active, -1));
        return;
      case 'Home':
        handled();
        setActive(step(-1, 1));
        return;
      case 'End':
        handled();
        setActive(step(options.length, -1));
        return;
      case 'PageDown':
        handled();
        setActive(Math.min(options.length - 1, active + 8));
        return;
      case 'PageUp':
        handled();
        setActive(Math.max(0, active - 8));
        return;
      case 'Enter':
      case ' ':
        handled();
        commit(active);
        return;
      case 'Escape':
        handled();
        close(true);
        return;
      case 'Tab':
        close(false);
        return;
    }
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const ch = e.key.toLowerCase();
      const n = options.length;
      for (let k = 1; k <= n; k++) {
        const i = (active + k) % n;
        if (!options[i].disabled && options[i].label.trim().toLowerCase().startsWith(ch)) {
          handled();
          setActive(i);
          return;
        }
      }
    }
  };

  return (
    <>
      <button
        ref={btnRef}
        id={id}
        type="button"
        role="combobox"
        className={trigger === undefined ? `${className} kat-select` : className}
        disabled={disabled}
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listId : undefined}
        aria-activedescendant={active >= 0 ? `${listId}-${active}` : undefined}
        aria-invalid={ariaInvalid}
        aria-describedby={ariaDescribedBy}
        data-open={open ? '' : undefined}
        onClick={() => (open ? close(true) : openMenu())}
        onKeyDown={onKeyDown}
        {...tip(tipText)}
      >
        {trigger ?? <span className="kat-select-label">{selectedLabel}</span>}
      </button>
      {pos && createPortal(
        <div
          ref={popRef}
          inert={closing}
          aria-hidden={closing || undefined}
          id={listId}
          className={'kat-pop' + (closing ? ' kat-leaving' : '')}
          role={closing ? undefined : 'listbox'}
          aria-label={ariaLabel}
          style={{
            left: pos.left,
            top: pos.top,
            bottom: pos.bottom,
            width: pos.width,
            minWidth: pos.width,
            maxHeight: pos.maxHeight,
            maxWidth: window.innerWidth - pos.left - 10,
          }}
        >
          {options.map((o, i) => {
            const hint = o.hint?.();
            return (
            <button
              key={o.value}
              id={`${listId}-${i}`}
              type="button"
              tabIndex={-1}
              role="option"
              aria-selected={i === selectedIndex}
              disabled={o.disabled}
              className={'kat-opt' + (o.action ? ' is-action' : '') + (i === active ? ' active' : '') + (i === selectedIndex ? ' cur' : '')}
              onMouseDown={(e) => e.preventDefault()}
              onMouseMove={(e) => {
                // Only a real move: rows scrolled under a resting pointer must not take the highlight back.
                if ((e.movementX || e.movementY) && !o.disabled && active !== i) setActive(i);
              }}
              onClick={() => commit(i)}
            >
              {i === selectedIndex && <Icon name="check" size={14} />}
              <span {...tip(o.label + (hint ? ` → ${hint}` : ''), true)}>{o.label}</span>
              {hint && <em>{hint}</em>}
              {o.action && <Icon name="chevRight" size={13} />}
            </button>
            );
          })}
        </div>,
        document.body,
      )}
    </>
  );
}

const DISPLAY_SORT_OPTIONS: readonly SelectOption<DisplaySort>[] = [
  { value: 'config', label: '配置顺序' },
  { value: 'latency', label: '按延迟' },
  { value: 'name', label: '按名称' },
];

export function DisplaySortSelect({
  value,
  onChange,
  ariaLabel,
  className,
}: {
  value: DisplaySort;
  onChange: (next: DisplaySort) => void;
  className?: string;
  ariaLabel: string;
}) {
  return (
    <Select
      ariaLabel={ariaLabel}
      value={value}
      onChange={onChange}
      options={DISPLAY_SORT_OPTIONS}
      className={className}
    />
  );
}

/** Unified up/down row reorder icon buttons shared across Rules, Policies and DNS servers. */
export function MoveButtons({
  subject,
  index,
  count,
  disabled = false,
  onMove,
}: {
  subject: string;
  index: number;
  count: number;
  disabled?: boolean;
  onMove: (dir: -1 | 1) => void;
}) {
  const upLabel = '上移' + subject;
  const downLabel = '下移' + subject;
  return (
    <>
      <IconButton icon="chevUp" label={upLabel} disabled={disabled || index <= 0} onClick={() => onMove(-1)} />
      <IconButton icon="chevDown" label={downLabel} disabled={disabled || index >= count - 1} onClick={() => onMove(1)} />
    </>
  );
}

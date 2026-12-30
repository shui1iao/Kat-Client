import { useExitFrame } from '../lib/exitGhost';
import { createPortal } from 'react-dom';
import { Children, cloneElement, createContext, isValidElement, useContext, useLayoutEffect, useEffect, useId, useRef, useState, type ReactElement, type ReactNode } from 'react';
import { CopyButton, Select, StableText, IconButton } from './ui';
import { errorText } from '../lib/errors';
import type { DocumentSession } from '../client/session';
import { comeFromPress } from '../lib/continuity';

const FieldErrorsContext = createContext<Record<string, string>>({});
export const EditorSessionContext = createContext<DocumentSession | null>(null);

const openDialogs = () => [...document.querySelectorAll('[role="dialog"]:not(.kat-leaving *), [role="alertdialog"]:not(.kat-leaving *)')];

export function Modal({
  title,
  close,
  children,
  save,
  busy = false,
  wide = false,
  size = 'md',
  saveLabel = '保存',
  saveLabelItems,
  danger = false,
  headerExtra,
  footnote,
  footerLeft,
  footerExtra,
  className = '',
  maskClassName = '',
  closeWhileBusy = false,
  fieldErrors = {},
  readOnly = false,
  closable = true,
  hideCancel = false,
  noFieldset = false,
  role = 'dialog',
  closeLabel = '取消',
  busyLabel = '处理中',
  saveDisabled = false,
}: {
  saveDisabled?: boolean;
  readOnly?: boolean;
  closable?: boolean;
  hideCancel?: boolean;
  noFieldset?: boolean;
  role?: 'dialog' | 'alertdialog';
  maskClassName?: string;
  closeLabel?: string;
  busyLabel?: string;
  fieldErrors?: Record<string, string>;
  size?: 'sm' | 'md';
  className?: string;
  closeWhileBusy?: boolean;
  headerExtra?: ReactNode;
  footnote?: ReactNode;
  footerLeft?: ReactNode;
  footerExtra?: ReactNode;
  title: string;
  close?: () => void;
  children: ReactNode;
  save?: () => void;
  busy?: boolean;
  wide?: boolean;
  saveLabel?: string;
  saveLabelItems?: string[];
  danger?: boolean;
}) {
  const session = useContext(EditorSessionContext);
  const nonEditing = readOnly || !closable;
  useLayoutEffect(() => (nonEditing ? undefined : session?.beginEntityEdit()), [session, nonEditing]);

  const content = Children.toArray(children);

  const exitFrame = useExitFrame<HTMLDivElement>();
  const ref = useRef<HTMLElement>(null);
  useLayoutEffect(() => comeFromPress(ref.current), []);
  const closeRef = useRef(close);
  closeRef.current = close;

  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    const el = ref.current;
    (
      el?.querySelector<HTMLElement>(
        'input:not(:disabled),textarea:not(:disabled),.kat-select:not(:disabled),footer button:not(:disabled)',
      ) ?? el
    )?.focus();
    return () => {
      if (opener?.isConnected) opener.focus();
    };
  }, []);

  // A button that is disabled or removed under the focus leaves it nowhere; the window still answers the keyboard.
  useEffect(() => {
    const lost = (e: KeyboardEvent) => {
      const el = ref.current;
      if (!el || document.activeElement !== document.body || el !== openDialogs().at(-1)) return;
      el.focus();
      if (e.key !== 'Escape' && e.key !== 'Tab') return;
      e.preventDefault();
      el.dispatchEvent(new KeyboardEvent('keydown', { key: e.key, shiftKey: e.shiftKey, bubbles: true, cancelable: true }));
    };
    document.addEventListener('keydown', lost);
    return () => document.removeEventListener('keydown', lost);
  }, []);

  const hasFooter = !!(footerLeft || footerExtra || footnote || (closable && !hideCancel && close) || save);

  return createPortal(
    <div
      ref={exitFrame}
      className={'modal-mask' + (maskClassName ? ' ' + maskClassName : '')}
      role={!closable ? 'status' : undefined}
      aria-live={!closable ? 'polite' : undefined}
    >
      <section
        ref={ref}
        tabIndex={-1}
        aria-modal="true"
        role={role}
        aria-label={title}
        className={'modal' + (wide ? ' wide' : ' modal-' + size) + (className ? ' ' + className : '')}
        onKeyDown={(e) => {
          const el = ref.current;
          if (!el || el !== openDialogs().at(-1) || e.nativeEvent.isComposing || e.defaultPrevented) return;
          if (closable && e.key === 'Escape' && !document.querySelector('.kat-pop:not(.kat-leaving), .rule-judge-pop:not(.kat-leaving)')) {
            e.preventDefault();
            e.stopPropagation();
            if (!busy || closeWhileBusy) closeRef.current?.();
          }
          if (e.key === 'Tab') {
            const items = [
              ...el.querySelectorAll<HTMLElement>(
                'button:not(:disabled),input:not(:disabled),textarea:not(:disabled),summary,[tabindex="0"]',
              ),
            ].filter((x) => x.getClientRects().length);
            if (!items.length) {
              e.preventDefault();
              el.focus();
              return;
            }
            const i = items.indexOf(document.activeElement as HTMLElement);
            if ((e.shiftKey && i <= 0) || (!e.shiftKey && (i < 0 || i === items.length - 1))) {
              e.preventDefault();
              items[e.shiftKey ? items.length - 1 : 0].focus();
            }
          }
        }}
      >
        <header>
          <h3>{title}</h3>
          {headerExtra && (
            <fieldset className="modal-tools" disabled={busy}>
              {headerExtra}
            </fieldset>
          )}
          {closable && close && (
            <IconButton icon="x" label={nonEditing ? '关闭' : '关闭编辑'} disabled={busy && !closeWhileBusy} onClick={close} />
          )}
        </header>
        <FieldErrorsContext.Provider value={fieldErrors}>
          <div className="form">
            {noFieldset || !closable ? content : <fieldset className="form-set" disabled={busy}>{content}</fieldset>}
          </div>
        </FieldErrorsContext.Provider>
        {hasFooter && (
          <footer>
            {footerLeft && <div className="modal-foot-left">{footerLeft}</div>}
            {footnote && <small className="modal-note">{footnote}</small>}
            {closable && !hideCancel && close && (
              <button type="button" className="btn" disabled={busy && !closeWhileBusy} onClick={close}>
                <StableText
                  current={busy && closeWhileBusy ? '后台继续' : closeLabel}
                  items={closeWhileBusy ? [closeLabel, '后台继续'] : [closeLabel]}
                />
              </button>
            )}
            {footerExtra}
            {save && (
              <button
                type="button"
                className={danger ? 'btn primary danger' : 'btn primary'}
                disabled={busy || saveDisabled}
                onClick={save}
              >
                <StableText current={busy ? busyLabel : saveLabel} items={saveLabelItems ?? [saveLabel, busyLabel]} />
              </button>
            )}
          </footer>
        )}
      </section>
    </div>,
    document.body,
  );
}

export function Field({ label, className, children }: { label: string; className?: string; children: ReactNode }) {
  const id = useId();
  const error = useContext(FieldErrorsContext)[label];
  const child = Children.map(children, (child) => {
    if (!isValidElement(child)) return child;
    if (child.type === Select) {
      return cloneElement(child as ReactElement<any>, {
        id,
        ariaLabel: (child.props as any).ariaLabel ?? label,
        ariaInvalid: error ? true : (child.props as any).ariaInvalid,
        ariaDescribedBy: error ? id + '-error' : (child.props as any).ariaDescribedBy,
      });
    }
    if (typeof child.type === 'string' && ['input', 'textarea'].includes(child.type)) {
      return cloneElement(child as ReactElement<any>, {
        id,
        'aria-label': (child.props as any)['aria-label'] ?? label,
        'aria-invalid': error ? true : (child.props as any)['aria-invalid'],
        'aria-describedby': error ? id + '-error' : (child.props as any)['aria-describedby'],
      });
    }
    return child;
  });
  return (
    <div className={'editor-field' + (className ? ' ' + className : '')}>
      <label htmlFor={id}>{label}</label>
      {child}
      {error && (
        <small id={id + '-error'} className="field-error" role="alert">
          {error}
        </small>
      )}
    </div>
  );
}

export function Secret({
  label,
  value,
  onChange,
  placeholder,
  multiline = false,
  hideEmptyActions = false,
  defaultVisible = false,
  invalid = false,
  errorText: fieldErr,
  errorId,
  onCopyError,
}: {
  label: string;
  value: string;
  onChange: (s: string) => void;
  placeholder?: string;
  multiline?: boolean;
  hideEmptyActions?: boolean;
  defaultVisible?: boolean;
  invalid?: boolean;
  errorText?: string;
  errorId?: string;
  onCopyError?: () => void;
}) {
  const [show, setShow] = useState(defaultVisible);
  const [message, setMessage] = useState('');
  const showActions = !hideEmptyActions || value.length > 0;

  return (
    <Field label={label}>
      <div className="secret-input">
        {multiline ? (
          <textarea
            className={'inp secret-area' + (show ? '' : ' concealed') + (invalid ? ' field-invalid' : '')}
            autoComplete="off"
            spellCheck={false}
            aria-label={label}
            aria-invalid={invalid || undefined}
            aria-describedby={fieldErr && errorId ? errorId : undefined}
            placeholder={placeholder}
            value={value}
            onChange={(e) => onChange(e.target.value)}
          />
        ) : (
          <input
            className={'inp' + (invalid ? ' field-invalid' : '')}
            autoComplete="off"
            spellCheck={false}
            aria-label={label}
            aria-invalid={invalid || undefined}
            aria-describedby={fieldErr && errorId ? errorId : undefined}
            placeholder={placeholder}
            type={show ? 'text' : 'password'}
            value={value}
            onChange={(e) => onChange(e.target.value)}
          />
        )}
        {showActions && (
          <div className="secret-actions">
            <IconButton
              icon={show ? 'eyeOff' : 'eye'}
              label={(show ? '隐藏' : '显示') + label}
              hint={show ? '隐藏' : '显示'}
              onClick={() => setShow(!show)}
            />
            <CopyButton
              variant="icon"
              text={value}
              label={'复制' + label}
              disabled={!value}
              onError={() => {
                if (onCopyError) onCopyError();
                else setMessage('复制失败');
              }}
            />
          </div>
        )}
        {message && <small>{message}</small>}
      </div>
      {fieldErr && (
        <small id={errorId} className="subscription-field-error">
          {fieldErr}
        </small>
      )}
    </Field>
  );
}

export function LocalError({
  text,
  inset = false,
  spaced = false,
  raw = false,
}: {
  text?: string | null;
  inset?: boolean;
  spaced?: boolean;
  raw?: boolean;
}) {
  if (!text) return null;
  const cls = ['form-error', inset ? 'is-inset' : '', spaced ? 'is-spaced' : ''].filter(Boolean).join(' ');
  return (
    <div className={cls} role="alert">
      {raw ? text : errorText(text)}
    </div>
  );
}

export function RawJsonToggle({ active, onToggle }: { active: boolean; onToggle: () => void }) {
  return (
    <button type="button" className="btn sm" onClick={onToggle}>
      <StableText current={active ? '表单' : '高级原文'} items={['高级原文', '表单']} />
    </button>
  );
}

export function RawJsonField({
  label,
  value,
  onChange,
}: {
  label: string;
  value: string;
  onChange: (next: string) => void;
}) {
  return (
    <Field label={label} className="raw-object-field">
      <textarea className="inp raw-object" value={value} onChange={(e) => onChange(e.target.value)} />
    </Field>
  );
}

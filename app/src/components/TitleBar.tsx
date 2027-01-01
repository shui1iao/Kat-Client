import { memo, useRef } from 'react';
import { useResetHover } from '../lib/useResetHover';
import { Icon } from './Icon';
import { tip } from './Tooltip';
import type { Theme } from '../lib/theme';
import { host } from '../client/ipc';
import type { Client } from '../client/useClient';

/** Primary-button drag on an empty chrome area moves the window; double click maximizes. */
export function useWindowDrag(c: Client) {
  return (e: React.MouseEvent<HTMLElement>) => {
    if (e.button !== 0 || !c.hasHost || c.busy.has('window')) return;
    const target = e.target;
    if (target instanceof Element && target.closest('.winbtns,button,a,input,select,textarea,[contenteditable]')) return;
    e.preventDefault();
    void c.run('window', () => host('window_action', { action: e.detail === 2 ? 'maximize' : 'drag' }));
  };
}

export function WindowButtons({
  disabled = false,
  closeLabel = '关闭窗口',
  onMinimize,
  onMaximize,
  onClose,
}: {
  disabled?: boolean;
  closeLabel?: string;
  onMinimize: () => void;
  onMaximize: () => void;
  onClose: () => void;
}) {
  // WebView2 can retain :hover when the HWND disappears before pointerleave.
  // Only a real pointer event over the caption can arm hover again. Don't blur
  // the focused element: keyboard navigation has its own focus indicator.
  const keys = useRef<HTMLDivElement>(null);
  const reset = () => keys.current?.removeAttribute('data-pointer');
  useResetHover(reset);
  return (
    <div className="winbtns" ref={keys}
      onPointerMove={e => {
        if (e.pointerType !== 'touch' && !e.buttons && !e.currentTarget.hasAttribute('data-pointer')) {
          e.currentTarget.setAttribute('data-pointer', '');
        }
      }}
      onPointerLeave={reset} onPointerCancel={reset}>
      <button type="button" {...tip('最小化')} aria-label="最小化" disabled={disabled} onClick={() => { reset(); onMinimize(); }}>
        <svg width="13" height="13" viewBox="0 0 10 10" aria-hidden="true">
          <path d="M0 5.5h10" stroke="currentColor" />
        </svg>
      </button>
      <button type="button" {...tip('最大化')} aria-label="最大化" disabled={disabled} onClick={onMaximize}>
        <svg width="13" height="13" viewBox="0 0 10 10" aria-hidden="true">
          <rect x=".5" y=".5" width="9" height="9" rx="1" fill="none" stroke="currentColor" />
        </svg>
      </button>
      <button type="button" className="close" {...tip(closeLabel)} aria-label="关闭窗口" disabled={disabled} onClick={() => { reset(); onClose(); }}>
        <svg width="13" height="13" viewBox="0 0 10 10" aria-hidden="true">
          <path d="M.5.5l9 9M9.5.5l-9 9" stroke="currentColor" />
        </svg>
      </button>
    </div>
  );
}

export const TitleBar = memo(function TitleBar({
  c,
  title,
  onTheme,
}: {
  c: Client;
  title?: string;
  onTheme?: (next: Theme) => void;
}) {
  const action = (act: string) => void c.run('window', () => host('window_action', { action: act }));
  const drag = useWindowDrag(c);

  return (
    <header className="titlebar" onMouseDown={drag}>
      <div className="titlebar-heading">
        {title && <h1 className="page-title">{title}</h1>}
      </div>
      <span className="list-pause-status" role="status">已暂停</span>
      <div className="titlebar-spacer" />
      {onTheme && (
        // The style sheet shows the glyph for the theme in use, also when Windows changes it.
        <button
          type="button"
          className="theme-key"
          aria-label="切换深浅色"
          {...tip('切换深浅色')}
          onClick={() => onTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark')}
        >
          <Icon name="moon" size={16} />
          <Icon name="sun" size={16} />
        </button>
      )}
      <WindowButtons
        disabled={!c.hasHost || c.busy.has('window')}
        closeLabel={c.desktop?.preferences?.close_action === 'quit' ? '恢复网络并退出' : '关闭到托盘'}
        onMinimize={() => action('minimize')}
        onMaximize={() => action('maximize')}
        onClose={() => action('close')}
      />
    </header>
  );
});

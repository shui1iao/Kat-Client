import { forwardRef, useDeferredValue, useEffect, useImperativeHandle, useMemo, useRef, useState } from 'react';
import { yamlHighlightRanges } from '../client/yaml';
import type { DocumentFormat } from '../client/types';

const CODE_LINE_HEIGHT = 22;
const OVERSCAN = 40;
const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function highlightChunk(src: string, format: DocumentFormat): string {
  if (!src) return '\n';
  if (format !== 'json') {
    let out = '';
    let last = 0;
    for (const r of yamlHighlightRanges(src)) {
      if (r.start < last) continue;
      out += esc(src.slice(last, r.start)) + `<span class="tk-${r.kind}">${esc(src.slice(r.start, r.end))}</span>`;
      last = r.end;
    }
    return out + esc(src.slice(last)) + '\n';
  }
  const re = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?)/g;
  let out = '';
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src))) {
    out += esc(src.slice(last, m.index));
    const cls = m[2] ? 'tk-k' : m[1] ? 'tk-s' : m[3] ? 'tk-b' : 'tk-n';
    out += `<span class="${cls}">${esc(m[1] ?? m[0])}</span>` + (m[2] ?? '');
    last = re.lastIndex;
  }
  return out + esc(src.slice(last)) + '\n';
}

export interface CodeWorkbenchHandle {
  scrollToLine: (lineIndex: number, focus?: boolean, placement?: 'context' | 'section') => void;
}

export const CodeWorkbench = forwardRef<
  CodeWorkbenchHandle,
  {
    value: string;
    format: DocumentFormat;
    readOnly?: boolean;
    disabled?: boolean;
    onChange?: (next: string) => void;
    highlightLine?: number | null;
    errorLine?: number | null;
    ariaLabel: string;
    className?: string;
  }
>(function CodeWorkbench(
  {
    value,
    format,
    readOnly = false,
    disabled = false,
    onChange,
    highlightLine = null,
    errorLine = null,
    ariaLabel,
    className = '',
  },
  ref,
) {
  const wrap = useRef<HTMLDivElement>(null);
  const ta = useRef<HTMLTextAreaElement>(null);
  const [viewportH, setViewportH] = useState(520);
  const [anchorLine, setAnchorLine] = useState(0);

  const lines = useMemo(() => (value ? value.split('\n') : ['']), [value]);
  const totalLines = lines.length;

  useEffect(() => {
    const el = wrap.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const update = () => {
      const h = el.clientHeight;
      if (h > 0) setViewportH(h);
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const sync = () => {
    const t = ta.current;
    const w = wrap.current;
    if (!t || !w) return;
    const top = t.scrollTop;
    w.style.setProperty('--sy', `${-top}px`);
    w.style.setProperty('--sx', `${-t.scrollLeft}px`);
    const topLine = Math.max(0, Math.floor(top / CODE_LINE_HEIGHT));
    if (Math.abs(topLine - anchorLine) >= Math.floor(OVERSCAN / 2)) {
      setAnchorLine(topLine);
    }
  };

  useEffect(() => {
    const t = ta.current;
    const w = wrap.current;
    if (!t || !w) return;
    const top = t.scrollTop;
    w.style.setProperty('--sy', `${-top}px`);
    w.style.setProperty('--sx', `${-t.scrollLeft}px`);
    setAnchorLine(Math.max(0, Math.floor(top / CODE_LINE_HEIGHT)));
  }, [totalLines, format]);

  useImperativeHandle(
    ref,
    () => ({
      scrollToLine(lineIndex: number, focus = false, placement = 'context') {
        const t = ta.current;
        if (!t || lineIndex < 0 || lineIndex >= lines.length) return;
        const rowTop = lineIndex * CODE_LINE_HEIGHT;
        let targetTop = Math.max(0, rowTop - Math.max(60, Math.floor(viewportH / 3)));
        if (placement === 'section') {
          // These shortcuts point into one continuous file. Don't move an
          // already visible line or leave partial rows after a long jump.
          const height = t.clientHeight;
          const y = rowTop - t.scrollTop;
          const contextRows = Math.floor(height / (3 * CODE_LINE_HEIGHT));
          targetTop = y >= 0 && y + CODE_LINE_HEIGHT <= height
            ? t.scrollTop : Math.max(0, rowTop - contextRows * CODE_LINE_HEIGHT);
        }
        if (focus && !readOnly) {
          let offset = 0;
          for (let i = 0; i < lineIndex; i++) offset += lines[i].length + 1;
          t.focus({ preventScroll: true });
          t.setSelectionRange(offset + Math.min(2, lines[lineIndex].length), offset + Math.min(2, lines[lineIndex].length));
        }
        t.scrollTop = targetTop;
        // Near the end of a file the browser clamps the requested scroll.
        const actualTop = t.scrollTop;
        const w = wrap.current;
        if (w) {
          w.style.setProperty('--sy', `${-actualTop}px`);
          w.style.setProperty('--sx', `${-t.scrollLeft}px`);
        }
        setAnchorLine(Math.max(0, Math.floor(actualTop / CODE_LINE_HEIGHT)));
      },
    }),
    [lines, readOnly, viewportH],
  );

  const visibleCount = Math.ceil(viewportH / CODE_LINE_HEIGHT) + 2;
  const startLine = Math.max(0, anchorLine - OVERSCAN);
  const endLine = Math.min(totalLines, anchorLine + visibleCount + OVERSCAN);

  const visibleSlice = useMemo(
    () => lines.slice(startLine, endLine).join('\n'),
    [lines, startLine, endLine],
  );
  // Colouring the YAML view is optional work. Until it catches up, show
  // the exact new text in the same line boxes, never the previous document.
  const coloured = useDeferredValue(visibleSlice, '');
  const html = useMemo(() => format !== 'json' && coloured !== visibleSlice
    ? esc(visibleSlice) + '\n'
    : highlightChunk(visibleSlice, format), [coloured, visibleSlice, format]);
  const vy = startLine * CODE_LINE_HEIGHT;

  const lineNumbers = useMemo(() => {
    const arr: number[] = [];
    for (let i = startLine; i < endLine; i++) arr.push(i);
    return arr;
  }, [startLine, endLine]);

  return (
    <div
      className={'editor' + (readOnly ? ' is-readonly' : '') + (className ? ' ' + className : '')}
      ref={wrap}
      style={{ '--vy': `${vy}px` } as React.CSSProperties}
    >
      <div className="gutter" aria-hidden="true">
        <div className="g-in">
          {lineNumbers.map((i) => (
            <div key={i} className={'num ' + (i === errorLine ? 'err' : i === highlightLine ? 'hl' : '')}>
              {i + 1}
            </div>
          ))}
        </div>
      </div>
      <div className="code">
        {highlightLine != null && <div className="line-hl" style={{ top: `calc(var(--code-inset, 12px) + ${highlightLine * CODE_LINE_HEIGHT}px)` }} />}
        {errorLine != null && <div className="line-hl err" style={{ top: `calc(var(--code-inset, 12px) + ${errorLine * CODE_LINE_HEIGHT}px)` }} />}
        <pre aria-hidden="true" dangerouslySetInnerHTML={{ __html: html }} />
        <textarea
          ref={ta}
          value={value}
          readOnly={readOnly}
          disabled={disabled}
          spellCheck={false}
          onScroll={sync}
          onChange={readOnly ? undefined : (e) => onChange?.(e.target.value)}
          aria-label={ariaLabel}
          wrap="off"
        />
      </div>
    </div>
  );
});

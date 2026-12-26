import { useEffect, useMemo, useRef, useState } from 'react';
import { LocalError, Modal } from './Editors';
import { CodeWorkbench, type CodeWorkbenchHandle } from './CodeWorkbench';
import { CopyButton, SearchInput } from './ui';
import { Icon } from './Icon';
import { core } from '../client/ipc';
import { shortDateTimeStr, showBytes } from '../client/display';
import { errorText } from '../lib/errors';
import type { FullSubscription, SubscriptionReadReply } from '../client/types';

export function SubscriptionViewer({
  s,
  close,
}: {
  s: FullSubscription;
  close: () => void;
}) {
  const [data, setData] = useState<SubscriptionReadReply | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');
  const [matchIdx, setMatchIdx] = useState(0);
  const editorRef = useRef<CodeWorkbenchHandle>(null);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    setError('');
    core<SubscriptionReadReply>('subscription.read', { id: s.id })
      .then((res) => {
        if (alive) setData(res);
      })
      .catch((e) => {
        if (alive) setError(errorText(e));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [s.id]);

  const content = data ? (data.has_raw ? data.raw : data.snapshot_yaml) : '';
  const truncated = data?.has_raw ? data.raw_truncated : data?.snapshot_truncated;
  const visibleBytes = useMemo(() => truncated ? new TextEncoder().encode(content).byteLength : 0, [content, truncated]);
  const lines = useMemo(() => (content ? content.split('\n') : []), [content]);

  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q || !lines.length) return [];
    const out: number[] = [];
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].toLowerCase().includes(q)) out.push(i);
    }
    return out;
  }, [lines, query]);

  useEffect(() => {
    setMatchIdx(0);
  }, [query, content]);

  const activeLine = matches.length ? matches[matchIdx % matches.length] : null;

  useEffect(() => {
    if (activeLine != null) editorRef.current?.scrollToLine(activeLine, false);
  }, [activeLine, matchIdx]);

  const stepMatch = (delta: number) => {
    if (!matches.length) return;
    setMatchIdx((i) => (i + delta + matches.length) % matches.length);
  };

  const counts = data?.counts;
  const metaParts = [
    data?.active ? '使用中' : '未启用',
    counts ? `${counts.outbounds} 节点 · ${counts.groups} 组 · ${counts.rules} 规则` : null,
    data?.updated ? `更新于 ${shortDateTimeStr(data.updated * 1000)}` : null,
    data?.has_raw && data.raw_bytes > 0 ? showBytes(data.raw_bytes) : null,
  ].filter(Boolean);

  return (
    <Modal
      wide
      readOnly
      className="sub-viewer-modal"
      title={`订阅文件 · ${s.name}`}
      close={close}
      closeLabel="关闭"
      headerExtra={<CopyButton text={content} label={truncated ? '复制已显示部分' : data && !data.has_raw ? '复制快照' : '复制全文'} copiedLabel="已复制" disabled={!content} />}
      footnote={metaParts.length ? metaParts.join(' · ') : (s.active !== false ? '使用中' : '未启用')}
    >
      <div className="sub-viewer-bar">
        <SearchInput
          value={query}
          onChange={setQuery}
          placeholder="搜索节点、域名、端口或规则…"
          ariaLabel="搜索订阅文件内容"
          className="sub-viewer-search-input"
        />
        {query.trim() && (
          <span className="sub-viewer-match num">
            {matches.length ? `${(matchIdx % matches.length) + 1} / ${matches.length}` : '未找到'}
          </span>
        )}
        {matches.length > 1 && (
          <div className="sub-viewer-nav">
            <button type="button" className="btn sm" onClick={() => stepMatch(-1)} aria-label="上一处匹配">
              上一处
            </button>
            <button type="button" className="btn sm" onClick={() => stepMatch(1)} aria-label="下一处匹配">
              下一处
            </button>
          </div>
        )}
      </div>

      <div className={'sub-viewer-banner' + (data && !data.has_raw ? ' warn' : '')} role="status">
        <Icon name={data && !data.has_raw ? 'info' : 'doc'} size={14} />
        <span>
          {loading
            ? '订阅原文只读。'
            : data && !data.has_raw
              ? '旧版未保留原文件，暂时显示解析快照。下次更新成功后会保存原文件。'
              : '订阅原文只读。生效内容请查看“配置”。'}
          {truncated && `仅显示前 ${showBytes(visibleBytes)}${data?.has_raw ? `，共 ${showBytes(data.raw_bytes)}` : ''}。`}
        </span>
      </div>

      <LocalError text={error} />

      {loading ? (
        <div className="sub-viewer-empty">正在读取订阅文件…</div>
      ) : error ? (
        <div className="sub-viewer-empty">无法读取订阅文件</div>
      ) : !content ? (
        <div className="sub-viewer-empty">暂无可显示的订阅内容</div>
      ) : (
        <CodeWorkbench
          ref={editorRef}
          className="sub-viewer-editor"
          value={content}
          format="yaml"
          readOnly
          highlightLine={activeLine}
          ariaLabel="订阅文件内容"
        />
      )}
    </Modal>
  );
}

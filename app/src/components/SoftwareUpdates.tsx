import { createPortal } from 'react-dom';
import { useTopNoticeAnchor } from '../lib/floating';
import { Fragment, useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { listen } from '@tauri-apps/api/event';
import { host } from '../client/ipc';
import { normalizeUpdateState } from '../client/normalize';
import { errorText } from '../lib/errors';
import type { Client } from '../client/useClient';
import { Card, Empty, SettingSwitch, StableText } from './ui';
import { Modal, LocalError } from './Editors';
import { Icon } from './Icon';
import { fullDateTimeStr, showBytes } from '../client/display';

import type { UpdateRow as Row, UpdateState as State } from '../client/types';

type Kind = Row['kind'];

/** Safe, zero-HTML lightweight Markdown renderer for Sparkle-style Release Notes. */
function renderInlineMd(text: string): ReactNode[] {
  const tokens = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return tokens.map((tok, i) => {
    if (tok.startsWith('**') && tok.endsWith('**') && tok.length > 4) {
      return <strong key={i}>{tok.slice(2, -2)}</strong>;
    }
    if (tok.startsWith('`') && tok.endsWith('`') && tok.length > 2) {
      return <code key={i}>{tok.slice(1, -1)}</code>;
    }
    return <Fragment key={i}>{tok}</Fragment>;
  });
}

function ReleaseNotesBody({ markdown }: { markdown?: string | null }) {
  const raw = (markdown ?? '').trim();
  if (!raw) {
    return <Empty>该版本未附带详细更新日志。</Empty>;
  }

  const lines = raw.split(/\r?\n/);
  const blocks: ReactNode[] = [];
  let bullets: string[] = [];

  const flushBullets = (keyPrefix: number) => {
    if (!bullets.length) return;
    blocks.push(
      <ul key={'ul-' + keyPrefix} className="sparkle-notes-list">
        {bullets.map((b, idx) => (
          <li key={idx}>{renderInlineMd(b)}</li>
        ))}
      </ul>,
    );
    bullets = [];
  };

  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (!trimmed) {
      flushBullets(idx);
      return;
    }
    if (trimmed.startsWith('# ')) {
      // Skip top-level release title since Sparkle header already shows product & version
      flushBullets(idx);
      return;
    }
    if (trimmed.startsWith('## ')) {
      flushBullets(idx);
      blocks.push(
        <h4 key={'h2-' + idx} className="sparkle-notes-h">
          {renderInlineMd(trimmed.slice(3).trim())}
        </h4>,
      );
      return;
    }
    if (trimmed.startsWith('### ')) {
      flushBullets(idx);
      blocks.push(
        <h5 key={'h3-' + idx} className="sparkle-notes-subh">
          {renderInlineMd(trimmed.slice(4).trim())}
        </h5>,
      );
      return;
    }
    if (/^[-*]\s+/.test(trimmed)) {
      bullets.push(trimmed.replace(/^[-*]\s+/, ''));
      return;
    }
    if (/^\d+\.\s+/.test(trimmed)) {
      bullets.push(trimmed.replace(/^\d+\.\s+/, ''));
      return;
    }
    flushBullets(idx);
    blocks.push(
      <p key={'p-' + idx} className="sparkle-notes-p">
        {renderInlineMd(trimmed)}
      </p>,
    );
  });
  flushBullets(lines.length);

  return <div className="sparkle-notes-content">{blocks}</div>;
}

type UpdateRun = { offer: string; step: 'download' | 'install' | 'cancel'; after: number; id: string | null };

// Time out receipt reads, not the underlying transaction. An unknown result is
// never permission to resubmit an update or to proceed with installation.
async function receipt<T>(request: Promise<T>, ms: number): Promise<T> {
  let timer: number | undefined;
  try {
    return await Promise.race([request, new Promise<never>((_, reject) => {
      timer = window.setTimeout(() => reject(new Error('未收到更新状态，请重新读取。')), ms);
    })]);
  } finally { window.clearTimeout(timer); }
}

function downloading(row: Row) {
  return row.phase === 'downloading' || row.phase === 'cancelling';
}

function updateBlocker(c: Client) {
  if (c.doc.dirty || c.doc.draftFilename || c.doc.editing)
    return '请先保存或取消草稿并关闭编辑，再重新点击更新。';
  if (c.doc.saving || c.doc.installing || c.doc.uncertain || c.kernelRestarting || c.appRestarting || c.quitCleanupPending)
    return '请等待当前操作完成，再重新点击更新。';
  return '';
}

export function useSoftwareUpdates(c: Client) {
  const [data, setData] = useState<(State & { ticket: number; tunOnly: boolean }) | null>(null);
  const [error, setError] = useState('');
  const [readError, setReadError] = useState('');
  const [working, setWorking] = useState(false);
  const [dialog, setDialog] = useState<Pick<Row, 'kind' | 'offer'> | null>(null);
  const [run, setRun] = useState<UpdateRun | null>(null);
  const active = useRef<UpdateRun | null>(null);
  const sending = useRef(false);
  const alive = useRef(true);
  const issued = useRef(0);
  const applied = useRef(0);
  const refresh = useCallback(async () => {
    const ticket = ++issued.current;
    try {
      const raw = await receipt(host<unknown>('update_state'), 4000);
      if (typeof raw !== 'object' || raw === null || !('rows' in raw) || !Array.isArray(raw.rows)) {
        throw new Error('未能读取更新状态，请重试。');
      }
      const next = normalizeUpdateState(raw);
      const tunOnly = typeof raw === 'object' && raw !== null && 'tun_only' in raw && raw.tun_only === true;
      if (!alive.current || ticket <= applied.current) return;
      applied.current = ticket;
      setReadError('');
      setData({ ...next, ticket, tunOnly });
    } catch (e) {
      if (alive.current && ticket > applied.current) setReadError(errorText(e));
    }
  }, []);

  useEffect(() => {
    alive.current = true;
    if (!c.hasHost) return;
    let stopped = false;
    let off: (() => void) | undefined;
    void listen('software-update-changed', () => void refresh()).then((f) => {
      if (stopped) f();
      else { off = f; void refresh(); }
    }).catch((e) => { if (!stopped) setError(errorText(e)); });
    const wake = () => { if (!document.hidden) void refresh(); };
    window.addEventListener('focus', wake);
    document.addEventListener('visibilitychange', wake);
    void refresh();
    return () => {
      window.removeEventListener('focus', wake);
      document.removeEventListener('visibilitychange', wake);
      stopped = true;
      alive.current = false;
      off?.();
    };
  }, [c.hasHost, refresh]);

  const transferring = data?.rows.some(r => downloading(r) || r.phase === 'installing');
  const recovering = !!((data?.confirmation.pending && !data.tunOnly) || data?.confirmation.running || data?.preparing || data?.proposal);
  const locked = working || !!run || transferring || recovering || !!data?.checking || !!readError;
  // Events are hints, not receipts. Cover lost first/last events, including a
  // check or health confirmation started by the host with no local run.
  const polling = !data || !!readError || !!run || transferring || recovering || data.checking;
  useEffect(() => {
    if (!c.hasHost) return;
    const timer = window.setInterval(() => void refresh(), polling ? 1500 : 10000);
    return () => window.clearInterval(timer);
  }, [c.hasHost, polling, refresh]);

  const fail = (e: unknown) => {
    setError(errorText(e));
    c.reportOperationError(e);
  };
  const action = async (
    command: 'update_recover' | 'update_check' | 'update_settings' | 'update_dismiss',
    params: Record<string, unknown> = {},
  ) => {
    if (sending.current || (command === 'update_check' && (active.current || locked))) return false;
    sending.current = true;
    setWorking(true);
    if (command === 'update_check' || command === 'update_recover') setError('');
    try {
      await receipt(host(command, params), 15000);
      return true;
    } catch (e) {
      setError(errorText(e));
      return false;
    } finally {
      sending.current = false;
      if (alive.current) {
        setWorking(false);
        void refresh();
      }
    }
  };

  const finish = () => {
    active.current = null;
    setRun(null);
  };
  const submit = async (offer: string, step: UpdateRun['step'], previous?: string, automatic = false) => {
    // Synchronous gate also covers double clicks and repeated React effects before the next paint.
    const attempt = { offer, step, after: Infinity, id: null };
    active.current = attempt;
    setRun(attempt);
    sending.current = true;
    setWorking(true);
    setError('');
    try {
      const command = step === 'download' ? 'update_download' : step === 'cancel' ? 'update_cancel' : 'update_install';
      const params = { offer, taskId: previous ?? null, automatic };
      const result = await receipt(host<unknown>(command, params), 8000);
      if (!alive.current || active.current !== attempt) return;
      // A retried digest can still have the previous attempt's error in flight. Only consume a
      // snapshot requested AFTER this command was accepted, even if it already finished.
      const id = step === 'cancel' ? previous ?? null : typeof result === 'string' ? result : null;
      const accepted = { offer, step, id, after: issued.current };
      active.current = accepted;
      setRun(accepted);
    } catch (e) {
      if (alive.current && active.current === attempt) {
        finish();
        fail(e);
      }
    } finally {
      sending.current = false;
      if (alive.current) {
        setWorking(false);
        void refresh();
      }
    }
  };
  const start = (row: Row) => {
    if (!row.offer || locked || sending.current || active.current || row.phase === 'checking') return;
    setDialog(null);
    const reason = updateBlocker(c);
    if (reason) return fail(reason);
    void submit(row.offer, row.downloaded ? 'install' : 'download', row.task?.id);
  };
  const canCancel = (row: Row) => row.phase === 'downloading' && !!row.offer && !working &&
    (!run || (run.step === 'download' && run.offer === row.offer));
  const cancel = (row: Row) => {
    if (!row.offer || !canCancel(row) || sending.current || active.current !== run) return;
    // Replace the run synchronously, before any final download event can auto-install.
    void submit(row.offer, 'cancel', row.task?.id);
  };
  useEffect(() => {
    if (!run || active.current !== run || !data || data.ticket <= run.after || working || sending.current || readError) return;
    const row = data.rows.find(r => run.id ? r.task?.id === run.id : r.offer === run.offer);
    const task = row?.task;
    if (run.step === 'cancel') {
      if (!row || !downloading(row)) finish();
      return;
    }
    if (run.id && (!task || task.step !== run.step || task.offer !== run.offer)) {
      finish();
      fail('本次更新任务已变化，请重新检查更新。');
      return;
    }
    if (task?.status === 'cancelled') { finish(); return; }
    if (task?.status === 'failed' || !row || row.phase === 'error') {
      finish();
      if (!data.preparing) fail(task?.message || data.error || row?.message || '更新信息已变化，请重新检查更新。');
      return;
    }
    if (task?.status === 'running' || task?.status === 'cancelling' || data.checking || row.phase === 'checking') return;
    if (run.step === 'install') {
      // Legacy snapshots may have missed the failure and already be back at
      // available+downloaded. Never submit twice or wait for a vanished phase.
      if (!task && row.phase === 'installing') return;
      finish();
      if (task?.status !== 'succeeded' && !data.preparing) fail('未能确认安装结果，请检查版本后重试。');
      return;
    }
    if (!task && downloading(row)) return;
    if (!row.downloaded || row.offer !== run.offer || row.phase !== 'downloaded' ||
      (task && (!run.id || task.status !== 'succeeded'))) {
      finish();
      fail('未能确认本次下载，未自动安装。请检查更新后重试。');
      return;
    }
    const reason = updateBlocker(c);
    if (reason || recovering) {
      finish();
      fail(reason || '请先完成上次更新确认或恢复，再重新点击更新。');
      return;
    }
    void submit(run.offer, 'install', task?.id, true);
  }, [run, data, working, recovering, readError]);

  // Keep the document held until the host actually leaves preparation. A lost
  // reply can only retry the same decision for a still-pending nonce, never a
  // second beginInstall or an acceptance after a rejected draft check.
  const answer = useRef<{ nonce: string; accepted: boolean; sending: boolean; acknowledged: boolean; after: number } | null>(null);
  const held = useRef(false);
  useLayoutEffect(() => {
    const proposal = data?.proposal;
    if (held.current && (!data?.preparing || (proposal && proposal.nonce !== answer.current?.nonce))) {
      held.current = false;
      c.doc.endInstall();
    }
    if (!proposal || !data || !proposal.nonce) return;
    if (answer.current?.nonce !== proposal.nonce) {
      let reason = updateBlocker(c);
      if (!reason && c.doc.saved !== null) {
        try {
          c.doc.beginInstall();
          held.current = true;
        } catch (e) { reason = errorText(e); }
      }
      answer.current = { nonce: proposal.nonce, accepted: !reason, sending: false, acknowledged: false, after: 0 };
      if (reason) {
        finish();
        fail(reason);
      }
    }
    const decision = answer.current;
    if (decision.sending || decision.acknowledged || data.ticket <= decision.after) return;
    decision.sending = true;
    void receipt(host('update_handoff_reply', { nonce: decision.nonce, accepted: decision.accepted }), 3000)
      .then(() => {
        decision.acknowledged = true;
        if (alive.current) void refresh();
      })
      .catch(() => {
        // A later positive snapshot must still show this proposal before retry.
        decision.after = issued.current;
      })
      .finally(() => { decision.sending = false; });
  }, [data, c.doc, refresh]);

  return { data, error: readError || error, readError, refresh, working, locked, transferring: !!run || transferring,
    start, cancel, canCancel, dialog, setDialog, action };
}

export type SoftwareUpdateController = ReturnType<typeof useSoftwareUpdates>;

const label = (kind: Kind | 'rollback' | 'rollback-core') =>
  kind.startsWith('rollback') ? '上次版本' : kind === 'client' ? '客户端' : '内核';

export function SoftwareUpdateCard({ u }: { u: SoftwareUpdateController }) {
  const d = u.data;
  const rows: Row[] = d?.rows ?? [
    { kind: 'client', current: '—', latest: null, phase: 'idle', message: '未连接', offer: null, received: 0, total: null, downloaded: false },
    { kind: 'core', current: '—', latest: null, phase: 'idle', message: '未连接', offer: null, received: 0, total: null, downloaded: false },
  ];

  return (
    <Card
      title="软件更新"
      className="software-update-card"
      extra={
        <button type="button"
          className="btn sm"
          disabled={!u.readError && (!d || u.locked)}
          onClick={() => u.readError ? void u.refresh() : void u.action('update_check')}
        >
          <StableText current={u.readError ? '重新读取' : d?.checking ? '检查中…' : '检查更新'} items={['检查更新', '检查中…', '重新读取']} />
        </button>
      }
    >
      <div className="set-row">
        <span className="set-row-copy">
          <b>自动检查更新</b>
          <small>仅检查版本与更新日志，点击更新后才会下载安装</small>
        </span>
        <SettingSwitch
          ariaLabel="自动检查更新"
          on={d?.auto_check ?? true}
          locked={!d || u.locked}
          onToggle={(next) => u.action('update_settings', { autoCheck: next })}
        />
      </div>

      {rows.map((r) => {
        const hasNew = !!(r.latest && r.latest !== r.current && r.offer);
        const hasNotes = !!r.notes?.trim();
        const pct = r.total ? Math.floor(Math.min(100, (r.received / r.total) * 100)) : null;
        const cancelling = r.phase === 'cancelling';
        const showMsg = downloading(r) || hasNew || Boolean(r.message);
        return (
          <div className={'update-row' + (downloading(r) ? ' is-downloading' : '')} key={r.kind}>
            <div className="update-row-info">
              <div className="update-row-title">
                <b>{label(r.kind)}</b>
                <span className="num">
                  {r.current}
                  {hasNew && <em className="update-arrow-ver"> → {r.latest}</em>}
                </span>
                {hasNew && r.size_bytes ? <small className="update-pkg-size num">{showBytes(r.size_bytes)}</small> : null}
              </div>

              {showMsg && (
                <div className={'update-message num' + (r.phase === 'error' ? ' is-error' : '')} role={r.phase === 'error' || cancelling ? 'status' : undefined}>
                  {r.phase === 'downloading' ? (
                    <>
                      正在下载 {showBytes(r.received)}
                      {r.total ? ` / ${showBytes(r.total)} · ${pct}%` : ''}
                    </>
                  ) : (
                    <>
                      {hasNew && `可用新版本 ${r.latest}`}
                      {hasNew && r.message ? ' · ' : ''}
                      {r.message}
                    </>
                  )}
                </div>
              )}
            </div>

            <div className="update-row-action">
              {(hasNew || hasNotes) && (
                <button type="button" className="btn sm" onClick={() => u.setDialog(r)}>
                  <StableText current={hasNew ? '更新说明' : '版本说明'} items={['更新说明', '版本说明']} />
                </button>
              )}
              {downloading(r) ? (
                <button type="button" className="btn sm" disabled={!u.canCancel(r)} onClick={() => u.cancel(r)}>
                  <StableText current={cancelling ? '取消中' : '取消'} items={['更新', '取消', '取消中']} />
                </button>
              ) : (
                <button type="button"
                  className={'btn sm' + (hasNew ? ' primary' : '')}
                  disabled={!r.offer || u.locked || r.phase === 'checking'}
                  onClick={() => u.start(r)}
                >
                  <StableText current={r.phase === 'error' && r.offer ? '重试' : '更新'} items={['更新', '重试', '取消中']} />
                </button>
              )}
            </div>

            {downloading(r) && (
              <div
                className="update-progress-rail"
                role="progressbar"
                aria-label={`${label(r.kind)}更新下载`}
                aria-valuemin={0}
                aria-valuemax={r.total ?? undefined}
                aria-valuenow={r.total ? r.received : undefined}
                aria-valuetext={r.total ? `${showBytes(r.received)} / ${showBytes(r.total)}` : showBytes(r.received)}
              >
                <i style={{ width: `${pct ?? 18}%` }} />
              </div>
            )}
          </div>
        );
      })}

      <p className="update-help update-last num">
        {d?.last_check ? `上次检查 ${fullDateTimeStr(d.last_check * 1000)}` : '尚未检查更新'}
      </p>
      <LocalError text={u.error || (d?.error ? errorText(d.error) : '')} />
    </Card>
  );
}

export function SoftwareUpdateLayer({ u, onOpen }: { u: SoftwareUpdateController; onOpen: () => void }) {
  const d = u.data;

  // Find active Sparkle update dialog target row
  const availableRows = (d?.rows ?? []).filter((r) => r.offer && r.latest && r.latest !== r.current);
  const dialog = u.dialog;
  const dialogRow = dialog
    ? (d?.rows ?? []).find((r) => r.kind === dialog.kind && r.offer === dialog.offer && (r.offer || r.notes)) ?? null
    : null;
  const firstOfferRow = availableRows[0] ?? null;
  const noticePos = useTopNoticeAnchor(Boolean(d?.confirmation?.pending || (d?.notice && firstOfferRow)));

  return (
    <>
      {d?.confirmation?.pending && !d.preparing && noticePos && createPortal(
        <div className="toast update-notice" style={{ top: noticePos.top, left: noticePos.left, maxWidth: noticePos.maxWidth }} role="status">
          <Icon name="info" size={16} />
          <span>
            {d.confirmation.message || '需要管理员确认才能完成更新'}
            {u.error && <span role="alert"> · {u.error}</span>}
          </span>
          <button type="button" className="btn sm update-confirm-btn"
            disabled={!u.readError && (d.confirmation.running || u.working || u.transferring || d.checking)}
            onClick={() => u.readError ? void u.refresh() : void u.action('update_recover')}>
            <StableText current={u.readError ? '重新读取' : d.confirmation.running ? '等待确认…' : '重试确认'} items={['重试确认', '等待确认…', '重新读取']} />
          </button>
        </div>,
        document.body,
      )}

      {d?.notice && !d.confirmation.pending && !d.preparing && firstOfferRow && noticePos && createPortal(
        <div className="toast update-notice" style={{ top: noticePos.top, left: noticePos.left, maxWidth: noticePos.maxWidth }} role="status">
          <Icon name="info" size={16} />
          <span>
            发现新版本 <b>{label(firstOfferRow.kind)} {firstOfferRow.latest}</b>
          </span>
          <button type="button"
            className="link-btn"
            onClick={() => {
              u.setDialog(firstOfferRow);
              void u.action('update_dismiss');
            }}
          >
            查看更新内容
          </button>
          <button type="button"
            className="ib"
            aria-label="前往软件更新设置"
            onClick={() => {
              onOpen();
              void u.action('update_dismiss');
            }}
          >
            <Icon name="settings" size={13} />
          </button>
          <button type="button" className="ib" aria-label="关闭更新通知" onClick={() => void u.action('update_dismiss')}>
            <Icon name="x" size={14} />
          </button>
        </div>,
        document.body,
      )}

      {/* Surge / Sparkle Classic Update Sheet Dialog */}
      {dialogRow && !d?.preparing && (
        <Modal
          readOnly
          className="sparkle-update-modal"
          title={dialogRow.offer ? `发现新版本 · Kat ${label(dialogRow.kind)}` : `版本更新说明 · Kat ${label(dialogRow.kind)}`}
          closeLabel={dialogRow.offer ? '稍后提醒' : '关闭'}
          close={() => u.setDialog(null)}
          footerLeft={
            dialogRow.phase === 'downloading' ? (
              <div className="sparkle-foot-progress num" role="progressbar" aria-label="更新下载进度">
                <span>
                  下载中 {showBytes(dialogRow.received)}
                  {dialogRow.total ? ` / ${showBytes(dialogRow.total)} · ${Math.floor(Math.min(100, (dialogRow.received / dialogRow.total) * 100))}%` : ''}
                </span>
              </div>
            ) : undefined
          }
          saveLabel={dialogRow.phase === 'cancelling' ? '取消中…' : dialogRow.phase === 'downloading' ? '取消下载' : '更新并重启'}
          saveLabelItems={['更新并重启', '取消下载', '处理中']}
          busy={u.working}
          saveDisabled={dialogRow.phase === 'downloading' ? !u.canCancel(dialogRow) : u.locked}
          save={
            dialogRow.offer
              ? () => (dialogRow.phase === 'downloading' ? u.cancel(dialogRow) : u.start(dialogRow))
              : undefined
          }
        >
          <div className="sparkle-hero">
            <img className="sparkle-app-icon" src="./kat-icon.svg" alt="" aria-hidden="true" draggable={false} />
            <div className="sparkle-hero-copy">
              <h4>
                {dialogRow.offer
                  ? `Kat ${label(dialogRow.kind)} ${dialogRow.latest} 现已可用`
                  : `Kat ${label(dialogRow.kind)} ${dialogRow.current}（当前已是最新）`}
              </h4>
              <p className="num">
                {dialogRow.offer
                  ? `您当前正在使用 ${dialogRow.current}${dialogRow.size_bytes ? ` · 安装包大小 ${showBytes(dialogRow.size_bytes)}` : ''}`
                  : '以下为当前版本的正式发布说明'}
              </p>
            </div>
          </div>

          <div className="sparkle-notes-label">更新说明：</div>
          <div className="sparkle-notes-box">
            <ReleaseNotesBody markdown={dialogRow.notes} />
          </div>

          {dialogRow.offer && <p className="update-help">点击后自动下载、安装并重新打开 Kat。代理会短暂中断，请按 Windows 提示授权。{dialogRow.kind === 'core' && '重启后可能还需再次授权以完成内核更新。'}</p>}
          <LocalError text={u.error || (d?.error ? errorText(d.error) : '')} />
        </Modal>
      )}

      {d?.preparing && (
        <Modal title="准备更新" size="sm" closable={false}>
          <p>{d.proposal ? '正在检查编辑状态，请稍候…' : '正在保存状态并退出内核，请稍候…'}</p>
          {u.readError && <>
            <LocalError text={u.readError} />
            <button type="button" className="btn" onClick={() => void u.refresh()}>重新读取</button>
          </>}
          {!u.readError && d.error && (
            <>
              <LocalError text={errorText(d.error)} />
              <button type="button" className="btn" disabled={u.working} onClick={() => void u.action('update_recover')}>
                重试恢复
              </button>
            </>
          )}
        </Modal>
      )}
    </>
  );
}

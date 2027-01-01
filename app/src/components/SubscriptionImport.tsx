import { useEffect, useMemo, useRef, useState } from 'react';
import { ConfirmModal } from './Confirm';
import { Modal, Field, LocalError, Secret } from './Editors';
import { Segmented, Select } from './ui';
import { host } from '../client/ipc';
import { duplicateSubscription, intervalLabel, routeLabel, subscriptionFieldErrors, type SubscriptionReview } from '../client/subscription';
import { errorText } from '../lib/errors';
import type { Client } from '../client/useClient';
import { parseDocument } from '../client/document';
import type { ImportedDocument } from '../client/types';

export function SubscriptionImport({
  c,
  close,
  initialText = '',
  id,
  refresh = false,
  initialMode,
  defaultInterval = 86400,
}: {
  c: Client;
  close: () => void;
  initialText?: string;
  id?: string;
  refresh?: boolean;
  initialMode?: 'remote' | 'local';
  defaultInterval?: number;
}) {
  const old = c.source?.subscriptions?.find((s) => s.id === id);
  const [review, setReview] = useState<SubscriptionReview | undefined>(id ? c.subscriptionReviews[id] : undefined);
  const request = review?.params;
  const [mode, setMode] = useState<'remote' | 'local'>(
    typeof request?.text === 'string' ? 'local' : typeof request?.url === 'string' ? 'remote' :
      initialMode ?? (old ? (old.url ? 'remote' : 'local') : initialText && !/^https:\/\//i.test(initialText.trim()) ? 'local' : 'remote'),
  );
  // Both inputs belong to this modal only. Never seed the raw editor with a
  // stored URL, nor expose pasted configuration through the link field.
  const [url, setURL] = useState(() => String(request?.url ?? (mode === 'remote' && initialText ? initialText : old?.url ?? '')));
  const [localText, setLocalText] = useState(() => String(request?.text ?? (mode === 'local' ? initialText : '')));
  const text = mode === 'remote' ? url : localText;
  const [name, setName] = useState(String(request?.name ?? old?.name ?? ''));
  const [interval, setInterval] = useState(
    (request?.auto_update ?? old?.auto_update) === false ? '0' : (request?.follow_interval ?? old?.follow_interval) ? 'follow' : String(request?.interval ?? old?.interval ?? defaultInterval),
  );
  const [downloadMode, setDownloadMode] = useState<'auto' | 'direct' | 'proxy'>(
    request?.download_mode === 'direct' || request?.download_mode === 'proxy' || request?.download_mode === 'auto'
      ? request.download_mode : old?.download_mode ?? 'auto',
  );
  const [error, setError] = useState(refresh && id && !review ? c.subscriptionNotices[id] ?? '' : '');
  const [showURL, setShowURL] = useState(false);
  // Show the derived name and server-provided interval, not form defaults.
  const candidate = useMemo(() => {
    if (!review) return;
    const p = review.preview;
    try {
      return parseDocument(p.text!, p.format).subscriptions?.find(s => s.id === (p.id ?? review.params.id));
    } catch { return undefined; }
  }, [review]);
  const alive = useRef(true);
  const key = id ?? 'new';
  const [fields, setFields] = useState<Record<string, string>>({});
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    alive.current = true;
    c.pauseSubscriptions(true);
    return () => {
      alive.current = false;
      c.pauseSubscriptions(false);
    };
  }, []);

  const invalidate = () => {
    setReview(undefined);
    setShowURL(false);
    setError('');
    setFields({});
    if (review) c.clearSubscriptionReview(key, review);
  };
  const change = (value: string) => {
    invalidate();
    if (mode === 'remote') setURL(value);
    else setLocalText(value);
  };
  const readFile = () =>
    c.run(
      'subscription-file',
      async () => {
        const f = await host<ImportedDocument | null>('document_import');
        if (f && alive.current) change(f.text);
      },
      (e) => setError(errorText(e)),
    );

  const remoteSettings = {
    url: url.trim(),
    interval: interval === '0' || interval === 'follow' ? old?.interval ?? 86400 : Number(interval),
    follow_interval: interval === 'follow',
    auto_update: interval !== '0',
  };
  const saveSettingsOnly = async () => {
    if (!old || mode !== 'remote') return;
    setError('');
    const errors = subscriptionFieldErrors({ mode, text, name, interval });
    setFields(errors);
    if (Object.keys(errors).length) return;
    const ok = await c.selectSubscription(
      old.id,
      {
        edit_only: true,
        name: (name.trim() || old.name),
        ...remoteSettings,
        download_mode: downloadMode,
      },
      (e) => {
        if (alive.current) setError(errorText(e));
      },
    );
    if (alive.current && ok) close();
  };

  const importNow = async () => {
    setError('');
    if (review && !candidate) return;
    if (!review) {
      const errors = subscriptionFieldErrors({ mode, text, name, interval });
      const duplicate = !id && mode === 'remote' && duplicateSubscription(c.doc.source, text);
      if (duplicate) errors.url = duplicate;
      setFields(errors);
      if (Object.keys(errors).length) return;
    }
    const result = await c.startSubscription(
      review?.params ?? {
        ...(mode === 'remote' ? remoteSettings : { text: localText, interval: old?.interval ?? defaultInterval, auto_update: false }),
        ...(id ? { id } : {}),
        ...(name ? { name } : {}),
        full_only: true,
        download_mode: downloadMode,
      },
      key,
      false,
      (message) => {
        if (!alive.current) return false;
        setError(message);
        return true;
      },
      review,
    );
    if (!alive.current) {
      if (!id && result?.confirmation) c.clearSubscriptionReview(key, result.confirmation);
      return;
    }
    if (result?.confirmation) {
      setShowURL(false);
      setReview(result.confirmation);
      return;
    }
    if (result?.error) setReview(undefined);
    if (result?.done) close();
  };

  const busy = c.busy.has('subscription:' + key) || c.busy.has('subscription-file') || c.doc.saving;
  const presets = [3600, 86400, 259200, 604800, 2592000];
  const custom = Number(interval) > 0 && !presets.includes(Number(interval));

  if (deleting && old) {
    return (
      <ConfirmModal
        title="删除订阅？"
        close={() => setDeleting(false)}
        confirmLabel="删除"
        danger
        busy={busy}
        onConfirm={() =>
          void c.selectSubscription(old.id, { delete_id: old.id }).then((ok) => {
            if (ok) close();
          })
        }
      >
        <p>
          {old.active !== false
            ? '正在使用此订阅。删除后不再启用任何订阅，仅保留手动节点、自建策略组和规则。'
            : '订阅快照和本地修改将一并删除。'}
        </p>
      </ConfirmModal>
    );
  }

  return (
    <Modal
      className="subscription-modal"
      title={id ? '编辑订阅' : '添加订阅'}
      close={() => {
        if (review) c.clearSubscriptionReview(key, review);
        close();
      }}
      closeWhileBusy
      save={() => void importNow()}
      saveDisabled={!!review && !candidate}
      saveLabel={review ? '确认变化并' + (id ? '更新' : '添加') : id ? '保存并更新' : '添加'}
      busy={busy}
      footerLeft={
        old && (
          <button type="button" className="btn danger" onClick={() => setDeleting(true)}>
            删除订阅
          </button>
        )
      }
      footerExtra={
        review ? (
          <button type="button" className="btn" disabled={busy} onClick={invalidate}>返回修改</button>
        ) : old && mode === 'remote' ? (
          <button type="button" className="btn" disabled={busy} onClick={() => void saveSettingsOnly()}>
            仅保存设置
          </button>
        ) : undefined
      }
    >
      {review ? (
        <>
          {candidate ? (
            <>
              {typeof review.params.text === 'string' && (
                <Field label="配置内容">
                  <textarea className="inp" readOnly rows={4} spellCheck={false} value={review.params.text} />
                </Field>
              )}
              {candidate.url && (
                <div className="editor-field">
                  <div className="sub-content-label">
                    <label htmlFor="subscription-review-url">订阅链接</label>
                    <button className="btn sm" type="button" onClick={() => setShowURL(v => !v)}>{showURL ? '隐藏链接' : '显示链接'}</button>
                  </div>
                  <input className="inp" id="subscription-review-url" type={showURL ? 'text' : 'password'} autoComplete="off" readOnly value={candidate.url} />
                </div>
              )}
              <div className="form-grid">
                <Field label="名称"><input className="inp" readOnly value={candidate.name} /></Field>
                <Field label="自动更新">
                  <input className="inp" readOnly value={!candidate.url || candidate.auto_update === false ? '关闭' :
                    (candidate.follow_interval ? '跟随订阅 · ' : '') + intervalLabel(candidate.interval)} />
                </Field>
              </div>
              <p className="sub-help">
                下载方式：{candidate.download_mode === 'proxy' ? '仅代理' : candidate.download_mode === 'direct' ? '仅直连' : '自动'}
                {' · '}{candidate.active === false ? '不启用' : '启用'}
              </p>
            </>
          ) : <LocalError text="无法核对订阅参数，请返回修改后重新预览" />}
          <div className="sub-review" role="status">
            <b>订阅变化需要确认</b>
            <ul>{review.preview.changes.map((change, i) => <li key={i}>{change}</li>)}</ul>
          </div>
        </>
      ) : (
        <>
          <Segmented
            value={mode}
            options={[
              { value: 'remote', label: '订阅链接' },
              { value: 'local', label: '本地文件 / 原文' },
            ]}
            onChange={(v) => {
              if (v === mode) return;
              invalidate();
              setMode(v);
            }}
          />

          {mode === 'remote' ? (
            <Secret
              label="订阅链接"
              placeholder="https://…"
              defaultVisible={!old?.url && !url}
              value={text}
              onChange={change}
              invalid={!!fields.url}
              errorText={fields.url}
              errorId="subscription-url-error"
              onCopyError={() => setError('复制失败')}
            />
          ) : (
            <div className="editor-field">
              <div className="sub-content-label">
                <span>配置内容</span>
                <button className="btn sm" type="button" disabled={busy} onClick={() => void readFile()}>
                  选择文件…
                </button>
              </div>
              <textarea
                className="inp"
                aria-label="配置内容"
                rows={6}
                placeholder="粘贴完整 Clash YAML"
                spellCheck={false}
                value={text}
                onChange={(e) => change(e.target.value)}
              />
              {fields.text && <small className="subscription-field-error">{fields.text}</small>}
            </div>
          )}

          <div className="form-grid">
            <Field label="名称">
              <input
                className={'inp' + (fields.name ? ' field-invalid' : '')}
                aria-invalid={!!fields.name}
                placeholder="留空自动识别"
                value={name}
                onChange={(e) => {
                  invalidate();
                  setName(e.target.value);
                }}
              />
              {fields.name && <small className="subscription-field-error">{fields.name}</small>}
            </Field>
            {mode === 'remote' && (
              <Field label="自动更新">
                <Select
                  className="inp"
                  value={interval}
                  onChange={(v) => {
                    invalidate();
                    setInterval(v);
                  }}
                  options={[
                    { value: 'follow', label: '跟随订阅' },
                    { value: '0', label: '关闭' },
                    ...presets.map((n) => ({ value: String(n), label: intervalLabel(n) })),
                    ...(custom ? [{ value: interval, label: intervalLabel(Number(interval)) }] : []),
                  ]}
                />
              </Field>
            )}
          </div>

          <div className="editor-field">
            <span>下载方式</span>
            <Segmented
              value={downloadMode}
              options={[
                { value: 'auto', label: '自动（推荐）' },
                { value: 'direct', label: '仅直连' },
                { value: 'proxy', label: '仅代理' },
              ]}
              onChange={(v) => {
                invalidate();
                setDownloadMode(v);
              }}
            />
            <p className="sub-help">
              {downloadMode === 'auto'
                ? '依次尝试上次可用的线路、直连、Kat 和系统代理，最多 60 秒。'
                : downloadMode === 'proxy'
                  ? '使用 Kat 或系统代理，不支持 PAC 和需要认证的代理。'
                  : '直连失败时不使用代理。'}
            </p>
            <p className="sub-help subscription-preserve-note">预览失败不会改动现有配置</p>
            {old?.last_route && <p className="sub-help">上次使用：{routeLabel(old.last_route)}</p>}
          </div>
        </>
      )}
      <LocalError text={error} />
    </Modal>
  );
}

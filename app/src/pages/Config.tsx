import { useDeferredValue, useEffect, useMemo, useRef, useState } from 'react';
import { tip } from '../components/Tooltip';
import { SubscriptionImport } from '../components/SubscriptionImport';
import { importKind } from '../client/subscription';
import { LocalError } from '../components/Editors';
import { CodeWorkbench, type CodeWorkbenchHandle } from '../components/CodeWorkbench';
import { KState } from '../components/labels';
import { CopyButton, Segmented, StableText } from '../components/ui';
import { errorText, errorLocation } from '../lib/errors';
import { useConfirmation } from '../components/Confirm';
import { host } from '../client/ipc';
import { toMihomoYAML } from '../client/mihomo';
import { extractCoreJSON, formatCoreJSON, mergeCoreJSON, parseCoreJSON } from '../client/configProjection';
import {
  networkDraft,
  patchNetwork,
  stageDraft,
  exportSaved,
  filenameOnly,
  savedDocumentFilename,
} from '../client/daily';
import type { DocumentFormat, DocumentSource, ImportedDocument, SaveReply } from '../client/types';
import { Icon, type IconName } from '../components/Icon';
import { editDocument, locatePath, parseDocument } from '../client/document';
import type { Client } from '../client/useClient';

type ConfigViewMode = 'mihomo' | 'json';

function parseCore(
  text: string,
): { ok: true; doc: DocumentSource | null } | { ok: false; error: string; line: number; doc: DocumentSource | null } {
  if (!text) return { ok: true, doc: null };
  try {
    const core = parseCoreJSON(text);
    return { ok: true, doc: { schema_version: 1, client: core.client, kernel: core.kernel } };
  } catch (e) {
    const line = Math.max(0, (errorLocation(e, text).line ?? 1) - 1);
    return { ok: false, error: errorText(e, text), line, doc: null };
  }
}

export function Config({ c }: { c: Client }) {
  const { confirm, dialog } = useConfirmation();
  const [viewMode, setViewMode] = useState<ConfigViewMode>('mihomo');
  const [fullText, setFullText] = useState<string | null>(null);
  const [saveError, setSaveError] = useState('');
  const filesBusy = c.busy.has('files');

  const baseCoreJSON = useMemo(() => {
    if (!c.doc.draft) return '';
    try {
      return extractCoreJSON(c.doc.draft, c.doc.draftFormat);
    } catch {
      return c.doc.draft;
    }
  }, [c.doc.draft, c.doc.draftFormat]);

  const [coreDraft, setCoreDraft] = useState(baseCoreJSON);
  const syncedRevRef = useRef(-1);
  if (syncedRevRef.current !== c.doc.revision) {
    syncedRevRef.current = c.doc.revision;
    if (coreDraft !== baseCoreJSON) setCoreDraft(baseCoreJSON);
  }

  const legacyYAML = c.doc.saved !== null && c.doc.savedFormat !== 'json';
  const coreDirty = c.doc.saved !== null && (coreDraft !== baseCoreJSON || c.doc.dirty || legacyYAML);

  const importFile = () =>
    c.run('files', async () => {
      const revision = c.doc.revision;
      const imported = await host<ImportedDocument | null>('document_import');
      if (!imported) return;
      if (importKind(imported.text, imported.format ?? 'json') !== 'native') {
        setFullText(imported.text);
        return;
      }
      if (c.doc.revision !== revision && !(await confirm('文件对话框期间草稿已变化，仍载入文件？'))) return;
      setViewMode('json');
      await stageDraft(
        c.doc,
        async () => imported,
        () => confirm('替换未保存草稿？'),
      );
    });

  const exportFile = () =>
    c.run('files', async () => {
      await exportSaved(
        () => confirm('导出已保存配置 · 包含节点凭据'),
        () => host<SaveReply>('document_export'),
      );
    });

  const deferredCore = useDeferredValue(coreDraft);
  const parsed = useMemo(() => parseCore(deferredCore), [deferredCore]);
  const v = parsed.doc;
  const mihomoDoc = v ?? c.source;
  const mihomoText = useMemo(() => (mihomoDoc ? toMihomoYAML(mihomoDoc) : ''), [mihomoDoc]);

  const activeText = viewMode === 'mihomo' ? mihomoText : coreDraft;
  const activeFormat: DocumentFormat = viewMode === 'mihomo' ? 'yaml' : 'json';
  const lineCount = useMemo(() => {
    if (!activeText) return 0;
    let count = 1;
    for (let i = 0; i < activeText.length; i++) if (activeText.charCodeAt(i) === 10) count++;
    return count;
  }, [activeText]);

  const editorRef = useRef<CodeWorkbenchHandle>(null);
  const [hl, setHl] = useState<number | null>(null);
  const [activeKey, setActiveKey] = useState<string | null>(null);
  const [dnsChoice, setDNSChoice] = useState<'' | 'system' | 'custom'>('');
  const [dnsServers, setDNSServers] = useState('');
  const [dnsError, setDNSError] = useState('');

  const advancedDNS = !!v && networkDraft(v).advanced_dns;
  const resolveDNS = async () => {
    setDNSError('');
    try {
      if (!dnsChoice) throw new Error('此配置包含已停用的高级 DNS，请选择系统 DNS 或自定义 DNS 后保存');
      const original = c.doc.draft;
      const curFormat = c.doc.draftFormat;
      const revision = c.doc.revision;
      const value = networkDraft(parseDocument(original, curFormat));
      value.advanced_dns = false;
      value.dns_mode = dnsChoice;
      value.servers = dnsServers
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      const changed = new Set<keyof typeof value>(['dns_mode', 'servers', 'advanced_dns']);
      const next = editDocument(original, (d) => patchNetwork(d, value, changed), curFormat);
      if (c.doc.revision !== revision) throw new Error('草稿已变化，请重新选择 DNS');
      c.doc.setDraft(next, curFormat);
      await c.save((e) => setDNSError(errorText(e)));
    } catch (e) {
      setDNSError(errorText(e));
    }
  };

  const saveDraft = () => {
    setSaveError('');
    try {
      if (coreDraft !== baseCoreJSON || legacyYAML) {
        const merged = mergeCoreJSON(c.doc.draft, c.doc.draftFormat, coreDraft);
        c.doc.setDraft(merged, 'json');
      }
    } catch (e) {
      setSaveError(errorText(e, coreDraft));
      return;
    }
    void c.save((e) => setSaveError(errorText(e)));
  };

  const canSave = parsed.ok && !c.doc.saving && !filesBusy && coreDirty;
  const saveFnRef = useRef<() => void>(() => {});
  saveFnRef.current = () => {
    if (canSave) void (advancedDNS ? resolveDNS() : saveDraft());
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 's') {
        e.preventDefault();
        saveFnRef.current();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const onEditCore = (next: string) => {
    setCoreDraft(next);
    if (saveError) setSaveError('');
  };

  const updateLogLevel = (level: string) => {
    try {
      let baseText = c.doc.draft;
      let baseFmt = c.doc.draftFormat;
      if (coreDraft !== baseCoreJSON) {
        baseText = mergeCoreJSON(baseText, baseFmt, coreDraft);
        baseFmt = 'json';
      }
      const nextFull = editDocument(
        baseText,
        (o) => {
          o.kernel.log = { ...(o.kernel.log ?? {}), level };
        },
        baseFmt,
      );
      c.doc.setDraft(nextFull, baseFmt);
    } catch (e) {
      setSaveError(errorText(e));
    }
  };

  const locate = (path: readonly string[]) => {
    const offset = locatePath(activeText, activeFormat, path);
    const idx = offset < 0 ? -1 : activeText.slice(0, offset).split('\n').length - 1;
    if (idx < 0) return;
    editorRef.current?.scrollToLine(idx, viewMode === 'json');
    setHl(idx);
  };

  const errLine = viewMode === 'json' && !parsed.ok ? parsed.line : null;
  const outlineDoc = viewMode === 'mihomo' ? mihomoDoc : v;
  const sections: { key: string; path: readonly string[]; label: string; count?: number; icon: IconName }[] = outlineDoc
    ? viewMode === 'mihomo'
      ? [
          { key: 'outbounds', path: ['proxies'], label: '代理节点', count: outlineDoc.kernel.outbounds?.length ?? 0, icon: 'nodes' },
          { key: 'groups', path: ['proxy-groups'], label: '策略组', count: outlineDoc.kernel.groups?.length ?? 0, icon: 'policies' },
          { key: 'rules', path: ['rules'], label: '分流规则', count: (outlineDoc.kernel.routing?.rules?.length ?? 0) + 1, icon: 'rules' },
          ...(outlineDoc.kernel.rule_sets?.length
            ? [{ key: 'rule_sets', path: ['rule-providers'] as const, label: '规则集', count: outlineDoc.kernel.rule_sets.length, icon: 'link' as IconName }]
            : []),
          ...(outlineDoc.kernel.dns?.servers?.length
            ? [{ key: 'dns', path: ['dns'] as const, label: 'DNS 服务', count: outlineDoc.kernel.dns.servers.length, icon: 'route' as IconName }]
            : []),
        ]
      : [
          { key: 'client', path: ['client'], label: '系统设置', icon: 'settings' },
          { key: 'outbounds', path: ['kernel', 'outbounds'], label: '代理节点', count: outlineDoc.kernel.outbounds?.length ?? 0, icon: 'nodes' },
          { key: 'groups', path: ['kernel', 'groups'], label: '策略组', count: outlineDoc.kernel.groups?.length ?? 0, icon: 'policies' },
          { key: 'rules', path: ['kernel', 'routing', 'rules'], label: '分流规则', count: outlineDoc.kernel.routing?.rules?.length ?? 0, icon: 'rules' },
          { key: 'dns', path: ['kernel', 'dns'], label: 'DNS 服务', count: outlineDoc.kernel.dns?.servers?.length ?? 0, icon: 'route' },
        ]
    : [];

  const fileLabel = c.doc.dirty
    ? filenameOnly(c.doc.draftFilename || 'kat-client.json')
    : savedDocumentFilename(c.doc);

  return (
    <div className="config-page">
      {dialog}
      {fullText !== null && (
        <SubscriptionImport c={c} initialText={fullText} initialMode="local" close={() => setFullText(null)} />
      )}

      {/* Compact File Tools & Wrapping Document Outline */}
      <section className="card cfg-tools" aria-label="配置导航与文件工具">
        <div className="cfg-doc-box">
          <div className="cfg-doc-name" {...tip(fileLabel, true)}>
            <Icon name="doc" size={14} />
            <span className="ell">{fileLabel}</span>
          </div>
          <div className="cfg-doc-meta">
            <KState
              tone={c.doc.saved === null ? 'muted' : !parsed.ok ? 'bad' : coreDirty ? 'warn' : 'ok'}
              label={c.doc.saved === null ? '未连接' : !parsed.ok ? '语法错误' : coreDirty ? '未保存' : '已保存'}
            />
            <span className="num">
              {lineCount} 行 · {viewMode === 'mihomo' ? 'Mihomo YAML' : 'JSON'}
            </span>
          </div>
        </div>
        {outlineDoc && (
          <nav className="cfg-outline" aria-label="结构大纲">
            <div className="cfg-outline-label">结构大纲</div>
            <div className="cfg-outline-list">
              {sections.map((s) => (
                <button
                  type="button"
                  key={s.key}
                  className={'vsec' + (activeKey === s.key && hl != null ? ' is-active' : '')}
                  {...tip(`点击定位到「${s.label}」配置段`)}
                  onClick={() => {
                    setActiveKey(s.key);
                    locate(s.path);
                  }}
                >
                  <span className="vsec-label">
                    <Icon name={s.icon} size={15} />
                    <span>{s.label}</span>
                  </span>
                  {s.count !== undefined && <b className="num">{s.count}</b>}
                  <span className="vsec-go" aria-hidden="true">
                    <Icon name="chevRight" size={13} />
                  </span>
                </button>
              ))}
            </div>
          </nav>
        )}
        <div className="cfg-tools-foot">
          {v && (
            <label className="cfg-inline-field">
              <span>日志级别</span>
              <select
                className="inp sm"
                aria-label="内核日志级别"
                value={v.kernel.log?.level ?? 'info'}
                onChange={(e) => updateLogLevel(e.target.value)}
              >
                {['debug', 'info', 'warn', 'error'].map((x) => (
                  <option key={x} value={x}>
                    {x}
                  </option>
                ))}
              </select>
            </label>
          )}
          <div className="cfg-file-btns">
            <button
              type="button"
              className="btn sm"
              disabled={!c.connected || filesBusy || c.doc.saving}
              onClick={() => void importFile()}
            >
              <Icon name="upload" size={13} />
              导入配置 / Clash YAML
            </button>
            <button
              type="button"
              className="btn sm"
              disabled={!c.hasHost || !c.connected || filesBusy || c.doc.saving}
              onClick={() => void exportFile()}
            >
              <Icon name="download" size={13} />
              导出已保存配置
            </button>
            <button
              type="button"
              className="btn sm"
              disabled={!c.hasHost || c.busy.has('workspace')}
              onClick={() =>
                void c.run('workspace', async () => {
                  await host<{ opened: boolean }>('workspace_open');
                })
              }
            >
              <Icon name="folder" size={13} />
              打开配置目录
            </button>
          </div>
        </div>
      </section>

      {/* Full-Width Syntax-Highlighted Code Workbench */}
      <section className="card cfg-editor-card">
        <header className="cfg-editor-tb">
          <div
            className={'cfg-valid-status ' + (c.doc.saved === null ? 'muted' : parsed.ok ? 'ok' : 'bad')}
            {...tip(!parsed.ok ? `第 ${parsed.line + 1} 行：${parsed.error}` : undefined)}
          >
            {c.doc.saved === null ? (
              <span>未连接配置文档</span>
            ) : viewMode === 'mihomo' ? (
              <span>
                ● 当前生效配置（Mihomo 格式 · 仅含系统设置、节点、策略组与规则）{coreDirty ? ' · JSON 草稿未保存' : ''}
              </span>
            ) : parsed.ok ? (
              <span>
                ● JSON 语法有效（仅含核心配置，已精简订阅内部快照）
                {legacyYAML ? ' · 保存后将转为标准 JSON' : coreDirty ? ' · 按 Ctrl+S 保存更改' : ''}
              </span>
            ) : (
              <span className="ell">
                ● 第 {parsed.line + 1} 行语法错误：{parsed.error}
              </span>
            )}
          </div>

          <div className="cfg-editor-actions">
            <Segmented
              value={viewMode}
              options={[
                { value: 'mihomo', label: 'Mihomo 格式' },
                { value: 'json', label: 'JSON' },
              ]}
              onChange={(m) => {
                setViewMode(m);
                setHl(null);
              }}
            />
            {viewMode === 'mihomo' ? (
              <>
                {mihomoText && <CopyButton text={mihomoText} label="复制 YAML" copiedLabel="已复制" />}
                {coreDirty && (
                  <button
                    type="button"
                    className="btn sm primary"
                    {...tip('快捷键 Ctrl+S')}
                    disabled={!canSave}
                    onClick={() => void (advancedDNS ? resolveDNS() : saveDraft())}
                  >
                    <StableText current={c.doc.saving ? '保存中…' : '保存'} items={['保存', '保存中…']} />
                  </button>
                )}
              </>
            ) : (
              <>
                {coreDraft && <CopyButton text={coreDraft} label="复制 JSON" copiedLabel="已复制" />}
                <button
                  type="button"
                  className="btn sm"
                  disabled={!parsed.ok || c.doc.saving}
                  onClick={() => {
                    if (!parsed.ok) return;
                    try {
                      onEditCore(formatCoreJSON(coreDraft));
                    } catch (e) {
                      setSaveError(errorText(e, coreDraft));
                    }
                  }}
                >
                  格式化
                </button>
                <button
                  type="button"
                  className="btn sm"
                  disabled={c.doc.saving || filesBusy || !coreDirty}
                  onClick={() => {
                    c.doc.cancel();
                    setCoreDraft(baseCoreJSON);
                    setHl(null);
                    setSaveError('');
                  }}
                >
                  取消更改
                </button>
                <button
                  type="button"
                  className="btn sm primary"
                  {...tip('快捷键 Ctrl+S')}
                  disabled={!canSave}
                  onClick={() => void (advancedDNS ? resolveDNS() : saveDraft())}
                >
                  <StableText current={c.doc.saving ? '保存中…' : '保存'} items={['保存', '保存中…']} />
                </button>
              </>
            )}
          </div>
        </header>

        <LocalError text={saveError} inset />

        {advancedDNS && (
          <div className="cfg-legacy-dns">
            <LocalError
              text="此配置包含已停用的高级 DNS，请选择系统 DNS 或自定义 DNS 后保存。保存会替换旧 DNS 配置，可先使用“导出已保存配置”留存原文。"
              raw
            />
            <div className="cfg-legacy-row">
              <label htmlFor="legacy-dns-choice">DNS 模式</label>
              <select
                className="inp sm"
                id="legacy-dns-choice"
                value={dnsChoice}
                disabled={c.doc.saving || filesBusy}
                onChange={(e) => setDNSChoice(e.target.value as 'system' | 'custom')}
              >
                <option value="" disabled>
                  请选择 DNS
                </option>
                <option value="system">系统 DNS</option>
                <option value="custom">自定义 DNS</option>
              </select>
            </div>
            {dnsChoice === 'custom' && (
              <label className="cfg-legacy-area">
                <span>DNS 服务器（每行一个）</span>
                <textarea
                  className="inp"
                  value={dnsServers}
                  onChange={(e) => setDNSServers(e.target.value)}
                  aria-label="自定义 DNS 服务器"
                />
              </label>
            )}
            <LocalError text={dnsError} spaced />
          </div>
        )}

        <CodeWorkbench
          ref={editorRef}
          value={activeText}
          format={activeFormat}
          readOnly={viewMode === 'mihomo'}
          disabled={c.doc.saved === null}
          onChange={(next) => {
            onEditCore(next);
            setHl(null);
          }}
          highlightLine={hl}
          errorLine={errLine}
          ariaLabel="配置原文"
        />
      </section>
    </div>
  );
}

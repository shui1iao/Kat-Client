import { useDeferredValue, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { tip } from '../components/Tooltip';
import { SubscriptionImport } from '../components/SubscriptionImport';
import { importKind } from '../client/subscription';
import { LocalError } from '../components/Editors';
import { CodeWorkbench, type CodeWorkbenchHandle } from '../components/CodeWorkbench';
import { KState } from '../components/labels';
import { CopyButton, MenuItem, Segmented, Select } from '../components/ui';
import { errorText, errorLocation } from '../lib/errors';
import { detachedSaveError, useFormError } from '../lib/formDraft';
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
import { MenuField, PageBar } from '../components/PageBar';
import { Icon, type IconName } from '../components/Icon';
import { DocumentFieldError, editDocument, locatePath } from '../client/document';
import type { Client } from '../client/useClient';

type ConfigViewMode = 'mihomo' | 'json';

function parseCore(
  text: string,
): { ok: true; doc: DocumentSource } | { ok: false; error: string; line: number; fieldError: boolean; doc: null } {
  try {
    const core = parseCoreJSON(text);
    return { ok: true, doc: { schema_version: 1, client: core.client, kernel: core.kernel } };
  } catch (e) {
    const fieldError = e instanceof DocumentFieldError;
    const offset = fieldError ? locatePath(text, 'json', e.field.split('.')) : -1;
    const line = offset >= 0 ? text.slice(0, offset).split('\n').length - 1 : Math.max(0, (errorLocation(e, text).line ?? 1) - 1);
    return { ok: false, error: errorText(e, text), line, fieldError, doc: null };
  }
}

export function Config({ c }: { c: Client }) {
  const { confirm, dialog } = useConfirmation();
  const [viewMode, setViewMode] = useState<ConfigViewMode>(() => c.doc.dirty || c.doc.draftFilename ? 'json' : 'mihomo');
  const [fullText, setFullText] = useState<string | null>(null);
  const [saveError, setSaveError] = useFormError(c.doc);
  const filesBusy = c.busy.has('files');
  const mounted = useRef(false);

  const baseCoreJSON = useMemo(() => {
    if (!c.doc.draft) return '';
    try {
      return extractCoreJSON(c.doc.draft, c.doc.draftFormat);
    } catch {
      return ''; // Never fall back to displaying the full subscription document.
    }
  }, [c.doc.draft, c.doc.draftFormat]);

  const revision = c.doc.revision;
  const coreDraft = c.doc.coreDraft ?? baseCoreJSON;
  const legacyYAML = c.doc.saved !== null && c.doc.draftFormat !== 'json';
  const hasDraft = c.doc.dirty || !!c.doc.draftFilename;
  const coreDirty = hasDraft || legacyYAML;

  const importFile = () =>
    c.run('files', async () => {
      const before = c.doc.revision, accepted = c.doc.source;
      const imported = await host<ImportedDocument | null>('document_import');
      if (!mounted.current || !imported || c.doc.installing) return;
      if (importKind(imported.text, imported.format ?? 'json') !== 'native') {
        setFullText(imported.text);
        return;
      }
      const current = c.doc.revision, source = c.doc.source;
      const changed = current !== before || source !== accepted;
      const replace = () => confirm(changed ? '选择文件期间草稿已更改，仍要载入吗？' : '要替换尚未保存的草稿吗？');
      // stageDraft confirms dirty documents and rechecks the revision. Also
      // guard typing followed by undo (clean again) while the picker was open.
      if (!c.doc.dirty && (changed || c.doc.draftFilename) && !(await replace())) return;
      if (c.doc.revision !== current || c.doc.source !== source || c.doc.installing) return;
      if (await stageDraft(c.doc, async () => imported, replace)) {
        resetFeedback();
        setViewMode('json');
      }
    });

  const exportFile = () =>
    c.run('files', async () => {
      await exportSaved(
        () => confirm('导出的配置包含节点凭据，请妥善保管。继续导出吗？'),
        () => host<SaveReply>('document_export'),
      );
    });

  const deferredCore = useDeferredValue(coreDraft);
  const parsed = useMemo(() => parseCore(deferredCore), [deferredCore]);
  const v = parsed.doc;
  const mihomoDoc = v ?? c.source;
  const mihomoText = useMemo(() => {
    if (viewMode !== 'mihomo' || !mihomoDoc) return '';
    try {
      return toMihomoYAML(mihomoDoc);
    } catch {
      return ''; // An incomplete nested rule must not unmount the JSON editor.
    }
  }, [mihomoDoc, viewMode]);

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
  const [activeKey, setActiveKey] = useState<string | null>('client');
  const migration = c.doc.dnsMigration;
  const dnsChoice = migration?.choice ?? '';
  const dnsServers = migration?.servers ?? '';
  const [dnsError, setDNSError] = useState('');

  const resetFeedback = () => {
    setHl(null);
    setActiveKey(null);
    setSaveError('');
    setDNSError('');
  };
  const changeDNS = (choice: 'system' | 'custom', servers: string) => {
    if (c.doc.revision !== revision || deferredCore !== coreDraft) return;
    c.doc.setDNSMigration(choice, servers);
    setDNSError('');
    setSaveError('');
  };
  const onEditCore = (next: string) => {
    setActiveKey(null);
    setHl(null);
    c.doc.setCoreDraft(next === baseCoreJSON ? null : next);
    setSaveError('');
    setDNSError('');
  };
  const editCore = (edit: (d: DocumentSource) => void) => {
    // Edit the visible JSON, not an older full draft. The session owns the
    // complete file and merges only when the user explicitly saves.
    const projected = mergeCoreJSON('', 'json', coreDraft);
    return extractCoreJSON(editDocument(projected, edit), 'json');
  };

  const advancedDNS = !!v && networkDraft(v).advanced_dns;
  const current = deferredCore === coreDraft;
  const canAttemptSave = coreDirty && !filesBusy && !c.busy.has('save') && !c.doc.saving &&
    !c.doc.installing && !c.doc.uncertain && !dialog && fullText === null;
  const canSave = canAttemptSave && current && parsed.ok;
  const saveDraft = async () => {
    if (!canAttemptSave || c.doc.editing || c.doc.revision !== revision) return;
    // Ctrl+S can arrive before the deferred preview catches up.
    const latest = current ? parsed : parseCore(coreDraft);
    if (!latest.ok) return;
    const resolveDNS = networkDraft(latest.doc).advanced_dns;
    const original = c.doc.coreDraft, source = c.doc.source;
    setSaveError('');
    setDNSError('');
    try {
      if (resolveDNS) {
        if (!dnsChoice) throw new Error('此配置包含已停用的高级 DNS，请选择系统 DNS 或自定义 DNS 后保存');
        const value = networkDraft(latest.doc);
        value.advanced_dns = false;
        value.dns_mode = dnsChoice;
        value.servers = dnsServers.split('\n').map((s) => s.trim()).filter(Boolean);
        const changed = new Set<keyof typeof value>(['dns_mode', 'servers', 'advanced_dns']);
        c.doc.setCoreDraft(editCore((d) => patchNetwork(d, value, changed)));
      } else if (legacyYAML && c.doc.coreDraft === null) {
        c.doc.setCoreDraft(coreDraft);
      }
    } catch (e) {
      (resolveDNS ? setDNSError : setSaveError)(errorText(e, coreDraft));
      return;
    }
    const submitted = c.doc.revision;
    const stillCurrent = () => c.doc.revision === submitted && c.doc.source === source;
    const ok = await c.save((e) => {
      if (mounted.current && stillCurrent()) setSaveError(errorText(e));
      else c.reportOperationError(`上次保存配置：${detachedSaveError(e)}`);
    });
    // Restore the exact pre-migration input on a rejected write, but never
    // overwrite later typing or roll back a possibly committed document.
    if (!ok && resolveDNS && migration && stillCurrent() && !c.doc.uncertain) {
      c.doc.setCoreDraft(original);
      c.doc.setDNSMigration(migration.choice, migration.servers);
    }
  };

  const saveFnRef = useRef<() => void>(() => {});
  saveFnRef.current = () => void saveDraft();

  useLayoutEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 's') {
        e.preventDefault();
        saveFnRef.current();
      }
    };
    mounted.current = true;
    window.addEventListener('keydown', onKeyDown);
    return () => {
      mounted.current = false;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, []);

  const updateLogLevel = (level: string) => {
    if (!current || !parsed.ok || c.doc.revision !== revision || c.doc.installing) return;
    try {
      onEditCore(editCore((o) => {
        o.kernel.log = { ...(o.kernel.log ?? {}), level };
      }));
    } catch (e) {
      setSaveError(errorText(e));
    }
  };

  const locate = (key: string) => {
    const section = sections.find(s => s.key === key);
    if (!section) return;
    const offset = section.path.length ? locatePath(activeText, activeFormat, section.path) : 0;
    if (offset < 0) return;
    const idx = activeText.slice(0, offset).split('\n').length - 1;
    editorRef.current?.scrollToLine(idx, viewMode === 'json', 'section');
    setActiveKey(key);
    setHl(idx);
  };

  const errLine = viewMode === 'json' && !parsed.ok ? parsed.line : null;
  const outlineDoc = mihomoDoc;
  const ruleSetCount = Array.isArray(outlineDoc?.kernel.rule_sets) ? outlineDoc.kernel.rule_sets.length : 0;
  const isMihomo = viewMode === 'mihomo';
  const sections: { key: string; path: readonly string[]; label: string; count?: number; icon: IconName }[] = outlineDoc
    ? [
        { key: 'client', path: isMihomo ? [] : ['client'], label: '系统设置', icon: 'settings' },
        { key: 'outbounds', path: isMihomo ? ['proxies'] : ['kernel', 'outbounds'], label: '代理节点', count: outlineDoc.kernel.outbounds?.length ?? 0, icon: 'nodes' },
        { key: 'groups', path: isMihomo ? ['proxy-groups'] : ['kernel', 'groups'], label: '策略组', count: outlineDoc.kernel.groups?.length ?? 0, icon: 'layers' },
        { key: 'rules', path: isMihomo ? ['rules'] : ['kernel', 'routing', 'rules'], label: '分流规则', count: (outlineDoc.kernel.routing?.rules?.length ?? 0) + 1, icon: 'rules' },
        ...(ruleSetCount
          ? [{ key: 'rule_sets', path: (isMihomo ? ['rule-providers'] : ['kernel', 'rule_sets']) as readonly string[], label: '规则集', count: ruleSetCount, icon: 'layers' as IconName }]
          : []),
        { key: 'dns', path: isMihomo ? ['dns'] : ['kernel', 'dns'], label: 'DNS 服务', count: outlineDoc.kernel.dns?.servers?.length ?? 0, icon: 'dns' },
      ]
    : [];

  // Keep empty arrays locatable. A missing key is different from an empty value.
  // Use the parsed JSON or the emitted YAML keys, not one full parse per shortcut.
  const yamlKeys = useMemo(() => new Set(Array.from(mihomoText.matchAll(/^([\w-]+):/gm), m => m[1])), [mihomoText]);
  const hasSection = (path: readonly string[]) => {
    if (isMihomo) return !!mihomoText && (!path.length || yamlKeys.has(path[0]));
    if (!current || !parsed.ok) return true; // locatePath supports incomplete drafts.
    let node: unknown = parsed.doc;
    for (const key of path) {
      if (!node || typeof node !== 'object' || !Object.hasOwn(node, key)) return false;
      node = (node as Record<string, unknown>)[key];
    }
    return true;
  };

  const fileLabel = c.doc.draftFilename
    ? filenameOnly(c.doc.draftFilename)
    : savedDocumentFilename(c.doc);

  return (
    <div className="config-page">
      {dialog}
      {fullText !== null && (
        <SubscriptionImport c={c} initialText={fullText} initialMode="local" close={() => setFullText(null)} />
      )}

      <section className="card cfg-editor-card" aria-label="配置编辑器">
        <PageBar
          tabs={
            <Segmented
              value={viewMode}
              options={[
                { value: 'mihomo', label: 'Mihomo' },
                { value: 'json', label: 'JSON' },
              ]}
              onChange={(m) => {
                setViewMode(m);
                setActiveKey(null);
                setHl(null);
              }}
            />
          }
          menu={
            <>
              {v && (
                <MenuField label="日志级别">
                <Select
                  ariaLabel="内核日志级别"
                  disabled={!current || c.doc.installing}
                  value={v.kernel.log?.level ?? 'info'}
                  onChange={(val) => updateLogLevel(val)}
                  options={['debug', 'info', 'warn', 'error'].map((x) => ({ value: x, label: x }))}
                />
                </MenuField>
              )}
              <CopyButton variant="menu" text={activeText} icon="copy" label="复制全文" copiedLabel="已复制" />
              <MenuItem
                icon="doc"
                {...tip(isMihomo ? '仅 JSON 视图支持格式化' : '格式化 JSON')}
                disabled={isMihomo || !current || !parsed.ok || c.doc.saving || c.doc.installing}
                onClick={() => {
                  if (isMihomo || !parsed.ok || c.doc.revision !== revision) return;
                  try {
                    onEditCore(formatCoreJSON(coreDraft));
                  } catch (e) {
                    setSaveError(errorText(e, coreDraft));
                  }
                }}
              >
                格式化
              </MenuItem>
              <MenuItem
                icon="undo"
                disabled={c.doc.saving || filesBusy || c.doc.installing || !hasDraft}
                onClick={() => {
                  c.doc.cancel();
                  resetFeedback();
                }}
              >
                取消更改
              </MenuItem>
              <MenuItem
                icon="upload"
                disabled={!c.connected || filesBusy || c.doc.saving}
                onClick={() => void importFile()}
              >
                导入配置 / Clash YAML
              </MenuItem>
              <MenuItem
                icon="download"
                disabled={!c.hasHost || !c.connected || filesBusy || c.doc.saving}
                onClick={() => void exportFile()}
              >
                导出已保存配置
              </MenuItem>
              <MenuItem
                icon="folder"
                {...c.workspaceAction}
              >
                打开配置目录
              </MenuItem>
            </>
          }
          action={
            <button
              type="button"
              className="btn primary"
              {...tip('快捷键 Ctrl+S')}
              disabled={!canSave}
              onClick={() => void saveDraft()}
            >
              <Icon name="check" size={14} />
              {c.doc.saving ? '保存中…' : '保存'}
            </button>
          }
        />
        {outlineDoc && (
          <nav className="cfg-outline" aria-label="结构大纲">
            <Segmented
              ariaLabel="配置段落"
              value={activeKey}
              onChange={locate}
              options={sections.map(s => {
                const present = hasSection(s.path);
                return {
                  value: s.key,
                  disabled: !present,
                  itemProps: tip(present ? `定位到「${s.label}」` : `未配置「${s.label}」`),
                  label: (
                    <>
                      <Icon name={s.icon} size={16} />
                      <span>{s.label}</span>
                      {s.count !== undefined && <b className="num">{s.count}</b>}
                    </>
                  ),
                };
              })}
            />
          </nav>
        )}
        <LocalError text={saveError || (c.doc.coreChangedExternally ? '配置已更新。保存时只合并无冲突的修改，取消更改可查看最新配置。' : '')} inset />

        {advancedDNS && (
          <div className="cfg-legacy-dns">
            <LocalError
              text="此配置包含已停用的高级 DNS，请选择系统 DNS 或自定义 DNS 后保存。保存会替换旧 DNS 配置，可先使用“导出已保存配置”留存原文。"
              raw
            />
            <div className="cfg-legacy-row">
              <label htmlFor="legacy-dns-choice">DNS 模式</label>
              <Select
                className="inp sm"
                id="legacy-dns-choice"
                ariaLabel="DNS 模式"
                value={dnsChoice}
                disabled={!current || c.doc.saving || filesBusy}
                onChange={(val) => changeDNS(val as 'system' | 'custom', dnsServers)}
                options={[
                  { value: '', label: '请选择 DNS', disabled: true },
                  { value: 'system', label: '系统 DNS' },
                  { value: 'custom', label: '自定义 DNS' },
                ]}
              />
            </div>
            {dnsChoice === 'custom' && (
              <label className="cfg-legacy-area">
                <span>DNS 服务器（每行一个）</span>
                <textarea
                  className="inp"
                  value={dnsServers}
                  disabled={!current || c.doc.saving || filesBusy}
                  onChange={(e) => changeDNS('custom', e.target.value)}
                  aria-label="自定义 DNS 服务器"
                />
              </label>
            )}
            <LocalError text={dnsError} spaced />
          </div>
        )}

        <div className="cfg-code">
          <CodeWorkbench
            ref={editorRef}
            value={activeText}
            format={activeFormat}
            readOnly={viewMode === 'mihomo'}
            disabled={c.doc.saved === null || c.doc.installing}
            onChange={onEditCore}
            highlightLine={hl}
            errorLine={errLine}
            ariaLabel="配置原文"
          />
        </div>
        <footer className="cfg-doc-box">
          <div className="cfg-doc-name">
            <span className="ell" {...tip(fileLabel, true)}>{fileLabel}</span>
            <span className="card-note num">{lineCount} 行</span>
          </div>
          <KState
            tone={c.doc.saved === null ? 'muted' : !parsed.ok ? 'bad' : coreDirty ? 'warn' : 'ok'}
            label={
              c.doc.saved === null
                ? '未读取配置'
                : !parsed.ok
                  ? `第 ${parsed.line + 1} 行${parsed.fieldError ? '格式错误' : '语法错误'}`
                  : legacyYAML
                    ? '保存后转为 JSON'
                    : coreDirty
                      ? '按 Ctrl+S 保存'
                      : isMihomo
                        ? '生效配置 · 只读'
                        : '核心配置 · 可编辑'
            }
            title={c.doc.saved !== null && !parsed.ok ? `第 ${parsed.line + 1} 行：${parsed.error}` : undefined}
          />
        </footer>
      </section>
    </div>
  );
}

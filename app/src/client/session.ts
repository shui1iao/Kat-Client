import { documentPostcheck, isMutationUncertain } from '../lib/errors';
import { editDocument, jsonTree, parseDocument } from './document';
import { extractCoreJSON, mergeCoreJSON } from './configProjection';
import type { DocumentFormat, DocumentReply, DocumentSource } from './types';
export const replyFormat = (format?: DocumentFormat): DocumentFormat => {
  if (format === undefined) return 'json'; // protocol-1 legacy JSON replies
  if (!['json', 'yaml', 'yml'].includes(format)) throw new Error('不支持的配置格式');
  return format;
};
/** The accepted document just before and just after one save. */
interface Version { text: string; format: DocumentFormat }
export interface Commit { before: Version; after: Version }
export const sameVersion = (a: Version, b: Version) => a.text === b.text && a.format === b.format;
interface EditorSave { draft: string; format: DocumentFormat; core: string | null }
interface DocumentAPI { validate(text: string, format: DocumentFormat): Promise<unknown>; apply(text: string, format: DocumentFormat): Promise<DocumentReply> }
// Migration replaces these two subtrees only. Ignore layout and object order,
// but compare number tokens exactly and distinguish a missing key from null.
function migrationSource(overlay: string | null, draft: string, format: DocumentFormat) {
  try {
    const core = overlay ?? (format === 'json' ? draft : extractCoreJSON(draft, format));
    const root = jsonTree(core);
    const key = (n: typeof root | undefined): string => {
      if (!n) return '';
      if (n.children) return '{' + [...n.children.keys()].sort().map(k => JSON.stringify(k) + ':' + key(n.children!.get(k))).join(',') + '}';
      if (n.entries) return '[' + n.entries.map(key).join(',') + ']';
      return typeof n.value === 'number' ? core.slice(n.start, n.end) : JSON.stringify(n.value);
    };
    return key(root.children?.get('kernel')?.children?.get('dns')) + '\n' + key(root.children?.get('client')?.children?.get('tun_dns'));
  } catch {
    return undefined; // An incomplete keystroke is not a replacement DNS configuration.
  }
}

// Ordinary runtime refreshes never enter this object. Only an uncertain mutation
// may adopt a stable public document.get reply through reconcileAccepted(). Accepted source and text/format
// drafts are separate; revision guards include typing-and-undo and format-only
// edits, not just text equality at the moment an asynchronous operation ends.
export class DocumentSession {
  // Local form edits survive page changes, not an application restart. They
  // are not document edits: never serialize them or block other forms' saves.
  readonly formDrafts = new Map<string, unknown>();
  get hasFormDrafts() { return this.formDrafts.size !== 0; }
  // A failed write followed by a failed read can unmount the only form
  // offering Cancel. Its draft must still have an explicit way out.
  discardUnavailableForm(key: 'hotkeys' | 'proxy-bypass') {
    if (this.formDrafts.delete(key)) this.changed();
  }
  saved: string | null = null;
  draft = '';
  // The editor shows only client + kernel. Keep its exact input (even '' or
  // incomplete JSON) separate from the full document and its subscriptions.
  private coreText: string | null = null;
  private lastCoreRevision = -1;
  get coreDraft() { return this.coreText; }
  // Bind the choice to this file's DNS, not unrelated edits in the same draft.
  private migration: { source: string; readable: boolean; input: { choice: 'system' | 'custom'; servers: string } } | null = null;
  get dnsMigration() { return this.migration?.readable ? this.migration.input : null; }
  setDNSMigration(choice: 'system' | 'custom', servers: string) {
    if (this.installing || this.saved === null || this.migration?.readable === false) return;
    const source = this.migration?.source ?? migrationSource(this.coreText, this.draft, this.draftFormat);
    if (source === undefined) return;
    this.migration = { source, readable: true, input: { choice, servers } };
    this.lastCoreRevision = ++this.revision;
    this.changed();
  }
  // Until the first background acceptance `draft` itself is the editing base.
  // Freeze its projection before advancing draft, even for incomplete input.
  private coreOrigin: string | undefined;
  private fullConflict = false;
  get coreChangedExternally() { return this.fullConflict || this.coreOrigin !== undefined; }
  draftFilename = '';
  savedFormat: DocumentFormat = 'json';
  draftFormat: DocumentFormat = 'json';
  revision = 0;
  // A modal holds the accepted document identity as well as the draft revision.
  // This also catches reconciliation that preserves a dirty draft's revision.
  private editors = new Set<{ revision: number; source: DocumentSource | null; saved: string | null }>();
  get editing() { return this.editors.size > 0; }
  beginEntityEdit() {
    const base = { revision: this.revision, source: this.source, saved: this.saved };
    this.editors.add(base);
    return () => { this.editors.delete(base); };
  }
  private assertEditorsCurrent() {
    for (const base of this.editors) if (base.revision !== this.revision || base.source !== this.source || base.saved !== this.saved)
      throw new Error('配置已更新，请重新打开后再编辑');
  }
  path = '';
  source: DocumentSource | null = null;
  saving = false;
  installing = false;
  beginInstall() {
    if (this.saved === null) throw new Error('配置未连接，请先连接后再安装或更新');
    if (this.dirty || this.draftFilename || this.hasFormDrafts) throw new Error('安装或更新前，请先保存或取消未保存草稿');
    if (this.saving || this.selecting || this.uncertain || this.installing) throw new Error('请等待当前操作完成后再安装或更新');
    this.installing = true; this.changed();
  }
  endInstall() { this.installing = false; this.changed(); }
  uncertain = false;
  uncertainVersion = 0;
  private uncertainRevision = 0;
  private committedEditor?: EditorSave;
  markUncertain(revision = this.revision) {
    if (this.uncertain) return;
    this.uncertain = true; this.uncertainVersion++; this.uncertainRevision = revision; this.changed();
  }
  private assertWritable() { if (this.installing) throw new Error('正在安装并切换窗口，请稍候'); if (this.uncertain) throw new Error('CORE_MUTATION_UNCERTAIN'); }
  reconcileAccepted(reply: DocumentReply) {
    if (!this.uncertain || this.saving || this.selecting) return false;
    const preserveDraft = this.revision !== this.uncertainRevision || (!this.committedEditor && (this.dirty || !!this.draftFilename));
    this.accept(reply, preserveDraft, undefined, this.committedEditor);
    this.committedEditor = undefined;
    this.uncertain = false; this.changed(); return true;
  }
  constructor(private api: DocumentAPI, private changed: () => void = () => {}) {}
  get dirty() { return this.saved !== null && (this.migration !== null || this.coreText !== null || this.draft !== this.saved || this.draftFormat !== this.savedFormat); }
  private accept(reply: DocumentReply, preserve: boolean, parsed?: DocumentSource, submitted?: EditorSave) {
    if (typeof reply?.text !== 'string' || (reply.path !== undefined && typeof reply.path !== 'string')) throw new Error('配置文档返回格式无效');
    const format = replyFormat(reply.format), source = parsed ?? parseDocument(reply.text, format);
    if (!preserve) {
      this.migration = null;
      this.draft = reply.text; this.draftFormat = format; this.draftFilename = '';
      this.coreText = null; this.coreOrigin = undefined; this.fullConflict = false; this.revision++;
    } else {
      const sameFile = !this.draftFilename && this.draft === this.saved && this.draftFormat === this.savedFormat;
      const ownSave = submitted && this.draft === submitted.draft && this.draftFormat === submitted.format;
      // A null overlay may be an undo performed while apply was in flight.
      if ((ownSave || sameFile) && this.lastCoreRevision === this.revision) {
        const visible = this.coreText ?? extractCoreJSON(this.draft, this.draftFormat);
        const acceptedCore = extractCoreJSON(reply.text, format);
        const matches = format === 'json' && visible === acceptedCore;
        const origin = ownSave && submitted ? submitted.core ?? extractCoreJSON(submitted.draft, submitted.format)
          : this.coreOrigin ?? extractCoreJSON(this.draft, this.draftFormat);
        this.coreOrigin = matches || origin === acceptedCore ? undefined : origin;
        this.coreText = matches ? null : visible;
        this.draft = reply.text; this.draftFormat = format; this.draftFilename = '';
        this.lastCoreRevision = ++this.revision;
      } else if (this.saved !== reply.text || this.savedFormat !== format) {
        // A whole imported file has its own hidden data. Never replace a newer
        // workspace with it just because the projected fields can be merged.
        this.fullConflict = this.draft !== reply.text || this.draftFormat !== format;
      }
    }
    this.saved = reply.text; this.source = source; this.path = reply.path ?? this.path; this.savedFormat = format;
  }
  // All writes share this boundary, including queued group selections. Never
  // classify validation or ordinary network errors as post-commit failures.
  private async apply(text: string, format: DocumentFormat, revision: number, preserve: boolean, parsed?: DocumentSource, submitted?: EditorSave) {
    let reply: DocumentReply;
    try {
      reply = await this.api.apply(text, format);
    } catch (e) {
      const warning = documentPostcheck(e);
      if (warning) this.committedEditor = submitted;
      if (warning || isMutationUncertain(e)) this.markUncertain(revision);
      throw warning ?? e;
    }
    this.assertWritable();
    try {
      const unchanged = reply.text === text && replyFormat(reply.format) === format;
      this.accept(reply, preserve || this.revision !== revision, unchanged ? parsed : undefined, submitted);
    } catch {
      this.markUncertain(revision);
      throw new Error('DOCUMENT_REPLY_INVALID');
    }
    this.changed();
  }
  load(reply: DocumentReply) {
    this.assertWritable();
    if (this.saving) throw new Error('正在保存');
    if (this.dirty) throw new Error('原文有未保存草稿');
    this.accept(reply, false); this.changed();
  }
  setCoreDraft(text: string | null) {
    if (this.installing || this.saved === null || this.coreText === text) return;
    if (this.migration) {
      const source = migrationSource(text, this.draft, this.draftFormat);
      if (source !== undefined && source !== this.migration.source) this.migration = null;
      else this.migration.readable = source !== undefined;
    }
    this.coreText = text;
    if (text === null) this.coreOrigin = undefined;
    this.lastCoreRevision = ++this.revision;
    this.changed();
  }
  setDraft(text: string, format: DocumentFormat = this.draftFormat, filename = format === this.draftFormat ? this.draftFilename : '') {
    if (this.installing) return;
    this.draftFormat = replyFormat(format); this.draft = text; this.draftFilename = filename;
    this.migration = null;
    this.coreText = null; this.coreOrigin = undefined; this.fullConflict = false; this.revision++; this.changed();
  }
  cancel() { if (this.saved !== null && !this.saving) this.setDraft(this.saved, this.savedFormat, ''); }
  async save(text?: string, format = this.draftFormat, background = false): Promise<Commit> {
    this.assertWritable();
    this.assertEditorsCurrent();
    if (this.saving) throw new Error('正在保存');
    if (this.saved === null) throw new Error('配置未连接');
    // Only an implicit foreground save consumes the editor. Explicit background
    // candidates must neither include the overlay nor clear it on acceptance.
    const ownSave = text === undefined && !background;
    if (ownSave && this.fullConflict) throw new Error('导入后配置已更新。请保留修改内容，取消更改后重新核对导入文件');
    const submitted = ownSave ? { draft: this.draft, format: this.draftFormat, core: this.coreText } : undefined;
    if (ownSave && this.coreText !== null) {
      text = mergeCoreJSON(this.draft, this.draftFormat, this.coreText, this.coreOrigin);
      format = 'json';
    } else if (!background && this.coreText !== null) throw new Error('原文有未保存草稿');
    text ??= this.draft;
    const parsed = parseDocument(text, format);
    const revision = this.revision, accepted = this.source;
    const preserveDraft = background && (this.dirty || !!this.draftFilename);
    this.saving = true; this.changed();
    try {
      await this.selectionTail;
      this.assertWritable();
      if (this.source !== accepted) throw new Error('配置已更新，请核对草稿后重新保存');
      this.assertEditorsCurrent();
      await this.api.validate(text, format);
      this.assertWritable();
      this.assertEditorsCurrent();
      const before = { text: this.saved, format: this.savedFormat };
      await this.apply(text, format, revision, preserveDraft, parsed, submitted);
      return { before, after: { text: this.saved, format: this.savedFormat } };
    } catch (e) { if (isMutationUncertain(e)) this.markUncertain(revision); throw e; }
    finally { this.saving = false; this.changed(); }
  }
  /** Resolves when nothing is being written, however many writes were queued meanwhile. */
  async idle() { while (this.saving || this.selecting) await new Promise(r => setTimeout(r, 30)); }
  private selectionTail:Promise<void>=Promise.resolve();
  private selecting=0;
  // Serialize document writes without entering saving. Each queued selection is
  // derived from the latest accepted source, so different groups cannot clobber
  // one another and the native tray shares exactly the same apply path.
  select(fn:(d:DocumentSource)=>void):Promise<void>{
    this.assertWritable();if(this.saving)throw new Error('正在保存');
    this.selecting++;
    const work=this.selectionTail.then(async()=>{
      this.assertWritable();this.assertEditorsCurrent();
      if(this.saved===null)throw new Error('配置未连接');
      if(this.dirty||this.draftFilename)throw new Error('请先保存或取消当前草稿');
      const next=editDocument(this.saved,fn,this.savedFormat);if(next===this.saved)return;
      await this.apply(next, this.savedFormat, this.revision, false);
    });
    this.selectionTail=work.catch(()=>{});return work.finally(()=>{this.selecting--;});
  }
  async edit(fn: (d: DocumentSource) => void): Promise<Commit | undefined> {
    await this.selectionTail;
    this.assertWritable();
    this.assertEditorsCurrent();
    if (this.saved === null) throw new Error('配置未连接');
    if (this.dirty) throw new Error('原文有未保存草稿');
    const next = editDocument(this.saved, fn, this.savedFormat);
    if (next !== this.saved) return this.save(next, this.savedFormat);
  }
}

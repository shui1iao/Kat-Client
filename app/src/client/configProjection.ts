import { convertDocument, formatDocument, parseDocument, readDocument } from './document';
import type { DocumentFormat, DocumentSource } from './types';

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

/**
 * Extract only the main configuration sections (client + kernel) as clean JSON,
 * hiding internal subscription snapshot/metadata arrays from the editor view.
 */
export function extractCoreJSON(docText: string, format: DocumentFormat): string {
  if (!docText) return '';
  const jsonText = format === 'json' ? docText : convertDocument(docText, format, 'json');
  const root = readDocument(jsonText, 'json');
  if (!isPlainObject(root)) return formatDocument(jsonText, 'json');
  const core: Record<string, unknown> = {};
  if (root.client !== undefined) core.client = root.client;
  if (root.kernel !== undefined) core.kernel = root.kernel;
  return JSON.stringify(core, null, 2) + '\n';
}

export function parseCoreJSON(coreText: string): { client: DocumentSource['client']; kernel: DocumentSource['kernel'] } {
  const raw = readDocument(coreText, 'json');
  if (!isPlainObject(raw)) throw new Error('配置根对象必须是 JSON 对象');
  if (!isPlainObject(raw.client)) throw new Error('缺少 client（系统设置）对象');
  if (!isPlainObject(raw.kernel)) throw new Error('缺少 kernel（节点、策略组与规则）对象');
  const candidate = JSON.stringify({ schema_version: 1, client: raw.client, kernel: raw.kernel });
  const parsed = parseDocument(candidate, 'json');
  return { client: parsed.client, kernel: parsed.kernel };
}

export function formatCoreJSON(coreText: string): string {
  const raw = readDocument(coreText, 'json');
  if (!isPlainObject(raw)) throw new Error('配置根对象必须是 JSON 对象');
  return JSON.stringify(raw, null, 2) + '\n';
}

/**
 * Merge edited core JSON (client + kernel) back onto the base full Kat document,
 * preserving hidden subscription metadata/overlays intact and normalizing to JSON.
 */
export function mergeCoreJSON(baseText: string, baseFormat: DocumentFormat, editedCoreText: string): string {
  const edited = readDocument(editedCoreText, 'json');
  if (!isPlainObject(edited)) throw new Error('配置根对象必须是 JSON 对象');
  if (!isPlainObject(edited.client)) throw new Error('缺少 client（系统设置）对象');
  if (!isPlainObject(edited.kernel)) throw new Error('缺少 kernel（节点、策略组与规则）对象');

  const baseJSON = baseText ? (baseFormat === 'json' ? baseText : convertDocument(baseText, baseFormat, 'json')) : '{}';
  const baseObj = readDocument(baseJSON, 'json');
  const merged: Record<string, unknown> = isPlainObject(baseObj) ? { ...baseObj } : {};
  merged.schema_version = 1;
  merged.client = edited.client;
  merged.kernel = edited.kernel;
  const text = JSON.stringify(merged, null, 2) + '\n';
  parseDocument(text, 'json');
  return text;
}

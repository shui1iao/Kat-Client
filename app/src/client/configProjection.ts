import { convertDocument, formatDocument, jsonTree, parseDocument, readDocument } from './document';
import type { DocumentFormat, DocumentSource } from './types';

type Node = ReturnType<typeof jsonTree>;
const sections = ['client', 'kernel'] as const;
const slice = (text: string, n: Node) => text.slice(n.start, n.end);
const asJSON = (text: string, format: DocumentFormat) => format === 'json' ? text : convertDocument(text, format, 'json');

// Hide subscription data without ever round-tripping numbers through JS Number.
export function extractCoreJSON(docText: string, format: DocumentFormat): string {
  if (!docText) return '';
  const text = asJSON(docText, format), root = jsonTree(text);
  if (!root.children) throw new Error('配置根对象必须是 JSON 对象');
  const fields = sections.flatMap(key => {
    const part = root.children!.get(key);
    return part ? [`"${key}":${slice(text, part)}`] : [];
  });
  return formatDocument('{' + fields.join(',') + '}', 'json');
}

function checkCore(raw: any) {
  const object = (v: unknown) => !!v && typeof v === 'object' && !Array.isArray(v);
  if (!object(raw)) throw new Error('配置根对象必须是 JSON 对象');
  if (!object(raw.client)) throw new Error('缺少 client（系统设置）对象');
  if (!object(raw.kernel)) throw new Error('缺少 kernel（节点、策略组与规则）对象');
  if (Object.keys(raw).some(k => k !== 'client' && k !== 'kernel')) throw new Error('此处仅可编辑 client 和 kernel，完整配置请使用导入');
}

export function parseCoreJSON(coreText: string): { client: DocumentSource['client']; kernel: DocumentSource['kernel'] } {
  const raw = readDocument(coreText, 'json');
  checkCore(raw);
  const parsed = parseDocument(coreText.replace('{', '{"schema_version":1,'), 'json');
  return { client: parsed.client, kernel: parsed.kernel };
}

export function formatCoreJSON(coreText: string): string {
  const raw = readDocument(coreText, 'json');
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('配置根对象必须是 JSON 对象');
  return formatDocument(coreText, 'json');
}

// Object order and whitespace are immaterial. Number tokens, absent keys and
// explicit nulls remain distinct, even above Number.MAX_SAFE_INTEGER.
function equal(a: string, x: Node | undefined, b: string, y: Node | undefined): boolean {
  if (!x || !y) return x === y;
  if (x.children) {
    if (!y.children || x.children.size !== y.children.size) return false;
    for (const [k, n] of x.children) if (!equal(a, n, b, y.children.get(k))) return false;
    return true;
  }
  if (x.entries) return x.entries.length === y.entries?.length && x.entries.every((n, i) => equal(a, n, b, y.entries![i]));
  return typeof x.value === 'number' ? slice(a, x) === slice(b, y) : x.value === y.value;
}

// Arrays are atomic: an index is not an identity after a subscription refresh.
// Replay independent object fields only, keeping the latest raw token for any
// field the editor didn't change. Never infer deletions from the projection.
export function mergeCoreJSON(baseText: string, baseFormat: DocumentFormat, editedCoreText: string, origin?: string): string {
  const current = baseText ? asJSON(baseText, baseFormat) : '{"schema_version":1}';
  const root = jsonTree(current), edit = jsonTree(editedCoreText);
  if (!root.children) throw new Error('配置根对象必须是 JSON 对象');
  checkCore(edit.value);
  const start = origin === undefined ? root : jsonTree(origin);
  const before = origin ?? current;
  const merge = (base: Node | undefined, local: Node | undefined, latest: Node | undefined, path: string): string | undefined => {
    if (equal(before, base, editedCoreText, local) || equal(current, latest, editedCoreText, local)) return latest && slice(current, latest);
    if (equal(before, base, current, latest)) return local && slice(editedCoreText, local);
    if ((base && !base.children) || !local?.children || !latest?.children) {
      throw new Error(`草稿与后台更新冲突（${path}），未保存。请保留修改内容，取消更改后在新配置上重新编辑`);
    }
    const fields: string[] = [];
    for (const key of new Set([...latest.children.keys(), ...local.children.keys()])) {
      const field = /^[a-z_][a-z_0-9-]{0,40}$/.test(key) ? path + '.' + key : path;
      const value = merge(base?.children?.get(key), local.children.get(key), latest.children.get(key), field);
      if (value !== undefined) fields.push(JSON.stringify(key) + ':' + value);
    }
    return '{' + fields.join(',') + '}';
  };
  let text = current;
  const replacements = sections.map(key => ({ node: root.children!.get(key), key,
    value: merge(start.children?.get(key), edit.children!.get(key), root.children!.get(key), key) }));
  // Replace only these two value spans, never re-serialize hidden sections.
  for (const {node, key, value} of replacements.sort((a, b) => (b.node?.start ?? -1) - (a.node?.start ?? -1))) {
    if (value === undefined) throw new Error('缺少配置段，请重新导入');
    if (node) text = text.slice(0, node.start) + value + text.slice(node.end);
    else text = text.slice(0, root.start + 1) + `"${key}":${value},` + text.slice(root.start + 1);
  }
  const final = parseDocument(text, 'json');
  if (final.subscriptions?.length) checkOwnership(current, root, text, jsonTree(text));
  return text;
}

// These four subscription resources have no local overlay. Groups and rules
// do support local changes and are handled by the core, not this guard.
function checkOwnership(before: string, root: Node, after: string, result: Node) {
  const kernel = root.children!.get('kernel')?.children, next = result.children!.get('kernel')!.children!;
  const reject = () => { throw new Error('订阅提供的节点、规则集和数据库不能在原文中覆盖，请通过订阅更新'); };
  for (const sub of root.children!.get('subscriptions')?.entries ?? []) {
    if (sub.value.active === false) continue;
    const snapshot = sub.children?.get('snapshot')?.children;
    for (const key of ['geoip', 'asn']) {
      const remote = snapshot?.get(key);
      if (remote?.value != null && !equal(before, kernel?.get(key), after, next.get(key)) && !equal(before, remote, after, next.get(key))) reject();
    }
    for (const key of ['outbounds', 'rule_sets']) {
      const owned = snapshot?.get(key)?.entries;
      if (!owned?.length) continue;
      const byName = (list?: Node[]) => new Map(list?.map(n => [n.value?.name, n] as const));
      const old = byName(kernel?.get(key)?.entries), entries = next.get(key)?.entries;
      const updated = byName(entries);
      if (entries && updated.size !== entries.length) reject();
      for (const item of owned) {
        const name = item.value?.name;
        if (!equal(before, old.get(name), after, updated.get(name)) && !equal(before, item, after, updated.get(name))) reject();
      }
    }
  }
}

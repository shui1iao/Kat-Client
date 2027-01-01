import type { DocumentFormat, DocumentSource, DesktopSettingsReply, DesktopPreferences, SaveReply, DiagnosticReply, LogEntry } from './types';
import { replyFormat, type DocumentSession } from './session';
import { setField } from './document';
import { eventName } from './eventNames';
import { findKatTunReservedOverlap, isValidIPv4, isValidIPv6 } from '../lib/netAddr';

export type DNSMode = 'default'|'system'|'custom'|'legacy';
export const MAX_TUN_EXCLUDE_CIDRS = 32;

interface NetworkDraft {
  http_port: string;
  socks_port: string;
  mixed_port: string;
  allow_lan: boolean;
  ipv6: boolean;
  probe_url: string;
  dns_mode: DNSMode;
  servers: string[];
  respect_rules: boolean;
  cache_entries: string;
  advanced_dns: boolean;
}

export function networkDraft(d: DocumentSource): NetworkDraft {
  const dns = d.kernel.dns;
  const advanced =
    (!!dns && ['hosts', 'rules', 'nameserver-policy'].some((k) => Object.prototype.hasOwnProperty.call(dns, k))) ||
    (!!d.client.tun_dns && ['remote', 'fake_ip', 'fake_ip_filter'].some((k) => Object.prototype.hasOwnProperty.call(d.client.tun_dns, k)));
  const legacy = dns?.server && dns.server !== 'system' ? dns.server : undefined;
  const servers = Array.isArray(dns?.servers) ? dns.servers : [];
  return {
    http_port: String(d.client.http_port ?? ''),
    socks_port: String(d.client.socks_port ?? ''),
    mixed_port: d.client.mixed_port ? String(d.client.mixed_port) : '',
    allow_lan: Boolean(d.client.allow_lan),
    ipv6: Boolean(d.client.ipv6),
    probe_url: d.client.probe_url ?? '',
    cache_entries: String(dns?.cache_entries ?? ''),
    dns_mode: (servers.length && !(servers.length === 1 && servers[0] === 'system')) || legacy ? 'custom' : 'system',
    servers: [...(servers.length ? servers : legacy ? [legacy] : [])],
    respect_rules: Boolean(dns?.respect_rules),
    advanced_dns: advanced,
  };
}

export function dnsCacheError(v: NetworkDraft): string {
  const n = v.cache_entries === '' ? undefined : Number(v.cache_entries);
  if (n !== undefined && (!Number.isInteger(n) || n < 0 || n > 4096)) return 'DNS 缓存须为 0–4096';
  return '';
}

export function patchNetwork(d: DocumentSource, v: NetworkDraft, changed: ReadonlySet<keyof NetworkDraft>) {
  if (changed.has('cache_entries') || changed.has('dns_mode') || changed.has('servers')) {
    const error = dnsCacheError(v);
    if (error) throw new Error(error);
  }
  const nextPorts: { http_port?: number; socks_port?: number; mixed_port?: number } = {
    http_port: d.client.http_port,
    socks_port: d.client.socks_port,
    mixed_port: d.client.mixed_port,
  };
  for (const key of ['http_port', 'socks_port'] as const) {
    if (changed.has(key)) {
      const n = v[key] === '' ? undefined : Number(v[key]);
      if (n !== undefined && (!Number.isInteger(n) || n < 1 || n > 65535)) throw new Error('端口须为 1–65535');
      nextPorts[key] = n;
    }
  }
  if (changed.has('mixed_port')) {
    const raw = v.mixed_port.trim();
    const n = raw === '' || raw === '0' ? undefined : Number(raw);
    if (n !== undefined && (!Number.isInteger(n) || n < 1 || n > 65535)) throw new Error('混合端口须为 1–65535（留空或 0 为关闭）');
    nextPorts.mixed_port = n;
  }
  if (
    (changed.has('http_port') || changed.has('socks_port') || changed.has('mixed_port')) &&
    nextPorts.mixed_port !== undefined &&
    nextPorts.mixed_port > 0
  ) {
    const effHttp = nextPorts.http_port ?? 7890;
    const effSocks = nextPorts.socks_port ?? 7891;
    if (nextPorts.mixed_port === effHttp || nextPorts.mixed_port === effSocks) {
      throw new Error('混合端口不能与 HTTP 或 SOCKS 端口相同');
    }
  }
  for (const key of ['http_port', 'socks_port', 'mixed_port'] as const) {
    if (changed.has(key)) setField(d.client, key, nextPorts[key]);
  }
  if (changed.has('allow_lan')) setField(d.client, 'allow_lan', v.allow_lan);
  if (changed.has('ipv6')) setField(d.client, 'ipv6', v.ipv6);
  if (changed.has('probe_url')) setField(d.client, 'probe_url', v.probe_url.trim());
  if (changed.has('cache_entries')) {
    const n = v.cache_entries === '' ? undefined : Number(v.cache_entries);
    d.kernel.dns ??= {};
    setField(d.kernel.dns, 'cache_entries', n);
  }
  if (changed.has('respect_rules')) {
    d.kernel.dns ??= {};
    setField(d.kernel.dns, 'respect_rules', v.respect_rules ? true : undefined);
  }
  if (changed.has('dns_mode') || changed.has('servers') || changed.has('advanced_dns')) {
    if (v.advanced_dns) throw new Error('此配置包含已停用的高级 DNS，请选择系统 DNS 或自定义 DNS 后保存');
    delete d.client.tun_dns;
    if (d.kernel.dns) {
      delete d.kernel.dns.hosts;
      delete d.kernel.dns.rules;
      delete d.kernel.dns['nameserver-policy'];
    }
    const dns = (d.kernel.dns ??= {});
    delete dns.server;
    if (v.dns_mode === 'default') delete dns.servers;
    else if (v.dns_mode === 'system') {
      delete dns.servers;
      dns.server = 'system';
    } else {
      const servers = v.servers.map((s) => s.trim());
      if (!servers.length || servers.some((s) => !s)) throw new Error('请填写 DNS 服务器');
      if (servers.includes('system')) {
        if (servers.length !== 1) throw new Error('系统 DNS 不能与自定义服务器混用');
        delete dns.servers;
        dns.server = 'system';
      } else dns.servers = servers;
    }
  }
}

export function tunExcludeText(d: DocumentSource): string {
  const list = Array.isArray(d.client.tun_exclude_cidrs) ? d.client.tun_exclude_cidrs : [];
  return list.filter((x): x is string => typeof x === 'string' && x.trim().length > 0).join('\n');
}

export function parseTunExcludeCidrs(text: string): { cidrs: string[]; error: string } {
  const rawTokens = text
    .split(/[\r\n,;\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const seen = new Set<string>();
  const cidrs: string[] = [];
  for (const token of rawTokens) {
    const parts = token.split('/');
    if (parts.length !== 2 || !parts[0] || !/^\d{1,3}$/.test(parts[1])) {
      return { cidrs: [], error: `无效的 CIDR 网段：${token}` };
    }
    const [ip, prefixStr] = parts;
    const prefix = Number(prefixStr);
    if (isValidIPv4(ip)) {
      if (prefix === 0) return { cidrs: [], error: '不能排除默认路由 0.0.0.0/0' };
      if (!Number.isInteger(prefix) || prefix < 1 || prefix > 32) {
        return { cidrs: [], error: `IPv4 前缀长度须为 1–32：${token}` };
      }
    } else if (!ip.includes('[') && !ip.includes(']') && !ip.includes('%') && isValidIPv6(ip)) {
      if (prefix === 0) return { cidrs: [], error: '不能排除默认路由 ::/0' };
      if (!Number.isInteger(prefix) || prefix < 1 || prefix > 128) {
        return { cidrs: [], error: `IPv6 前缀长度须为 1–128：${token}` };
      }
    } else {
      return { cidrs: [], error: `无效的 CIDR 网段：${token}` };
    }
    const reservedConflict = findKatTunReservedOverlap(ip, prefix);
    if (reservedConflict === '0.0.0.0/0') {
      return { cidrs: [], error: '不能排除默认路由 0.0.0.0/0' };
    }
    if (reservedConflict) {
      return { cidrs: [], error: `与 Kat TUN/FakeIP 保留网段冲突（${reservedConflict}）：${token}` };
    }
    const norm = `${ip}/${prefix}`;
    if (!seen.has(norm)) {
      seen.add(norm);
      cidrs.push(norm);
    }
  }
  if (cidrs.length > MAX_TUN_EXCLUDE_CIDRS) {
    return { cidrs: [], error: `TUN 排除网段最多支持 ${MAX_TUN_EXCLUDE_CIDRS} 条（当前 ${cidrs.length} 条）` };
  }
  return { cidrs, error: '' };
}

export function patchTunExcludeCidrs(d: DocumentSource, text: string) {
  const { cidrs, error } = parseTunExcludeCidrs(text);
  if (error) throw new Error(error);
  setField(d.client, 'tun_exclude_cidrs', cidrs.length ? cidrs : undefined);
}

// Failed settings updates must read actual host state, not keep a toggled UI.
export async function updatePreferences(
  api: { get: () => Promise<DesktopSettingsReply>; set: (patch: Partial<DesktopPreferences>) => Promise<DesktopSettingsReply> },
  patch: Partial<DesktopPreferences>,
  accept: (r: DesktopSettingsReply | null) => void,
) {
  try {
    accept(await api.set(patch));
  } catch (e) {
    try {
      accept(await api.get());
    } catch {
      accept(null);
    }
    throw e;
  }
}

// File cancellation is a no-op. A dialog opened before concurrent typing must
// not silently replace the new draft either. No validation or apply happens here.
export async function stageDraft(
  doc: DocumentSession,
  read: () => Promise<{ text: string; format?: DocumentFormat; filename?: string } | null>,
  confirm: () => Promise<boolean>,
) {
  if (doc.saving) throw new Error('正在保存');
  if (doc.saved === null) throw new Error('配置未连接');
  const initial = doc.revision, accepted = doc.source;
  if (doc.dirty) {
    if (!(await confirm())) return false;
    if (doc.revision !== initial || doc.source !== accepted) return false;
  }
  if (doc.saving) throw new Error('正在保存');
  const before = doc.revision;
  const result = await read();
  if (result === null) return false;
  if (doc.saving) throw new Error('正在保存');
  if (doc.revision !== before || doc.source !== accepted) {
    const current = doc.revision, source = doc.source;
    if (!(await confirm())) return false;
    if (doc.revision !== current || doc.source !== source) return false;
  }
  if (doc.saving) throw new Error('正在保存');
  doc.setDraft(result.text, replyFormat(result.format), result.filename ?? '');
  return true;
}

export async function exportSaved(confirm: () => Promise<boolean>, save: () => Promise<SaveReply>) {
  if (!(await confirm())) return false;
  return (await save()).saved;
}

// Shared accepted filename: drafts never rename the on-disk document.
export const savedDocumentFilename = (doc: { path: string; savedFormat: DocumentFormat }) =>
  filenameOnly(doc.path || `kat-client.${doc.savedFormat}`);
export const filenameOnly = (s: string) => s.split(/[\\/]/).at(-1)?.slice(0, 180) || 'kat-client.json';

function processEvidenceText(p: LogEntry['process']): string {
  if (!p) return '';
  const os = 'os_error' in p ? ` os_error=${p.os_error ?? 'unknown'}` : '';
  switch (p.kind) {
    case 'transport':
      return 'transport' + os;
    case 'terminate_requested':
      return 'termination_requested (request only)';
    case 'terminate_result':
      return `terminate_result=${p.ok ? 'ok' : 'error'}${os}`;
    case 'exit':
      return `native_exit=${p.code === undefined ? 'unknown' : p.code + ' (0x' + p.code.toString(16).padStart(8, '0') + ')'} wait_failed=${p.wait_failed} termination_requested=${p.termination_requested}${os}`;
  }
}

export function tunDiagnosticText(e: LogEntry): string {
  const t = e.tun;
  const d = t?.detail;
  const m = e.meta;
  return [
    processEvidenceText(e.process),
    e.runtime
      ? Object.entries(e.runtime)
          .map(([k, v]) => `${k}=${k === 'elevation' || k === 'transport' ? JSON.stringify(v) : v}`)
          .join(' ')
      : '',
    t && d
      ? `gui_operation=${t.attempt} phase=${t.phase} stage=${d.stage}${d.code ? ' code=' + d.code : ''} native=${d.native ?? 'unknown'}${d.recorded === undefined ? '' : ' recorded=' + d.recorded} change=${(Array.isArray(d.changes) ? d.changes : []).join(',')}${d.removal ? ' removal=' + JSON.stringify(d.removal) : ''}${d.api ? ' api=' + d.api : ''}${d.win32 ? ' win32=' + d.win32 : ''}`
      : '',
    e.reason ? 'reason=' + e.reason : '',
    e.rule ? 'rule=' + e.rule : '',
    e.cause ? 'cause=' + e.cause : '',
    e.win32 ? 'win32=' + e.win32 : '',
    m
      ? `operation=${m.operation} id=${m.operation_id} phase=${m.phase} generation=${m.generation} revision=${m.revision} result=${m.outcome} domain=${m.domain} elapsed=${m.elapsed_ms}ms${m.primary_id ? ' primary=' + m.primary_id : ''} dropped=${m.dropped} suppressed=${m.suppressed}`
      : '',
  ]
    .filter(Boolean)
    .join(' · ');
}

// Go trims trailing zeroes in RFC3339Nano. Parse the offset at whole-second
// precision and keep the fraction separate: epoch nanoseconds would lose bits.
function diagnosticTime(value: string) {
  const match = /^(\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d)(?:\.(\d{1,9}))?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/i.exec(value);
  if (!match) return null;
  const [, whole, fraction = '', zone] = match;
  const ms = Date.parse(whole + zone);
  // Date.parse can silently carry an impossible day into the next month.
  const day = Number(whole.slice(8, 10));
  if (!Number.isFinite(ms) || (day > 28 && new Date(whole + 'Z').getUTCDate() !== day)) return null;
  return { ms, nanos: Number(fraction.padEnd(9, '0')) };
}

export function diagnosticEvents(data: DiagnosticReply | null, level: string, search: string) {
  const source = (e: LogEntry, fallback: string) => ({
    ...e,
    source: ({ gui: '宿主', core: '内核', service: '服务', bridge: '桥' } as Record<string, string>)[e.meta?.component ?? ''] ?? fallback,
  });
  const values = [
    ...(Array.isArray(data?.history?.entries) ? data.history.entries : []).map((e) => source(e, '历史')),
    ...(Array.isArray(data?.service_history?.entries) ? data.service_history.entries : []).map((e) => source(e, '服务')),
    ...(Array.isArray(data?.host_events) ? data.host_events : []).slice(-500).map((e) => source(e, '宿主')),
    ...(Array.isArray(data?.core_events) ? data.core_events : []).slice(-500).map((e) => source(e, '内核')),
  ];
  const seen = new Set<string>();
  return values
    .reverse()
    .filter((e) => {
      const key = [e.meta?.component ?? e.source, e.meta?.instance ?? 0, e.seq, e.event].join(':');
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .map(event => ({ event, at: diagnosticTime(event.time) }))
    .sort((a, b) => {
      const seq = (b.event.seq ?? 0) - (a.event.seq ?? 0);
      if (a.at && b.at) return b.at.ms - a.at.ms || b.at.nanos - a.at.nanos || seq;
      // Keep legacy text in its old order after the dated events.
      if (a.at || b.at) return a.at ? -1 : 1;
      return String(b.event.time ?? '').localeCompare(String(a.event.time ?? '')) || seq;
    })
    .map(({ event }) => event)
    .filter(
      (e) =>
        (level === 'all' || e.level === level) &&
        // Routine observations are opt-in, but a failed observation is a real warning.
        !(level === 'all' && e.event === 'runtime.observation' && e.level === 'debug') &&
        (!search || [e.event ?? '', eventName(e.event ?? ''), e.group ?? '', e.code ?? '', tunDiagnosticText(e)].some((s) => String(s).toLowerCase().includes(search.toLowerCase()))),
    );
}

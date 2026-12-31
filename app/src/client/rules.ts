import { isValidIPv4, isValidIPv6 } from '../lib/netAddr';
import type { DocumentSource, SourceObject } from './types';

export const MATCH_FIELDS = [
  'process_name',
  'domain',
  'domain_suffix',
  'domain_keyword',
  'ip_cidr',
  'src_ip_cidr',
  'geoip',
  'dst_port',
  'network',
  'rule_set',
  'domain_regex',
  'domain_wildcard',
  'geosite',
  'ip_suffix',
  'ip_asn',
  'src_ip_asn',
  'src_geoip',
  'src_port',
  'in_port',
  'in_name',
  'in_type',
  'protocol',
];

export const NO_RESOLVE_FIELDS = new Set(['ip_cidr', 'ip_suffix', 'ip_asn', 'geoip', 'rule_set']);
export const supportsNoResolve = (field: string) => NO_RESOLVE_FIELDS.has(field);

// A draft may be valid JSON but unsafe to walk (e.g. and: [null]) or
// display (e.g. an object as the target). Leave rule semantics to the core.
export function isRuleObject(r: unknown): r is SourceObject {
  if (!r || typeof r !== 'object' || Array.isArray(r)) return false;
  const rule = r as SourceObject;
  return (rule.action == null || typeof rule.action === 'string') &&
    (rule.outbound == null || typeof rule.outbound === 'string') &&
    (rule.no_resolve == null || typeof rule.no_resolve === 'boolean') &&
    (rule.and == null || (Array.isArray(rule.and) && rule.and.every(isRuleObject))) &&
    (rule.or == null || (Array.isArray(rule.or) && rule.or.every(isRuleObject))) &&
    (rule.not == null || isRuleObject(rule.not));
}

export function simpleMatch(rule: SourceObject) {
  const fields = MATCH_FIELDS.filter((k) => typeof rule[k] === 'string');
  return fields.length === 1 && !rule.and && !rule.or && !rule.not ? fields[0] : null;
}

export const targetOf = (r: SourceObject) => r.outbound ?? r.action ?? '';

export function ruleSearchText(rule: SourceObject, typeLabel: string) {
  const field = simpleMatch(rule);
  const content = field
    ? `${field} ${rule[field]} ${targetOf(rule)}${rule.no_resolve ? ' no_resolve' : ''}`
    : JSON.stringify(rule);
  return `${content} ${typeLabel}${rule.no_resolve ? ' no-resolve' : ''}`.toLowerCase();
}

export function parseRawRule(text: string): SourceObject {
  if (!text.trim()) throw new Error('请填写规则 JSON');
  const rule: unknown = JSON.parse(text);
  if (!isRuleObject(rule)) throw new Error('规则须为有效的 JSON 对象');
  const field = simpleMatch(rule);
  const condition = field ? rule[field].trim() : rule.and?.length || rule.or?.length || rule.not;
  if (!condition || !targetOf(rule).trim()) throw new Error('请填写匹配内容与出站');
  return rule;
}

export function editRule(old: SourceObject, field: string, value: string, target: string, noResolve: boolean) {
  if (!MATCH_FIELDS.includes(field) || !value.trim() || !target) throw new Error('请填写匹配内容与出站');
  const next = structuredClone(old);
  for (const f of MATCH_FIELDS) delete next[f];
  delete next.action;
  delete next.outbound;
  next[field] = value.trim();
  if (target === 'direct' || target === 'reject') next.action = target;
  else next.outbound = target;
  if (noResolve && supportsNoResolve(field)) next.no_resolve = true;
  else delete next.no_resolve;
  return next;
}

function parsePlainIPBits(raw: string): { maxBits: number; bits: number } | null {
  const slash = raw.indexOf('/');
  if (slash <= 0 || slash !== raw.lastIndexOf('/')) return null;
  const addr = raw.slice(0, slash);
  const bitsStr = raw.slice(slash + 1);
  if (!/^(?:0|[1-9]\d{0,2})$/.test(bitsStr)) return null;
  const bits = Number(bitsStr);
  if (isValidIPv4(addr)) return { maxBits: 32, bits };
  if (!addr.includes('[') && !addr.includes(']') && !addr.includes('%') && isValidIPv6(addr)) {
    return { maxBits: 128, bits };
  }
  return null;
}

// Rule sets and routing databases are kernel top-level fields (kernel.rule_sets,
// kernel.geoip, ...). Rules owned by an active subscription reference the
// rule sets and databases carried by that subscription's snapshot, which the
// kernel materializes at apply time, so they count as defined too.
function routingScopes(source: DocumentSource): SourceObject[] {
  const kernel = (source.kernel ?? {}) as SourceObject;
  const scopes: SourceObject[] = [kernel];
  if (kernel.routing && typeof kernel.routing === 'object') scopes.push(kernel.routing as SourceObject);
  for (const s of source.subscriptions ?? []) {
    if (s.active !== false && s.snapshot && typeof s.snapshot === 'object') scopes.push(s.snapshot);
  }
  return scopes;
}
const hasRoutingDatabase = (source: DocumentSource, key: 'geoip' | 'asn' | 'geosite') =>
  routingScopes(source).some((scope) => !!scope[key]);
const hasRuleSet = (source: DocumentSource, name: string) =>
  routingScopes(source).some(
    (scope) => Array.isArray(scope.rule_sets) && scope.rule_sets.some((x: SourceObject) => x?.name === name),
  );

export function validateRuleValue(field: string, rawValue: string, source?: DocumentSource | null): string {
  const v = rawValue.trim();
  if (!v) return '请填写匹配内容';

  switch (field) {
    case 'ip_cidr':
    case 'src_ip_cidr': {
      const parsed = parsePlainIPBits(v);
      if (!parsed || parsed.bits < 0 || parsed.bits > parsed.maxBits) {
        return 'IP 网段格式无效，请使用 CIDR 格式（如 192.168.0.0/16）';
      }
      return '';
    }
    case 'ip_suffix': {
      const parsed = parsePlainIPBits(v);
      if (!parsed || parsed.bits < 1 || parsed.bits > parsed.maxBits) {
        return 'IP 后缀须为 ADDRESS/BITS（如 0.0.0.1/8）';
      }
      return '';
    }
    case 'ip_asn':
    case 'src_ip_asn': {
      const m = /^(?:AS)?(\d+)$/i.exec(v);
      const n = m ? Number(m[1]) : NaN;
      if (!m || !Number.isSafeInteger(n) || n < 1 || n > 4294967295) {
        return 'ASN 须为数字（可选 AS 前缀，如 13335）';
      }
      if (source && !hasRoutingDatabase(source, 'asn')) {
        return '使用 ASN 规则前请先在配置中设置 ASN 数据库';
      }
      return '';
    }
    case 'geoip':
    case 'src_geoip': {
      if (!/^(?:private|[a-z]{2})$/i.test(v)) {
        return 'GeoIP 须为两位国家代码（如 CN）或 private';
      }
      if (v.toLowerCase() !== 'private' && source && !hasRoutingDatabase(source, 'geoip')) {
        return '使用国家 GeoIP 规则前请先在配置中设置 GeoIP 数据库';
      }
      return '';
    }
    case 'geosite': {
      if (source && !hasRoutingDatabase(source, 'geosite')) {
        return '使用 GeoSite 规则前请先在配置中设置 GeoSite 数据库';
      }
      return '';
    }
    case 'dst_port':
    case 'src_port':
    case 'in_port': {
      const parts = v.replaceAll('/', ',').split(',');
      if (parts.length > 64) return '端口列表最多支持 64 项';
      for (const part of parts) {
        if (!part) return '端口须为 1–65535 的数字、范围（如 8000-9000）或逗号分隔列表';
        const range = /^(\d{1,5})-(\d{1,5})$/.exec(part);
        if (range) {
          const a = Number(range[1]);
          const b = Number(range[2]);
          if (a < 1 || a > 65535 || b < 1 || b > 65535 || a > b) {
            return '端口须为 1–65535 的数字、范围（如 8000-9000）或逗号分隔列表';
          }
        } else if (/^\d{1,5}$/.test(part)) {
          const port = Number(part);
          if (port < 1 || port > 65535) {
            return '端口须为 1–65535 的数字、范围（如 8000-9000）或逗号分隔列表';
          }
        } else {
          return '端口须为 1–65535 的数字、范围（如 8000-9000）或逗号分隔列表';
        }
      }
      return '';
    }
    case 'network':
      return /^(?:tcp|udp)$/i.test(v) ? '' : '网络类型仅支持 tcp 或 udp';
    case 'protocol':
      return /^(?:tls|http|quic)$/i.test(v) ? '' : '应用协议仅支持 tls、http 或 quic';
    case 'in_type':
      return /^(?:shadowsocks|anytls|trojan|socks5)$/i.test(v)
        ? ''
        : '入站类型仅支持 shadowsocks、anytls、trojan 或 socks5';
    case 'process_name':
      return v.includes('/') || v.includes('\\') ? '进程名只需填写文件名（如 chrome.exe），不能包含路径' : '';
    case 'domain':
    case 'domain_suffix':
      return v.includes('://') || v.includes('/') || /\s/.test(v)
        ? '请直接填写域名（不含协议头或路径）'
        : '';
    case 'rule_set': {
      if (source && !hasRuleSet(source, v)) {
        return '未找到该名称的规则集，请先在规则集中定义';
      }
      return '';
    }
    default:
      return '';
  }
}

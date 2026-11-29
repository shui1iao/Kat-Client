import { stringify } from 'yaml';
import type { DocumentSource, Group, Outbound, SourceObject } from './types';

const RULE_FIELD_TO_MIHOMO: Record<string, string> = {
  domain: 'DOMAIN',
  domain_suffix: 'DOMAIN-SUFFIX',
  domain_keyword: 'DOMAIN-KEYWORD',
  domain_regex: 'DOMAIN-REGEX',
  domain_wildcard: 'DOMAIN-WILDCARD',
  ip_cidr: 'IP-CIDR',
  src_ip_cidr: 'SRC-IP-CIDR',
  ip_suffix: 'IP-SUFFIX',
  ip_asn: 'IP-ASN',
  src_ip_asn: 'SRC-IP-ASN',
  geoip: 'GEOIP',
  src_geoip: 'SRC-GEOIP',
  geosite: 'GEOSITE',
  dst_port: 'DST-PORT',
  src_port: 'SRC-PORT',
  in_port: 'IN-PORT',
  in_name: 'IN-NAME',
  in_type: 'IN-TYPE',
  network: 'NETWORK',
  protocol: 'PROTOCOL',
  process_name: 'PROCESS-NAME',
  rule_set: 'RULE-SET',
};

function targetLabel(raw: unknown): string {
  const s = String(raw ?? '').trim();
  if (s === 'direct') return 'DIRECT';
  if (s === 'reject') return 'REJECT';
  return s || 'DIRECT';
}

function formatDurationSeconds(v: unknown): number | undefined {
  if (typeof v === 'number' && Number.isFinite(v) && v > 0) return Math.round(v);
  if (typeof v !== 'string') return undefined;
  const s = v.trim();
  if (/^\d+$/.test(s)) return Number(s);
  let total = 0;
  let matched = false;
  for (const m of s.matchAll(/(\d+)(ms|s|m|h)/gi)) {
    matched = true;
    const n = Number(m[1]);
    const u = m[2].toLowerCase();
    if (u === 'h') total += n * 3600;
    else if (u === 'm') total += n * 60;
    else if (u === 's') total += n;
    else if (u === 'ms') total += n / 1000;
  }
  return matched && total > 0 ? Math.round(total) : undefined;
}

function projectOutbound(o: Outbound): Record<string, unknown> {
  const type = String(o.type ?? '').toLowerCase();
  const out: Record<string, unknown> = {
    name: o.name,
    type: type === 'shadowsocks' ? 'ss' : type,
    server: o.server,
    port: o.port,
  };

  if (type === 'ss' || type === 'shadowsocks') {
    if (o.method) out.cipher = o.method;
    const secret = o.key ?? o.password;
    if (secret !== undefined) out.password = secret;
    if (o.plugin) out.plugin = o.plugin;
    if (o.plugin_opts && typeof o.plugin_opts === 'object') out['plugin-opts'] = o.plugin_opts;
  } else if (type === 'trojan' || type === 'anytls') {
    if (o.password !== undefined) out.password = o.password;
    const tls = (o.tls && typeof o.tls === 'object' ? o.tls : null) as SourceObject | null;
    const sni = tls?.server_name ?? o.sni;
    if (sni) out.sni = sni;
    if (tls?.insecure ?? o.skip_cert_verify) out['skip-cert-verify'] = true;
    if (Array.isArray(tls?.alpn) && tls.alpn.length) out.alpn = tls.alpn;
    const fp = tls?.utls?.fingerprint ?? tls?.fingerprint ?? o.client_fingerprint;
    if (fp) out['client-fingerprint'] = fp;
  } else if (type === 'socks5' || type === 'http') {
    if (o.username) out.username = o.username;
    if (o.password) out.password = o.password;
    const tls = (o.tls && typeof o.tls === 'object' ? o.tls : null) as SourceObject | null;
    if (tls?.enabled) {
      out.tls = true;
      if (tls.server_name) out.sni = tls.server_name;
      if (tls.insecure) out['skip-cert-verify'] = true;
    }
  } else {
    for (const [k, v] of Object.entries(o)) {
      if (['name', 'type', 'server', 'port', 'filter_name', 'via', 'udp', 'tfo', 'fast_open'].includes(k)) continue;
      if (v !== undefined) out[k] = v;
    }
  }

  if (o.udp !== undefined) out.udp = !!o.udp;
  if (o.tfo || o.fast_open) out.tfo = true;
  if (o.via) out['dialer-proxy'] = o.via;
  return out;
}

function projectGroup(g: Group): Record<string, unknown> {
  const out: Record<string, unknown> = {
    name: g.name,
    type: g.type,
  };
  if (Array.isArray(g.members) && g.members.length) {
    out.proxies = g.members.map(targetLabel);
  }
  if (g.include_all) out['include-all'] = true;
  if (g.include_group) out['include-group'] = g.include_group;
  if (g.filter) out.filter = g.filter;
  if (g.exclude_filter) out['exclude-filter'] = g.exclude_filter;
  if (Array.isArray(g.use) && g.use.length) out.use = g.use;
  const probe = (g.probe && typeof g.probe === 'object' ? g.probe : null) as SourceObject | null;
  if (probe?.url) out.url = probe.url;
  const interval = formatDurationSeconds(probe?.interval);
  if (interval) out.interval = interval;
  if (g.tolerance !== undefined) {
    const ms = typeof g.tolerance === 'number' ? g.tolerance : parseInt(String(g.tolerance), 10);
    if (Number.isFinite(ms) && ms > 0) out.tolerance = ms;
  }
  return out;
}

function formatRuleCondition(r: SourceObject): string | null {
  if (Array.isArray(r.and) && r.and.length) {
    const parts = r.and.map(formatRuleCondition).filter(Boolean);
    return parts.length ? `AND,(${parts.join(',')})` : null;
  }
  if (Array.isArray(r.or) && r.or.length) {
    const parts = r.or.map(formatRuleCondition).filter(Boolean);
    return parts.length ? `OR,(${parts.join(',')})` : null;
  }
  if (r.not && typeof r.not === 'object') {
    const inner = formatRuleCondition(r.not);
    return inner ? `NOT,(${inner})` : null;
  }
  for (const [k, label] of Object.entries(RULE_FIELD_TO_MIHOMO)) {
    if (typeof r[k] === 'string' && r[k].trim()) {
      return `${label},${r[k].trim()}`;
    }
  }
  return null;
}

function projectRule(r: SourceObject): string {
  const target = targetLabel(r.outbound ?? r.action);
  const cond = formatRuleCondition(r);
  if (!cond) return `# 未识别规则: ${JSON.stringify(r)}`;
  const isLogic = cond.startsWith('AND,') || cond.startsWith('OR,') || cond.startsWith('NOT,');
  if (isLogic) return `${cond},${target}`;
  const isV6 = cond.startsWith('IP-CIDR,') && cond.includes(':');
  const head = isV6 ? cond.replace(/^IP-CIDR,/, 'IP-CIDR6,') : cond;
  return r.no_resolve ? `${head},${target},no-resolve` : `${head},${target}`;
}

function projectDNS(dns: SourceObject | undefined): Record<string, unknown> | undefined {
  if (!dns || typeof dns !== 'object') return undefined;
  const servers = Array.isArray(dns.servers) ? dns.servers : [];
  const nameserver: string[] = [];
  for (const s of servers) {
    if (typeof s === 'string' && s.trim()) nameserver.push(s.trim());
    else if (s && typeof s === 'object' && typeof s.address === 'string' && s.address.trim()) {
      nameserver.push(s.address.trim());
    }
  }
  const out: Record<string, unknown> = { enable: true };
  if (dns.respect_rules) out['respect-rules'] = true;
  if (nameserver.length) out.nameserver = nameserver;
  return nameserver.length || dns.respect_rules ? out : undefined;
}

/**
 * Project the active Kat configuration into a clean, familiar Mihomo (Clash Meta)
 * YAML view containing only the currently active effective configuration (without
 * duplicated subscription snapshot metadata).
 */
export function toMihomoYAML(doc: DocumentSource): string {
  const cl = doc.client ?? ({} as SourceObject);
  const kn = doc.kernel ?? ({} as SourceObject);
  const out: Record<string, unknown> = {};

  if (typeof cl.http_port === 'number' && cl.http_port > 0) out.port = cl.http_port;
  if (typeof cl.socks_port === 'number' && cl.socks_port > 0) out['socks-port'] = cl.socks_port;
  if (typeof cl.mixed_port === 'number' && cl.mixed_port > 0) out['mixed-port'] = cl.mixed_port;
  out['allow-lan'] = !!cl.allow_lan;
  out.mode = cl.mode || 'rule';
  out['log-level'] = kn.log?.level || 'info';
  out.ipv6 = !!cl.ipv6;

  const dns = projectDNS(kn.dns);
  if (dns) out.dns = dns;

  const outbounds = Array.isArray(kn.outbounds) ? kn.outbounds : [];
  out.proxies = outbounds.map(projectOutbound);

  const groups = Array.isArray(kn.groups) ? kn.groups : [];
  out['proxy-groups'] = groups.map(projectGroup);

  const ruleSets = Array.isArray(kn.rule_sets) ? kn.rule_sets : [];
  if (ruleSets.length) {
    const providers: Record<string, Record<string, unknown>> = {};
    for (const rs of ruleSets) {
      if (!rs || typeof rs !== 'object' || !rs.name) continue;
      const entry: Record<string, unknown> = {
        type: rs.url ? 'http' : 'file',
        behavior: rs.behavior || 'classical',
        format: rs.format || 'yaml',
      };
      if (rs.url) entry.url = rs.url;
      if (rs.interval) {
        const sec = formatDurationSeconds(rs.interval);
        if (sec) entry.interval = sec;
      }
      providers[String(rs.name)] = entry;
    }
    if (Object.keys(providers).length) out['rule-providers'] = providers;
  }

  const rules = Array.isArray(kn.routing?.rules) ? kn.routing.rules.map(projectRule) : [];
  const finalTarget =
    cl.mode === 'direct'
      ? 'DIRECT'
      : cl.mode === 'global' && cl.global_group
        ? targetLabel(cl.global_group)
        : targetLabel(kn.routing?.final);
  rules.push(`MATCH,${finalTarget}`);
  out.rules = rules;

  return stringify(out, { lineWidth: 0 });
}

import { formatHostPort } from '../lib/netAddr';
import type { Outbound } from './types';

function encodeBase64Utf8(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function appendTlsParams(params: URLSearchParams, outbound: Outbound, insecureKey: 'allowInsecure' | 'insecure') {
  const tls = outbound.tls && typeof outbound.tls === 'object' ? outbound.tls : undefined;
  const sni = typeof tls?.server_name === 'string' ? tls.server_name.trim() : '';
  if (sni) params.set('sni', sni);
  if (tls?.insecure) params.set(insecureKey, '1');
  const alpn = Array.isArray(tls?.alpn) ? tls.alpn.filter((x: unknown): x is string => typeof x === 'string' && x.trim().length > 0) : [];
  if (alpn.length) params.set('alpn', alpn.join(','));
  const fp =
    typeof tls?.fingerprint === 'string' && tls.fingerprint.trim()
      ? tls.fingerprint.trim()
      : typeof tls?.utls?.fingerprint === 'string' && tls.utls.fingerprint.trim()
        ? tls.utls.fingerprint.trim()
        : '';
  if (fp) params.set('fp', fp);
}

export function formatNodeUri(outbound: Outbound | null | undefined, displayName?: string): string | null {
  if (!outbound || typeof outbound !== 'object') return null;
  const hostPort = formatHostPort(String(outbound.server ?? ''), outbound.port);
  if (!hostPort) return null;
  const tag = encodeURIComponent((displayName || outbound.name || '').trim());
  const hash = tag ? `#${tag}` : '';
  const type = String(outbound.type ?? '').trim().toLowerCase();

  if (type === 'ss' || type === 'shadowsocks') {
    const method = String(outbound.method ?? '').trim();
    const secret = String(outbound.key ?? outbound.password ?? '');
    if (!method || !secret) return null;
    const userinfo = method.startsWith('2022-')
      ? `${encodeURIComponent(method)}:${encodeURIComponent(secret)}`
      : encodeBase64Utf8(`${method}:${secret}`);
    return `ss://${userinfo}@${hostPort}${hash}`;
  }

  if (type === 'trojan' || type === 'anytls') {
    const password = String(outbound.password ?? '');
    if (!password) return null;
    const params = new URLSearchParams();
    appendTlsParams(params, outbound, type === 'trojan' ? 'allowInsecure' : 'insecure');
    const qs = params.toString();
    return `${type}://${encodeURIComponent(password)}@${hostPort}${qs ? `?${qs}` : ''}${hash}`;
  }

  if (type === 'socks5') {
    const username = typeof outbound.username === 'string' ? outbound.username : '';
    const password = typeof outbound.password === 'string' ? outbound.password : '';
    const auth = username || password ? `${encodeURIComponent(username)}:${encodeURIComponent(password)}@` : '';
    return `socks5://${auth}${hostPort}${hash}`;
  }

  return null;
}

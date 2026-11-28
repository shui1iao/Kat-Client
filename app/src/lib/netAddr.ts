const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const HEX_GROUP_RE = /^[0-9a-fA-F]{1,4}$/;
const ZONE_ID_RE = /^[A-Za-z0-9._-]+$/;

export function isValidIPv4(raw: string): boolean {
  if (!IPV4_RE.test(raw)) return false;
  return raw.split('.').every((part) => {
    if (part.length > 1 && part.startsWith('0')) return false;
    const n = Number(part);
    return Number.isInteger(n) && n >= 0 && n <= 255;
  });
}

export function isValidIPv6(raw: string): boolean {
  const startsB = raw.startsWith('[');
  const endsB = raw.endsWith(']');
  if (startsB !== endsB) return false;
  const unb = startsB ? raw.slice(1, -1) : raw;
  if (unb.includes('[') || unb.includes(']')) return false;
  const pct = unb.indexOf('%');
  let s = unb;
  if (pct >= 0) {
    if (pct === 0) return false;
    const zone = unb.slice(pct + 1);
    if (!ZONE_ID_RE.test(zone)) return false;
    s = unb.slice(0, pct);
  }
  if (!s || (s.match(/:/g)?.length ?? 0) < 2) return false;
  if (/^:(?!:)/.test(s) || /(?<!:):$/.test(s) || s.includes(':::')) return false;
  const halves = s.split('::');
  if (halves.length > 2) return false;
  const parsePart = (part: string, allowV4Tail: boolean): number => {
    if (!part) return 0;
    const segs = part.split(':');
    let units = 0;
    for (let i = 0; i < segs.length; i++) {
      const seg = segs[i];
      if (allowV4Tail && i === segs.length - 1 && seg.includes('.')) {
        if (!isValidIPv4(seg)) return -1;
        units += 2;
      } else {
        if (!HEX_GROUP_RE.test(seg)) return -1;
        units += 1;
      }
    }
    return units;
  };
  if (halves.length === 1) {
    return parsePart(halves[0], true) === 8;
  }
  const left = parsePart(halves[0], false);
  const right = parsePart(halves[1], true);
  if (left < 0 || right < 0) return false;
  return left + right < 8;
}

export function splitHostPort(raw: string): { host: string; port: string } {
  const s = raw.trim();
  if (!s) return { host: '', port: '' };
  if (s.startsWith('[')) {
    const close = s.indexOf(']');
    if (close > 1) {
      const host = s.slice(1, close);
      const rest = s.slice(close + 1);
      if (!rest) return { host, port: '' };
      if (/^:\d{1,5}$/.test(rest)) {
        const p = Number(rest.slice(1));
        if (p >= 1 && p <= 65535) return { host, port: rest.slice(1) };
      }
    }
    return { host: s, port: '' };
  }
  if (isValidIPv6(s)) return { host: s, port: '' };
  const firstColon = s.indexOf(':');
  const lastColon = s.lastIndexOf(':');
  if (firstColon > 0 && firstColon === lastColon) {
    const portPart = s.slice(firstColon + 1);
    if (/^\d{1,5}$/.test(portPart)) {
      const p = Number(portPart);
      if (p >= 1 && p <= 65535) return { host: s.slice(0, firstColon), port: portPart };
    }
  }
  return { host: s, port: '' };
}

export function formatHostPort(host: string, port: number | string): string {
  const rawHost = host.trim();
  const pStr = typeof port === 'number' ? (Number.isInteger(port) ? String(port) : '') : port.trim();
  if (!rawHost || !/^\d{1,5}$/.test(pStr)) return '';
  const pNum = Number(pStr);
  if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) return '';
  const sp = splitHostPort(rawHost);
  const baseHost = (sp.port && sp.host ? sp.host : rawHost).replace(/^\[+|\]+$/g, '').trim();
  if (!baseHost || baseHost.includes('[') || baseHost.includes(']')) return '';
  if (baseHost.includes(':')) return `[${baseHost}]:${pNum}`;
  return `${baseHost}:${pNum}`;
}

function parseIPv4ToBigInt(raw: string): bigint | null {
  if (!isValidIPv4(raw)) return null;
  const parts = raw.split('.').map(Number);
  return (
    (BigInt(parts[0]) << 24n) |
    (BigInt(parts[1]) << 16n) |
    (BigInt(parts[2]) << 8n) |
    BigInt(parts[3])
  );
}

function parseIPv6ToBigInt(raw: string): bigint | null {
  if (!raw || raw.includes('[') || raw.includes(']') || raw.includes('%')) return null;
  if (!isValidIPv6(raw)) return null;
  const expandPart = (part: string, allowV4Tail: boolean): number[] | null => {
    if (!part) return [];
    const segs = part.split(':');
    const out: number[] = [];
    for (let i = 0; i < segs.length; i++) {
      const seg = segs[i];
      if (allowV4Tail && i === segs.length - 1 && seg.includes('.')) {
        const v4 = parseIPv4ToBigInt(seg);
        if (v4 === null) return null;
        out.push(Number((v4 >> 16n) & 0xffffn), Number(v4 & 0xffffn));
      } else {
        const n = Number.parseInt(seg, 16);
        if (!Number.isInteger(n) || n < 0 || n > 0xffff) return null;
        out.push(n);
      }
    }
    return out;
  };
  const halves = raw.split('::');
  let groups: number[];
  if (halves.length === 1) {
    const g = expandPart(halves[0], true);
    if (!g || g.length !== 8) return null;
    groups = g;
  } else if (halves.length === 2) {
    const left = expandPart(halves[0], false);
    const right = expandPart(halves[1], true);
    if (!left || !right || left.length + right.length >= 8) return null;
    groups = [...left, ...new Array<number>(8 - left.length - right.length).fill(0), ...right];
  } else {
    return null;
  }
  let acc = 0n;
  for (const g of groups) {
    acc = (acc << 16n) | BigInt(g);
  }
  return acc;
}

function prefixOverlaps(aAddr: bigint, aPrefix: number, bAddr: bigint, bPrefix: number, totalBits: number): boolean {
  const minPrefix = Math.min(aPrefix, bPrefix);
  if (minPrefix <= 0) return true;
  const shift = BigInt(totalBits - minPrefix);
  return (aAddr >> shift) === (bAddr >> shift);
}

const KAT_RESERVED_V4: ReadonlyArray<{ cidr: string; addr: bigint; prefix: number }> = [
  { cidr: '198.18.0.0/30', addr: parseIPv4ToBigInt('198.18.0.0')!, prefix: 30 },
  { cidr: '198.19.0.0/16', addr: parseIPv4ToBigInt('198.19.0.0')!, prefix: 16 },
];

const KAT_RESERVED_V6: ReadonlyArray<{ cidr: string; addr: bigint; prefix: number }> = [
  { cidr: 'fd4b:6174::/126', addr: parseIPv6ToBigInt('fd4b:6174::')!, prefix: 126 },
  { cidr: 'fd4b:6174:6661::/112', addr: parseIPv6ToBigInt('fd4b:6174:6661::')!, prefix: 112 },
];

/**
 * Checks whether a parsed IPv4 or IPv6 CIDR overlaps any Kat TUN/FakeIP reserved prefix
 * (`198.18.0.0/30`, `198.19.0.0/16`, `fd4b:6174::/126`, `fd4b:6174:6661::/112`).
 * Returns the conflicting reserved CIDR string, `'0.0.0.0/0'` for mapped IPv4 default, or `null`.
 */
export function findKatTunReservedOverlap(ip: string, prefix: number): string | null {
  const v4 = parseIPv4ToBigInt(ip);
  if (v4 !== null) {
    for (const r of KAT_RESERVED_V4) {
      if (prefixOverlaps(v4, prefix, r.addr, r.prefix, 32)) return r.cidr;
    }
    return null;
  }
  const v6 = parseIPv6ToBigInt(ip);
  if (v6 !== null) {
    // Match Go Core's IPv4-mapped IPv6 unmapping when prefix >= 96.
    if ((v6 >> 32n) === 0xffffn && prefix >= 96) {
      const mappedV4 = v6 & 0xffffffffn;
      const mappedPrefix = prefix - 96;
      if (mappedPrefix === 0) return '0.0.0.0/0';
      for (const r of KAT_RESERVED_V4) {
        if (prefixOverlaps(mappedV4, mappedPrefix, r.addr, r.prefix, 32)) return r.cidr;
      }
      return null;
    }
    for (const r of KAT_RESERVED_V6) {
      if (prefixOverlaps(v6, prefix, r.addr, r.prefix, 128)) return r.cidr;
    }
  }
  return null;
}

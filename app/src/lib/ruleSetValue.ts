import { isValidIPv4, isValidIPv6 } from './netAddr';

const hostTypes = new Set(['DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-WILDCARD', 'SUBDOMAIN']);
const cidrTypes = new Set(['IP-CIDR', 'IP-CIDR6', 'SRC-IP-CIDR', 'SRC-IP']);

// Indices into the *original* value. No dot, marker, option or label is reconstructed.
function emphasis(type: string, value: string): [number, number] {
  const plain: [number, number] = [0, value.length];
  if (cidrTypes.has(type)) {
    const cidr = /^([\da-f:.]{1,45})\/(\d{1,3})(?=,|$)/i.exec(value);
    if (!cidr) return plain;
    const [, addr, prefix] = cidr;
    if ((Number(prefix) <= 32 && isValidIPv4(addr)) || (Number(prefix) <= 128 && isValidIPv6(addr))) {
      return [0, addr.length];
    }
    return plain;
  }
  // Bound label parsing even for arbitrary / malformed source expressions.
  if (!hostTypes.has(type) || value.length > 256) return plain;
  const lead = /^(?:[+*]\.|\.)/.exec(value)?.[0].length ?? 0;
  const end = value.endsWith('.') ? value.length - 1 : value.length;
  const labels = value.slice(lead, end).split('.');
  if (!labels.every(label => /^[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}-]{0,61}[\p{L}\p{M}\p{N}])?$/u.test(label))) return plain;

  // A typographic DNS tail, not a registrable-domain lookup. For country-code,
  // IDN or unusual endings don't guess where the suffix stops.
  const last = labels[labels.length - 1];
  if (labels.length < 3 || !/^[a-z]{3,}$/i.test(last)) return [lead, end];
  return [end - last.length - 1 - labels[labels.length - 2].length, end];
}

type Part = { tone: 'plain' | 'dim' | 'match'; text: string };

// Search the whole value with the same literal lowercasing as the row filter.
// Marks take precedence over dimming, so a cross-boundary hit is still one mark.
export function ruleValueParts(type: string, value: string, keyword: string): Part[] {
  const [main, end] = emphasis(type, value);
  const parts: Part[] = [];
  const add = (tone: Part['tone'], a: number, b: number) => {
    if (b > a) parts.push({ tone, text: value.slice(a, b) });
  };
  const gap = (a: number, b: number) => {
    add('dim', a, Math.min(b, main));
    add('plain', Math.max(a, main), Math.min(b, end));
    add('dim', Math.max(a, end), b);
  };
  let from = 0;
  if (keyword) {
    const lower = value.toLowerCase();
    let src = 0, folded = 0;
    const offset = (n: number, roundUp: boolean) => {
      if (lower.length === value.length) return n;
      while (folded < n && src < value.length) {
        const cp = String.fromCodePoint(value.codePointAt(src)!);
        const next = folded + cp.toLowerCase().length;
        if (next > n) return roundUp ? src + cp.length : src;
        src += cp.length;
        folded = next;
      }
      return src;
    };
    let cursor = 0;
    for (let i = 0; i < 16; i++) {
      const hit = lower.indexOf(keyword, cursor);
      if (hit < 0) break;
      cursor = hit + keyword.length;
      const a = Math.max(from, offset(hit, false)), b = offset(cursor, true);
      gap(from, a);
      add('match', a, b);
      from = b;
    }
  }
  gap(from, value.length);
  return parts;
}

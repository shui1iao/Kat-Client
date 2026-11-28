export type FlowTimingKind = 'dns' | 'dial' | 'handshake';

interface FlowTimingSegment {
  kind: FlowTimingKind;
  label: string;
  ms: number;
  weight: number;
}

const STAGES: readonly { kind: FlowTimingKind; key: 'dns_ms' | 'dial_ms' | 'handshake_ms'; label: string }[] = [
  { kind: 'dns', key: 'dns_ms', label: 'DNS' },
  { kind: 'dial', key: 'dial_ms', label: '建连' },
  { kind: 'handshake', key: 'handshake_ms', label: '握手' },
];

export function flowTimingSegments(entry: {
  dns_ms?: number | null;
  dial_ms?: number | null;
  handshake_ms?: number | null;
}): FlowTimingSegment[] {
  const present: { kind: FlowTimingKind; label: string; ms: number }[] = [];
  for (const s of STAGES) {
    const raw = entry[s.key];
    if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 0) {
      present.push({ kind: s.kind, label: s.label, ms: Math.round(raw) });
    }
  }
  if (!present.length) return [];
  const total = present.reduce((sum, item) => sum + item.ms, 0);
  return present.map((item) => ({
    ...item,
    weight: total > 0 ? Math.max(item.ms / total, 0.04) : 1 / present.length,
  }));
}

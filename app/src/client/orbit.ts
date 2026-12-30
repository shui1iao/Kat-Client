import type { GlobePin } from '../lib/globe';
import { regionOf } from '../lib/region';
import { activeMultiplicity } from './flow';
import type { Client } from './useClient';

interface OrbitPin extends GlobePin {
  /** Name and probe belong to the primary node; rate and connections to the whole region. */
  label: string;
  probe: number | null;
  rate: number | null;
  connections: number;
}

const MAX_PINS = 6;

/** One pin per region with live connections, then the regions that have nodes but no traffic. */
export function orbitPins(c: Client): OrbitPin[] {
  // Without the list of connections a region's traffic is unknown, not zero.
  if (c.status?.runtime.state !== 'running' || c.connectionError || c.status.connections?.active == null) return [];
  const exits = new Map<string, { rate: number; complete: boolean; connections: number }>();
  let total = 0;
  let count = 0;
  for (const x of c.status.connections?.items ?? []) {
    const exit = x.chain?.at(-1);
    if (!exit) continue;
    const node = exits.get(exit) ?? { rate: 0, complete: true, connections: 0 };
    const speed = c.connectionSpeeds[x.id];
    if (speed != null && Number.isFinite(speed) && speed >= 0) {
      node.rate += speed;
      total += speed;
    } else node.complete = false;
    const members = activeMultiplicity(x);
    node.connections += members;
    count += members;
    exits.set(exit, node);
  }

  const pins = new Map<string, OrbitPin>();
  // Use connection count only as a tie-breaker (and for relative emphasis when all rates are zero).
  const order = [...exits].sort(([, a], [, b]) => b.rate - a.rate || b.connections - a.connections);
  for (const [name, node] of order) {
    const label = c.label(name);
    const region = regionOf(label) ?? regionOf(name);
    if (!region) continue;
    let pin = pins.get(region.iso);
    if (!pin) {
      const primary = c.status.nodes?.find((n) => n.name === name);
      const ms = primary?.probe_ms;
      pin = {
        id: region.iso, label, lat: region.at[0], lon: region.at[1],
        probe: !primary?.probe_error && ms != null && Number.isFinite(ms) && ms >= 0 ? ms : null,
        weight: 0, rate: 0, connections: 0, idle: false,
      };
      pins.set(region.iso, pin);
    }
    pin.weight += total > 0 ? node.rate / total : node.connections / count;
    // A connection without a second sample makes the regional total unknown, not zero.
    pin.rate = node.complete && pin.rate != null ? pin.rate + node.rate : null;
    pin.connections += node.connections;
  }
  const used = [...pins.values()].sort((a, b) => b.weight - a.weight).slice(0, MAX_PINS);
  const idle = new Map<string, OrbitPin>();
  for (const n of c.status.nodes ?? []) {
    const label = c.label(n.name);
    const region = regionOf(label) ?? regionOf(n.name);
    if (!region || pins.has(region.iso)) continue;
    const ms = !n.probe_error && n.probe_ms != null && Number.isFinite(n.probe_ms) && n.probe_ms >= 0 ? n.probe_ms : null;
    const old = idle.get(region.iso);
    // The fastest node speaks for a region nobody is using.
    if (old && (ms == null || (old.probe != null && old.probe <= ms))) continue;
    idle.set(region.iso, { id: region.iso, label, lat: region.at[0], lon: region.at[1], probe: ms, weight: 0, rate: 0, connections: 0, idle: true });
  }
  return [...used, ...[...idle.values()].sort((a, b) => (a.id < b.id ? -1 : 1))];
}

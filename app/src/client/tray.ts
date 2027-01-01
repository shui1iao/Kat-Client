import { pinnable, validateGraph } from './operations';
import { PolicyIndex } from './policyIndex';
import { scopedMemberProbe } from './policyProbe';
import type { DocumentSource, CoreStatus, NetworkStatus, Mode } from './types';

export function selectGroupMember(d: DocumentSource, group: string, member: string, unpin: boolean, nodes: string[]) {
  const groups = Array.isArray(d.kernel.groups) ? d.kernel.groups : [];
  const g = groups.find((x) => x.name === group);
  if (!g) throw Error('策略组不存在');
  if (unpin) {
    if (!pinnable(g.type)) throw Error('此组不能取消固定');
    // A failed queued pin must not turn its second click into removal of a different pin.
    // An explicit switch to automatic (empty member) still clears any current pin.
    if (member && g.fixed !== member) return;
    delete g.fixed;
  } else if (pinnable(g.type)) g.fixed = member;
  else if (g.type === 'select') g.selected = member;
  else throw Error('此组不支持手动选择');
  validateGraph(d, nodes);
}

function validPort(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= 65535 ? v : undefined;
}

// Keep both toggles and the native hotkey on the same target. A live TUN
// always needs an OFF action, even if the intent in an older reply was lost.
export function tunControl(tun?: NetworkStatus['tun']) {
  const on = !!(tun?.intent || tun?.enabled);
  const cleaning = tun?.state === 'cleanup_pending' || (!!tun?.cleanup_pending && tun.state !== 'error');
  return { on, cleaning };
}

// Intent controls the next action, never the evidence that packets are being handled.
export function tunPhase(tun?: NetworkStatus['tun']) {
  if (!tun) return undefined;
  if (tunControl(tun).cleaning) return 'cleanup_pending';
  if (tun.error || tun.state === 'error' || tun.state === 'egress_bind_unsafe') return 'error';
  if (tun.state === 'waiting_network') return 'waiting_network';
  if (tun.state === 'starting' || tun.state === 'preparing' || tun.state === 'prepared') return 'starting';
  if (tun.state === 'stopping') return 'stopping';
  if (tun.state === 'recovering' || (tun.intent && !tun.enabled)) return 'recovering';
  return undefined;
}

export const tunPhaseLabel = {
  waiting_network: '等待网络', recovering: '恢复中', starting: '启动中', stopping: '关闭中',
  cleanup_pending: '清理中', error: '异常',
} as const;

export function traySnapshot(
  d: DocumentSource | null,
  s: CoreStatus | null,
  n: NetworkStatus | null,
  busy: boolean,
  label: (name: string) => string,
  index = new PolicyIndex(s?.groups, s?.nodes),
) {
  const running = s?.runtime.state === 'running';
  const tun = tunControl(n?.tun);
  const docGroups = Array.isArray(d?.kernel.groups) ? d.kernel.groups : [];
  const httpPort = validPort(s?.local?.http?.port) ?? validPort(d?.client.http_port);
  const socksPort = validPort(s?.local?.socks?.port) ?? validPort(d?.client.socks_port);
  const mixedPort = validPort(s?.local?.mixed?.port) ?? validPort(d?.client.mixed_port);
  return {
    ready: !!d && running,
    busy,
    mode: s?.mode ?? d?.client.mode ?? '',
    system_proxy: !!n?.system_proxy.enabled,
    tun: tun.on,
    tun_phase: tunPhase(n?.tun),
    proxy_ready: !!n && (!!n.system_proxy.enabled || !!n.system_proxy.error || !!(running && s?.local?.http.ready)),
    tun_ready: !!n && !tun.cleaning && (tun.on || !!n.tun.error || !!(running && s?.local?.socks.ready && n.service.installed)),
    ...(httpPort !== undefined ? { http_port: httpPort } : {}),
    ...(socksPort !== undefined ? { socks_port: socksPort } : {}),
    ...(mixedPort !== undefined ? { mixed_port: mixedPort } : {}),
    groups: docGroups.map((g) => {
      const entry = index.groups.get(g.name);
      const runtime = entry?.runtime;
      // Preserve the runtime order and duplicate entries, even though lookup is first-wins.
      const members = runtime ? runtime.members : g.members;
      return {
        name: g.name,
        label: label(g.name),
        kind: g.type,
        fixed: runtime?.fixed ?? g.fixed ?? null,
        current: running && runtime?.current && entry?.members.has(runtime.current) ? runtime.current : null,
        members: (Array.isArray(members) ? members : []).map((member) => {
          const name = typeof member === 'string' ? member : member.name;
          const probe = scopedMemberProbe(index, g.name, name);
          const ms = probe?.probe_ms != null && Number.isFinite(probe.probe_ms) && probe.probe_ms >= 0 ? Math.round(probe.probe_ms) : null;
          return {
            name,
            label: label(name),
            ...(ms !== null ? { probe_ms: ms } : {}),
            probe_error: Boolean(probe?.probe_error),
          };
        }),
      };
    }),
  };
}

export interface TrayAPI {
  blocked: () => boolean;
  editing?: () => boolean;
  lifecycleBlocked?: (action?: 'quit' | 'restart_core' | 'restart_app') => boolean;
  restartCore?: () => Promise<boolean>;
  restartApp?: () => Promise<boolean>;
  quit?: () => Promise<boolean>;
  mode: (mode: Mode) => Promise<boolean>;
  select: (group: string, member: string, unpin: boolean) => Promise<boolean>;
  network: (kind: 'tun_set' | 'system_proxy_set', enabled: boolean) => Promise<boolean>;
  show: () => Promise<unknown>;
  error: (e: unknown) => void;
}

export async function handleTrayAction(payload: any, api: TrayAPI) {
  if (payload?.kind === 'quit') {
    const ok = (await api.quit?.()) ?? false;
    if (!ok) await api.show();
    return;
  }
  if ((payload?.kind === 'mode' || payload?.kind === 'member') && api.editing?.()) {
    api.error(Error('请先保存或取消当前编辑，再从托盘切换模式或节点'));
    await api.show();
    return;
  }
  const lifecycle = ['restart_core', 'restart_app'].includes(payload?.kind);
  if (lifecycle ? api.lifecycleBlocked?.(payload?.kind) ?? api.blocked() : api.blocked()) {
    api.error(Error('正在保存配置或执行网络操作，请稍后重试'));
    await api.show();
    return;
  }
  let ok = false;
  try {
    switch (payload?.kind) {
      case 'mode':
        if (!['rule', 'global', 'direct'].includes(payload.mode)) return;
        ok = await api.mode(payload.mode);
        break;
      case 'system_proxy':
        if (typeof payload.enabled !== 'boolean') return;
        ok = await api.network('system_proxy_set', payload.enabled);
        break;
      case 'tun':
        if (typeof payload.enabled !== 'boolean') return;
        ok = await api.network('tun_set', payload.enabled);
        break;
      case 'member':
        if (typeof payload.group !== 'string' || typeof payload.member !== 'string' || typeof payload.unpin !== 'boolean') return;
        ok = await api.select(payload.group, payload.member, payload.unpin);
        break;
      case 'restart_core':
        ok = (await api.restartCore?.()) ?? false;
        break;
      case 'restart_app':
        ok = (await api.restartApp?.()) ?? false;
        break;
      case 'quit':
        ok = (await api.quit?.()) ?? false;
        break;
      default:
        return;
    }
  } catch (e) {
    api.error(e);
  }
  if (!ok) await api.show();
}

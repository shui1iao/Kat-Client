import type { Hotkeys } from './types';

export const HOTKEY_ACTIONS: readonly { key: keyof Hotkeys; label: string; desc: string }[] = [
  { key: 'toggle_window', label: '显示 / 隐藏主窗口', desc: '快速呼出或隐藏 Kat 主窗口' },
  { key: 'mode_rule', label: '规则模式', desc: '切换到规则分流模式' },
  { key: 'mode_global', label: '全局模式', desc: '切换到全局代理模式' },
  { key: 'mode_direct', label: '直连模式', desc: '切换到全部直连模式' },
  { key: 'toggle_system_proxy', label: '开关系统代理', desc: '切换 Windows 系统代理接管状态' },
  { key: 'toggle_tun', label: '开关 TUN', desc: '切换 TUN 虚拟网卡接管状态' },
];

const MOD_ORDER = ['Ctrl', 'Alt', 'Shift', 'Win'] as const;
const MOD_MAP: Record<string, (typeof MOD_ORDER)[number]> = {
  ctrl: 'Ctrl',
  control: 'Ctrl',
  alt: 'Alt',
  shift: 'Shift',
  win: 'Win',
  meta: 'Win',
  super: 'Win',
};
const MAIN_KEY_RE = /^(?:[A-Z]|[0-9]|F(?:[1-9]|1[0-2]))$/;

export function normalizeHotkeys(raw?: Partial<Hotkeys> | null): Hotkeys {
  return {
    toggle_window: typeof raw?.toggle_window === 'string' ? raw.toggle_window.trim() : '',
    mode_rule: typeof raw?.mode_rule === 'string' ? raw.mode_rule.trim() : '',
    mode_global: typeof raw?.mode_global === 'string' ? raw.mode_global.trim() : '',
    mode_direct: typeof raw?.mode_direct === 'string' ? raw.mode_direct.trim() : '',
    toggle_system_proxy: typeof raw?.toggle_system_proxy === 'string' ? raw.toggle_system_proxy.trim() : '',
    toggle_tun: typeof raw?.toggle_tun === 'string' ? raw.toggle_tun.trim() : '',
  };
}

export function normalizeHotkeySpec(spec: string): string | null {
  const trimmed = spec.trim();
  if (!trimmed) return '';
  const parts = trimmed.split('+').map((p) => p.trim()).filter(Boolean);
  if (parts.length < 2) return null;
  const mods = new Set<(typeof MOD_ORDER)[number]>();
  for (let i = 0; i < parts.length - 1; i++) {
    const m = MOD_MAP[parts[i].toLowerCase()];
    if (!m || mods.has(m)) return null;
    mods.add(m);
  }
  if (!mods.size) return null;
  const main = parts[parts.length - 1].toUpperCase();
  if (!MAIN_KEY_RE.test(main)) return null;
  const orderedMods = MOD_ORDER.filter((m) => mods.has(m));
  return [...orderedMods, main].join('+');
}

export function formatKeyboardEvent(e: {
  key: string;
  code?: string;
  ctrlKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  metaKey: boolean;
}): string | null {
  const mods: string[] = [];
  if (e.ctrlKey) mods.push('Ctrl');
  if (e.altKey) mods.push('Alt');
  if (e.shiftKey) mods.push('Shift');
  if (e.metaKey) mods.push('Win');
  if (!mods.length) return null;

  let main = '';
  const code = e.code ?? '';
  if (/^Key[A-Z]$/.test(code)) main = code.slice(3);
  else if (/^Digit[0-9]$/.test(code)) main = code.slice(5);
  else if (/^F(?:[1-9]|1[0-2])$/.test(code)) main = code;
  else {
    const k = (e.key ?? '').toUpperCase();
    if (MAIN_KEY_RE.test(k)) main = k;
  }
  if (!main) return null;
  return [...mods, main].join('+');
}

export function validateHotkeys(raw: Hotkeys): {
  valid: boolean;
  error: string;
  normalized: Hotkeys;
  fieldErrors: Partial<Record<keyof Hotkeys, string>>;
} {
  const normalized = normalizeHotkeys(raw);
  const fieldErrors: Partial<Record<keyof Hotkeys, string>> = {};
  const seen = new Map<string, keyof Hotkeys>();
  let firstError = '';

  for (const { key, label } of HOTKEY_ACTIONS) {
    const val = normalized[key];
    if (!val) continue;
    const norm = normalizeHotkeySpec(val);
    if (!norm) {
      const msg = '须为 修饰键(Ctrl/Alt/Shift/Win)+主键(A-Z/0-9/F1-F12)';
      fieldErrors[key] = msg;
      if (!firstError) firstError = `${label}：${msg}`;
      continue;
    }
    normalized[key] = norm;
    const dup = seen.get(norm);
    if (dup) {
      const dupLabel = HOTKEY_ACTIONS.find((a) => a.key === dup)?.label ?? dup;
      const msg = `与「${dupLabel}」快捷键冲突 (${norm})`;
      fieldErrors[key] = msg;
      if (!fieldErrors[dup]) fieldErrors[dup] = `与「${label}」快捷键冲突 (${norm})`;
      if (!firstError) firstError = `${label} ${msg}`;
    } else {
      seen.set(norm, key);
    }
  }

  return { valid: Object.keys(fieldErrors).length === 0, error: firstError, normalized, fieldErrors };
}

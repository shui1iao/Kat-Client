import type { ReactNode } from 'react';

const P = {
  overview: (<><path d="M3 16a9 9 0 1 1 18 0l-1 2.5H4Z" fill="currentColor" fillOpacity="0.15"/><path d="M12 15l4-6M6 13h.5M9 9.5l.3.4M18 13h-.5"/><circle cx="12" cy="15" r="1.3"/></>),
  globe: (<><circle cx="12" cy="12" r="8.5" /><path d="M3.5 12h17M12 3.5c2.4 2.6 3.5 5.4 3.5 8.5s-1.1 5.9-3.5 8.5c-2.4-2.6-3.5-5.4-3.5-8.5s1.1-5.9 3.5-8.5z" /></>),
  tun: <path d="M4 12h4M16 12h4M8 8h8v8H8z" />,
  sun: (<><circle cx="12" cy="12" r="3.5" /><path d="M12 3.5V5M12 19v1.5M3.5 12H5M19 12h1.5M6 6l1 1M17 17l1 1M18 6l-1 1M7 17l-1 1" /></>),
  moon: <path d="M18.5 14A7.5 7.5 0 0 1 10 5.5a7 7 0 1 0 8.5 8.5z" />,
  nodes: (<><circle cx="12" cy="5" r="2.8" fill="currentColor" fillOpacity="0.15"/><circle cx="5" cy="18" r="2.8"/><circle cx="19" cy="18" r="2.8"/><path d="M10.5 7.5 6.4 15.4M13.5 7.5l4.1 7.9M8 18h8"/></>),
  rules: (<><path d="M6 17V9a3 3 0 0 1 3-3h9m-3.5-3.5L18 6l-3.5 3.5M6 12h6l6 6m0-5v5h-5"/><circle cx="6" cy="19" r="2"/></>),
  config: <path d="m7 6-5 6 5 6m10-12 5 6-5 6M14 3l-4 18"/>,
  dns: (<><circle cx="12" cy="12" r="9.4" fill="currentColor" fillOpacity="0.15"/><ellipse cx="12" cy="12" rx="4.1" ry="9.4"/><path d="M3 9h18M3 15h18"/></>),
  connections: (<><path d="M7 6h12l-3.5-3.5M17 18H5l3.5 3.5M19 6l-3 3M5 18l3-3"/><circle cx="4.5" cy="6" r="2"/><circle cx="19.5" cy="18" r="2"/></>),
  logs: (<><rect x="4" y="2.5" width="16" height="19" rx="3" fill="currentColor" fillOpacity="0.15"/><path d="M8 8h8M8 12h8M8 16h5"/></>),
  settings: (<><path d="m10 2-1 2.7-2 .9-2.6-.7-2 3.6 2 2.2v2.6l-2 2.2 2 3.6 2.6-.7 2 .9 1 2.7h4l1-2.7 2-.9 2.6.7 2-3.6-2-2.2v-2.6l2-2.2-2-3.6-2.6.7-2-.9L14 2Z" fill="currentColor" fillOpacity="0.15"/><circle cx="12" cy="12" r="3.4"/></>),
  link: (<><path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1" /><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1" /></>),
  traffic: <path d="M5 20V11M10 20V5M15 20v-7M20 20v-4" />,
  plus: <path d="M12 5v14M5 12h14" />,
  edit: (<><path d="M4 20h4L19 9l-4-4L4 16z" /><path d="M13.5 6.5l4 4" /></>),
  trash: <path d="M4 7h16M9.5 7V4.5h5V7M6.5 7l1 13h9l1-13" />,
  grip: (<><circle cx="9" cy="6" r=".9" /><circle cx="15" cy="6" r=".9" /><circle cx="9" cy="12" r=".9" /><circle cx="15" cy="12" r=".9" /><circle cx="9" cy="18" r=".9" /><circle cx="15" cy="18" r=".9" /></>),
  pause: <path d="M8.5 5.5v13M15.5 5.5v13" />,
  play: <path d="M7 5.5v13l11-6.5z" fill="currentColor" />,
  more: (<><circle cx="5.5" cy="12" r="1.2" /><circle cx="12" cy="12" r="1.2" /><circle cx="18.5" cy="12" r="1.2" /></>),
  keyboard: (<><rect x="2.5" y="6" width="19" height="12" rx="2" /><path d="M6.5 10h.01M10 10h.01M14 10h.01M17.5 10h.01M8 14h8" /></>),
  search: (<><circle cx="11" cy="11" r="6.5" /><path d="M16 16l4 4" /></>),
  check: <path d="M5 12.5l4.5 4.5L19 7.5" />,
  bolt: <path d="M13 3L5 13.5h6L10 21l8-10.5h-6z" />,
  refresh: (<><path d="M20 11a8 8 0 0 0-14.6-4.5M4.5 3.5v3.5H8" /><path d="M4 13a8 8 0 0 0 14.6 4.5M19.5 20.5V17H16" /></>),
  undo: <path d="M8.5 5L4.5 9l4 4M5 9h9a5.5 5.5 0 0 1 0 11h-4" />,
  arrowUp: <path d="M12 19V6M7 10.5l5-5 5 5" />,
  arrowDown: <path d="M12 5v13M7 13.5l5 5 5-5" />,
  arrowRight: <path d="M5 12h13.5M13.5 7l5 5-5 5" />,
  local: (<><path d="M4 5.5h16v10H4zM9 19h6M12 15.5V19" /><path d="M9 10.5l2 2 4-4" /></>),
  chevUp: <path d="M6.5 14.5L12 9l5.5 5.5" />,
  chevDown: <path d="M6.5 9.5L12 15l5.5-5.5" />,
  chevRight: <path d="M9.5 6.5L15 12l-5.5 5.5" />,
  shield: <path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V6z" />,
  monitor: (<><rect x="3" y="4.5" width="18" height="12" rx="2" /><path d="M9 20h6M12 16.5V20" /></>),
  window: (<><rect x="3.5" y="4.5" width="17" height="15" rx="2.5" /><path d="M3.5 9h17" /></>),
  power: (<><path d="M12 3.5v8" /><path d="M7 6.3a7.5 7.5 0 1 0 10 0" /></>),
  x: <path d="M6.5 6.5l11 11M17.5 6.5l-11 11" />,
  alert: (<><path d="M10.3 4.8a2 2 0 0 1 3.4 0l7 12.2a2 2 0 0 1-1.7 3H5a2 2 0 0 1-1.7-3z" /><path d="M12 9v4M12 16h.01" /></>),
  info: (<><circle cx="12" cy="12" r="8.5" /><path d="M12 11v5M12 8h.01" /></>),
  route: (<><circle cx="6" cy="18" r="2.2" /><circle cx="18" cy="6" r="2.2" /><path d="M8.2 18H15a3 3 0 0 0 0-6H9a3 3 0 0 1 0-6h6.8" /></>),
  layers: (<><path d="M3 7l9-4.5L21 7l-9 4.5L3 7Z" fill="currentColor" fillOpacity="0.15"/><path d="M3 12l9 4.5 9-4.5M3 17l9 4.5 9-4.5"/></>),
  download: (<><path d="M12 4v11M7.5 10.5L12 15l4.5-4.5" /><path d="M5 19.5h14" /></>),
  upload: (<><path d="M12 15V4M7.5 8.5L12 4l4.5 4.5" /><path d="M5 19.5h14" /></>),
  folder: <path d="M3.5 6.5a2 2 0 0 1 2-2h4l2 2.2h7a2 2 0 0 1 2 2v8.8a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z" />,
  doc: (<><path d="M7 3.5h7l5 5V19a1.5 1.5 0 0 1-1.5 1.5h-10.5A1.5 1.5 0 0 1 5.5 19V5A1.5 1.5 0 0 1 7 3.5z" /><path d="M9 12.5h6M9 16h6" /></>),
  direct: (<><path d="M4 12h14" /><path d="M13.5 7.5L18 12l-4.5 4.5" /><path d="M20.5 6v12" /></>),
  pin: (<><path d="M9.5 3.5h5l-.8 5.2 3.3 3.3v1.6H7v-1.6l3.3-3.3z" /><path d="M12 13.6v6.9" /></>),
  eye: (<><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7S2 12 2 12Z" /><circle cx="12" cy="12" r="3" /></>),
  eyeOff: <path d="m3 3 18 18M8 5.6A12 12 0 0 1 12 5c7 0 10 7 10 7a17 17 0 0 1-4 4M6 6C3 8 2 12 2 12s3 7 10 7a12 12 0 0 0 5-1" />,
  copy: (<><rect x="8.5" y="8.5" width="11" height="11" rx="2" /><path d="M15.5 8.5V6.5a2 2 0 0 0-2-2h-7a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h2" /></>),
  target: (<><circle cx="12" cy="12" r="8" /><circle cx="12" cy="12" r="3.5" /></>),
} satisfies Record<string, ReactNode>;

export type IconName = keyof typeof P;

/** One colour per meaning, the same everywhere. Icons not listed (chevrons, close, search) stay neutral. */
const TINT: Partial<Record<IconName, string>> = {
  overview: 'ic-blue', connections: 'ic-cyan', logs: 'ic-orange',
  layers: 'ic-purple', nodes: 'ic-sky', rules: 'ic-rose',
  dns: 'ic-green', config: 'ic-indigo', settings: 'ic-gray',
  shield: 'ic-green', tun: 'ic-purple', globe: 'ic-indigo', monitor: 'ic-blue', bolt: 'ic-orange', refresh: 'ic-blue', edit: 'ic-blue',
  trash: 'ic-red', undo: 'ic-orange', copy: 'ic-indigo', link: 'ic-cyan', eye: 'ic-cyan', eyeOff: 'ic-gray', plus: 'ic-green',
  target: 'ic-rose', direct: 'ic-cyan', route: 'ic-cyan', traffic: 'ic-blue', download: 'ic-blue', upload: 'ic-orange',
  folder: 'ic-orange', doc: 'ic-indigo', pin: 'ic-orange', check: 'ic-green', alert: 'ic-red', info: 'ic-blue',
  power: 'ic-blue', window: 'ic-blue', more: 'ic-gray', keyboard: 'ic-indigo', local: 'ic-blue',
};
const SOLID = new Set<IconName>([
  'tun', 'globe', 'monitor', 'shield', 'bolt', 'trash', 'copy',
  'target', 'folder', 'doc', 'pin', 'edit', 'eye', 'window', 'alert', 'info', 'more', 'keyboard',
]);

export function Icon({ name, size = 18, stroke = 1.7 }: { name: IconName; size?: number; stroke?: number }) {
  const cls = ['ic', TINT[name], SOLID.has(name) ? 'ic-solid' : ''].filter(Boolean).join(' ');
  return (
    <svg className={cls} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={stroke} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {P[name]}
    </svg>
  );
}

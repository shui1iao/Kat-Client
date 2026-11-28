import test from 'node:test';
import assert from 'node:assert/strict';
import { formatNodeUri } from '../src/client/nodeUri.ts';
import { flowTimingSegments } from '../src/client/flowTiming.ts';
import { readHideUnavailable, shouldHideMember, shouldHideNodeRow, writeHideUnavailable } from '../src/client/nodeFilter.ts';
import { formatKeyboardEvent, normalizeHotkeys, normalizeHotkeySpec, validateHotkeys } from '../src/client/hotkeys.ts';
import { MAX_TUN_EXCLUDE_CIDRS, networkDraft, parseTunExcludeCidrs, patchNetwork, patchTunExcludeCidrs, tunExcludeText } from '../src/client/daily.ts';
import { editDocument, parseDocument } from '../src/client/document.ts';
import { traySnapshot } from '../src/client/tray.ts';
import { normalizeDesktopSettings, normalizeStatus } from '../src/client/normalize.ts';

test('formatNodeUri exports standard SIP002/SIP022 SS, Trojan, SOCKS5 and AnyTLS URIs', () => {
  const ssClassic = formatNodeUri(
    { name: 'hk-1', type: 'shadowsocks', server: '1.2.3.4', port: 8388, method: 'aes-256-gcm', password: 'p@ss:word' },
    '香港 01',
  );
  assert.ok(ssClassic?.startsWith('ss://'));
  assert.ok(ssClassic?.endsWith('@1.2.3.4:8388#%E9%A6%99%E6%B8%AF%2001'));
  const b64Part = ssClassic!.slice('ss://'.length, ssClassic!.indexOf('@')).replace(/-/g, '+').replace(/_/g, '/');
  assert.equal(Buffer.from(b64Part, 'base64').toString('utf8'), 'aes-256-gcm:p@ss:word');

  const ss2022 = formatNodeUri({
    name: 'jp-2022',
    type: 'ss',
    server: '2001:db8::1',
    port: 443,
    method: '2022-blake3-aes-128-gcm',
    key: 'secret+key/123=',
  });
  assert.equal(
    ss2022,
    'ss://2022-blake3-aes-128-gcm:secret%2Bkey%2F123%3D@[2001:db8::1]:443#jp-2022',
  );

  const trojan = formatNodeUri({
    name: 'sg-trojan',
    type: 'trojan',
    server: 'example.com',
    port: 443,
    password: 'pw+1/2',
    tls: { server_name: 'cdn.example.com', insecure: true, alpn: ['h2', 'http/1.1'], fingerprint: 'chrome' },
  });
  assert.equal(
    trojan,
    'trojan://pw%2B1%2F2@example.com:443?sni=cdn.example.com&allowInsecure=1&alpn=h2%2Chttp%2F1.1&fp=chrome#sg-trojan',
  );

  const anytls = formatNodeUri({
    name: 'us-any',
    type: 'anytls',
    server: '::1',
    port: 8443,
    password: '测试密码',
    tls: { server_name: 'sni.test', insecure: true },
  });
  assert.equal(
    anytls,
    'anytls://%E6%B5%8B%E8%AF%95%E5%AF%86%E7%A0%81@[::1]:8443?sni=sni.test&insecure=1#us-any',
  );

  const socksAuth = formatNodeUri({
    name: 's5-auth',
    type: 'socks5',
    server: '10.0.0.1',
    port: 1080,
    username: 'u1',
    password: 'p:1',
  });
  assert.equal(socksAuth, 'socks5://u1:p%3A1@10.0.0.1:1080#s5-auth');

  const socksNoAuth = formatNodeUri({ name: 's5', type: 'socks5', server: '127.0.0.1', port: 1080 });
  assert.equal(socksNoAuth, 'socks5://127.0.0.1:1080#s5');

  assert.equal(formatNodeUri({ name: 'd', type: 'direct', server: '', port: 0 }), null);
  assert.equal(formatNodeUri({ name: 'bad', type: 'trojan', server: 'a.com', port: 443 }), null);
  assert.equal(formatNodeUri({ name: 'bad-port', type: 'socks5', server: 'a.com', port: 70000 }), null);
});

test('flowTimingSegments computes proportional weights and handles cached 0ms / partial / invalid values', () => {
  assert.deepEqual(flowTimingSegments({}), []);
  assert.deepEqual(flowTimingSegments({ dns_ms: -1, dial_ms: NaN, handshake_ms: Infinity }), []);

  const full = flowTimingSegments({ dns_ms: 12, dial_ms: 38, handshake_ms: 50 });
  assert.equal(full.length, 3);
  assert.deepEqual(
    full.map((s) => [s.kind, s.label, s.ms]),
    [
      ['dns', 'DNS', 12],
      ['dial', '建连', 38],
      ['handshake', '握手', 50],
    ],
  );
  assert.ok(full[2].weight > full[1].weight && full[1].weight > full[0].weight);

  const cachedZero = flowTimingSegments({ dns_ms: 0, dial_ms: 0 });
  assert.equal(cachedZero.length, 2);
  assert.equal(cachedZero[0].ms, 0);
  assert.equal(cachedZero[0].weight, 0.5);

  const partial = flowTimingSegments({ dial_ms: 25 });
  assert.equal(partial.length, 1);
  assert.equal(partial[0].kind, 'dial');
  assert.equal(partial[0].weight, 1);
});

test('hide unavailable filter only hides probe_error nodes and never hides untested, selected, pinned, direct, reject or groups', () => {
  assert.equal(shouldHideMember({ name: 'n-fail', probeError: 'PROBE_TARGET_TIMEOUT' }), true);
  assert.equal(shouldHideMember({ name: 'n-untested' }), false);
  assert.equal(shouldHideMember({ name: 'n-ok', probeError: '' }), false);
  assert.equal(shouldHideMember({ name: 'n-fail', probeError: 'PROBE_FAILED', isSelected: true }), false);
  assert.equal(shouldHideMember({ name: 'n-fail', probeError: 'PROBE_FAILED', isPinned: true }), false);
  assert.equal(shouldHideMember({ name: 'sub-group', probeError: 'PROBE_FAILED', isGroup: true }), false);
  assert.equal(shouldHideMember({ name: 'direct', probeError: 'PROBE_FAILED' }), false);
  assert.equal(shouldHideMember({ name: 'reject', probeError: 'PROBE_FAILED' }), false);

  const protectedNames = new Set(['hk-selected']);
  assert.equal(shouldHideNodeRow({ name: 'hk-fail', type: 'trojan', probeError: 'PROBE_FAILED', protectedNames }), true);
  assert.equal(shouldHideNodeRow({ name: 'hk-selected', type: 'trojan', probeError: 'PROBE_FAILED', protectedNames }), false);
  assert.equal(shouldHideNodeRow({ name: 'hk-untested', type: 'trojan', protectedNames }), false);
  assert.equal(shouldHideNodeRow({ name: 'direct', type: 'direct', probeError: 'PROBE_FAILED', protectedNames }), false);

  const store = new Map<string, string>();
  const mockStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => {
      store.set(k, v);
    },
  };
  assert.equal(readHideUnavailable(mockStorage), false);
  writeHideUnavailable(true, mockStorage);
  assert.equal(readHideUnavailable(mockStorage), true);
  writeHideUnavailable(false, mockStorage);
  assert.equal(readHideUnavailable(mockStorage), false);
  assert.equal(readHideUnavailable(null), false);
});

test('hotkey parser, formatter and validator enforce modifier+key syntax and detect conflicts', () => {
  assert.equal(normalizeHotkeySpec('alt+ctrl+k'), 'Ctrl+Alt+K');
  assert.equal(normalizeHotkeySpec('shift+win+f12'), 'Shift+Win+F12');
  assert.equal(normalizeHotkeySpec(''), '');
  assert.equal(normalizeHotkeySpec('K'), null);
  assert.equal(normalizeHotkeySpec('Ctrl+Ctrl+A'), null);
  assert.equal(normalizeHotkeySpec('Ctrl+Space'), null);

  assert.equal(
    formatKeyboardEvent({ key: 'k', code: 'KeyK', ctrlKey: true, altKey: true, shiftKey: false, metaKey: false }),
    'Ctrl+Alt+K',
  );
  assert.equal(
    formatKeyboardEvent({ key: 'F9', code: 'F9', ctrlKey: false, altKey: false, shiftKey: true, metaKey: true }),
    'Shift+Win+F9',
  );
  assert.equal(
    formatKeyboardEvent({ key: 'Control', code: 'ControlLeft', ctrlKey: true, altKey: false, shiftKey: false, metaKey: false }),
    null,
  );
  assert.equal(
    formatKeyboardEvent({ key: 'a', code: 'KeyA', ctrlKey: false, altKey: false, shiftKey: false, metaKey: false }),
    null,
  );

  const ok = validateHotkeys({
    ...normalizeHotkeys(null),
    toggle_window: 'alt+ctrl+k',
    toggle_tun: 'ctrl+shift+t',
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.normalized.toggle_window, 'Ctrl+Alt+K');
  assert.equal(ok.normalized.toggle_tun, 'Ctrl+Shift+T');

  const conflict = validateHotkeys({
    ...normalizeHotkeys(null),
    mode_rule: 'Ctrl+Alt+1',
    mode_global: 'alt+ctrl+1',
  });
  assert.equal(conflict.valid, false);
  assert.match(conflict.fieldErrors.mode_global ?? '', /冲突/);
  assert.match(conflict.fieldErrors.mode_rule ?? '', /冲突/);
});

test('network draft/patch handles mixed_port, allow_lan, respect_rules and TUN exclude CIDRs (max 32, no default route)', () => {
  const base =
    ' {"schema_version":1,"client":{"mode":"rule","http_port":7890,"socks_port":7891,"future":9007199254740993},"kernel":{"dns":{"servers":["1.1.1.1"],"cache_entries":256}}}\n';

  const d0 = parseDocument(base);
  const v0 = networkDraft(d0);
  assert.equal(v0.mixed_port, '');
  assert.equal(v0.allow_lan, false);
  assert.equal(v0.respect_rules, false);

  v0.mixed_port = '7892';
  v0.allow_lan = true;
  const patchedPorts = editDocument(base, (d) => patchNetwork(d, v0, new Set(['mixed_port', 'allow_lan'])));
  const parsedPorts = parseDocument(patchedPorts);
  assert.equal(parsedPorts.client.mixed_port, 7892);
  assert.equal(parsedPorts.client.allow_lan, true);
  assert.ok(patchedPorts.includes('9007199254740993'));

  // Port conflict check
  const conflictDraft = { ...v0, mixed_port: '7890' };
  assert.throws(() => editDocument(base, (d) => patchNetwork(d, conflictDraft, new Set(['mixed_port']))), /相同/);

  // Clear mixed_port with 0
  const clearDraft = { ...v0, mixed_port: '0' };
  const cleared = editDocument(patchedPorts, (d) => patchNetwork(d, clearDraft, new Set(['mixed_port'])));
  assert.equal(parseDocument(cleared).client.mixed_port, undefined);

  // DNS respect_rules
  const dnsDraft = networkDraft(d0);
  dnsDraft.respect_rules = true;
  dnsDraft.servers = ['tls://dns.google'];
  const patchedDns = editDocument(base, (d) => patchNetwork(d, dnsDraft, new Set(['servers', 'respect_rules'])));
  assert.equal(parseDocument(patchedDns).kernel.dns.respect_rules, true);
  assert.deepEqual(parseDocument(patchedDns).kernel.dns.servers, ['tls://dns.google']);

  // TUN exclude CIDRs (aligned max 32 entries)
  assert.equal(MAX_TUN_EXCLUDE_CIDRS, 32);
  const parsed = parseTunExcludeCidrs('10.0.0.0/8, 172.16.0.0/12\n10.0.0.0/8\nfd00:1234::/32');
  assert.equal(parsed.error, '');
  assert.deepEqual(parsed.cidrs, ['10.0.0.0/8', '172.16.0.0/12', 'fd00:1234::/32']);
  // Reject overlaps with all 4 Kat TUN/FakeIP reserved prefixes (exact, superset, subset, IPv4-mapped).
  for (const bad of [
    '198.18.0.0/30',
    '198.18.0.0/15',
    '198.18.0.1/32',
    '198.19.0.0/16',
    '198.19.12.34/24',
    'fd4b:6174::/126',
    'fd4b:6174::2/128',
    'fd4b:6174::/32',
    'fd00::/8',
    'fc00::/7',
    'fd4b:6174:6661::/112',
    'fd4b:6174:6661::99/128',
    '::ffff:198.18.0.1/128',
  ]) {
    assert.match(parseTunExcludeCidrs(bad).error, /保留网段冲突/, `expected conflict for ${bad}`);
  }
  assert.match(parseTunExcludeCidrs('::ffff:0.0.0.0/96').error, /0\.0\.0\.0\/0/);
  // Non-overlapping adjacent ranges remain allowed.
  for (const ok of ['198.18.0.4/30', '198.20.0.0/16', 'fd4b:6174::4/126', 'fd4b:6174:6662::/112']) {
    assert.equal(parseTunExcludeCidrs(ok).error, '', `expected allowed for ${ok}`);
  }

  assert.match(parseTunExcludeCidrs('0.0.0.0/0').error, /0\.0\.0\.0\/0/);
  assert.match(parseTunExcludeCidrs('::/0').error, /::\/0/);
  assert.match(parseTunExcludeCidrs('10.0.0.1/33').error, /1–32/);
  assert.match(parseTunExcludeCidrs('not-a-cidr').error, /无效/);

  const ok32 = Array.from({ length: 32 }, (_, i) => `10.0.${i}.0/24`).join('\n');
  assert.equal(parseTunExcludeCidrs(ok32).error, '');
  assert.equal(parseTunExcludeCidrs(ok32).cidrs.length, 32);

  const tooMany33 = Array.from({ length: 33 }, (_, i) => `10.0.${i}.0/24`).join('\n');
  assert.match(parseTunExcludeCidrs(tooMany33).error, /32/);

  const withExcludes = editDocument(base, (d) => patchTunExcludeCidrs(d, '10.0.0.0/8\n192.168.0.0/16'));
  assert.deepEqual(parseDocument(withExcludes).client.tun_exclude_cidrs, ['10.0.0.0/8', '192.168.0.0/16']);
  assert.equal(tunExcludeText(parseDocument(withExcludes)), '10.0.0.0/8\n192.168.0.0/16');
});

test('traySnapshot passes ports and member probe latency/error; normalizers retain local.mixed and hotkeys', () => {
  const doc: any = {
    schema_version: 1,
    client: { mode: 'rule', http_port: 7890, socks_port: 7891, mixed_port: 7892 },
    kernel: {
      groups: [{ name: 'Proxy', type: 'select', members: ['hk-1', 'jp-1', 'us-1'], selected: 'hk-1' }],
    },
  };
  const status = normalizeStatus({
    runtime: { state: 'running', core_version: '0.8.25', uptime_ms: 1000, pid: 100 },
    mode: 'rule',
    local: {
      http: { host: '0.0.0.0', port: 7890, ready: true },
      socks: { host: '0.0.0.0', port: 7891, ready: true },
      mixed: { host: '0.0.0.0', port: 7892, ready: true },
    },
    groups: [
      {
        name: 'Proxy',
        type: 'select',
        current: 'hk-1',
        members: [
          { name: 'hk-1', probe_ms: 42.4, weight: 1, available: true, selected: true },
          { name: 'jp-1', probe_ms: null, probe_error: 'PROBE_TARGET_TIMEOUT', weight: 1, available: false, selected: false },
          { name: 'us-1', probe_ms: null, weight: 1, available: true, selected: false },
        ],
      },
    ],
    nodes: [],
    providers: [],
    traffic: { daily: [] },
    connections: { active: 0, items: [] },
  });
  assert.equal(status.local?.mixed?.port, 7892);
  assert.equal(status.local?.mixed?.ready, true);

  const snap = traySnapshot(doc, status, { system_proxy: { enabled: true, state: 'on' }, tun: { enabled: false, state: 'off' }, service: { installed: true, running: true, state: 'running' } }, false, (n) => n);
  assert.equal(snap.http_port, 7890);
  assert.equal(snap.socks_port, 7891);
  assert.equal(snap.mixed_port, 7892);
  assert.deepEqual(snap.groups[0].members, [
    { name: 'hk-1', label: 'hk-1', probe_ms: 42, probe_error: false },
    { name: 'jp-1', label: 'jp-1', probe_error: true },
    { name: 'us-1', label: 'us-1', probe_error: false },
  ]);

  const ds = normalizeDesktopSettings({
    preferences: {
      launch_at_login: true,
      start_hidden: false,
      close_action: 'tray',
      hotkeys: { toggle_window: 'Ctrl+Alt+K', mode_rule: null },
    },
    autostart: { enabled: true, state: 'on' },
    hotkey_errors: { toggle_window: '热键已被占用' },
  });
  assert.equal(ds.preferences.hotkeys?.toggle_window, 'Ctrl+Alt+K');
  assert.equal(ds.preferences.hotkeys?.mode_rule, '');
  assert.equal(ds.hotkey_errors?.toggle_window, '热键已被占用');
});

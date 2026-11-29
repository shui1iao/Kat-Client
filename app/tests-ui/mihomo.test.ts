import test from 'node:test';
import assert from 'node:assert/strict';
import { toMihomoYAML } from '../src/client/mihomo.ts';
import { extractCoreJSON, mergeCoreJSON } from '../src/client/configProjection.ts';
import type { DocumentSource } from '../src/client/types.ts';

test('toMihomoYAML projects active effective config cleanly without subscription snapshot bloat', () => {
  const doc: DocumentSource = {
    schema_version: 1,
    subscriptions: [
      {
        id: 'sub1',
        name: 'Flower',
        interval: 86400,
        updated: 1700000000,
        active: true,
        snapshot: { outbounds: [{ name: 'DUPLICATE_SNAPSHOT_ONLY', type: 'ss', server: '1.2.3.4', port: 443 }] },
      },
    ],
    client: {
      mode: 'rule',
      http_port: 7890,
      socks_port: 7891,
      mixed_port: 7893,
      allow_lan: true,
      ipv6: false,
    },
    kernel: {
      log: { level: 'info' },
      dns: { respect_rules: true, servers: ['https://223.5.5.5/dns-query'] },
      outbounds: [
        {
          name: '🇭🇰 Flower-HK-SHCU',
          type: 'ss',
          server: '58.247.187.158',
          port: 10012,
          method: 'aes-128-gcm',
          key: 'secret',
          plugin: 'obfs',
          plugin_opts: { mode: 'http', host: 'example.com' },
          udp: true,
          via: 'Relay',
        },
      ],
      groups: [
        {
          name: 'Proxy',
          type: 'select',
          members: ['🇭🇰 Flower-HK-SHCU', 'direct'],
        },
      ],
      rule_sets: [
        { name: 'AI', type: 'http', behavior: 'classical', format: 'yaml', url: 'https://example.com/AI.yaml', interval: '24h' },
      ],
      routing: {
        rules: [
          { domain_suffix: 'openai.com', outbound: 'Proxy' },
          { ip_cidr: '10.0.0.0/8', action: 'direct', no_resolve: true },
          { rule_set: 'AI', outbound: 'Proxy' },
        ],
        final: 'Proxy',
      },
    },
  };

  const yaml = toMihomoYAML(doc);
  assert.match(yaml, /mixed-port: 7893/);
  assert.match(yaml, /allow-lan: true/);
  assert.match(yaml, /proxies:/);
  assert.match(yaml, /cipher: aes-128-gcm/);
  assert.match(yaml, /dialer-proxy: Relay/);
  assert.match(yaml, /proxy-groups:/);
  assert.match(yaml, /- DIRECT/);
  assert.match(yaml, /rule-providers:/);
  assert.match(yaml, /DOMAIN-SUFFIX,openai\.com,Proxy/);
  assert.match(yaml, /IP-CIDR,10\.0\.0\.0\/8,DIRECT,no-resolve/);
  assert.match(yaml, /RULE-SET,AI,Proxy/);
  assert.match(yaml, /MATCH,Proxy/);
  assert.doesNotMatch(yaml, /DUPLICATE_SNAPSHOT_ONLY/);
  assert.doesNotMatch(yaml, /schema_version/);
});

test('extractCoreJSON strips subscriptions metadata and mergeCoreJSON preserves it on save', () => {
  const full = JSON.stringify({
    schema_version: 1,
    subscriptions: [{ id: 'abc', name: 'Flower', interval: 86400, updated: 1, snapshot: { outbounds: [{ name: 'X' }], groups: [], rules: [], rule_sets: [] } }],
    client: { mode: 'rule', http_port: 7890, socks_port: 7891 },
    kernel: { outbounds: [{ name: 'X', type: 'socks5', server: '1.2.3.4', port: 1080 }], groups: [{ name: 'Proxy', type: 'select', members: ['X'] }], routing: { rules: [], final: 'Proxy' } },
  });
  const core = extractCoreJSON(full, 'json');
  assert.doesNotMatch(core, /subscriptions/);
  assert.doesNotMatch(core, /schema_version/);
  assert.match(core, /"client"/);
  assert.match(core, /"kernel"/);
  const edited = core.replace('7890', '7895');
  const merged = mergeCoreJSON(full, 'json', edited);
  const parsed = JSON.parse(merged);
  assert.equal(parsed.client.http_port, 7895);
  assert.equal(parsed.subscriptions.length, 1);
  assert.equal(parsed.subscriptions[0].name, 'Flower');
});

import { createServer } from 'node:http';
import { access, readFile } from 'node:fs/promises';
import { extname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';
import { installTransport, installDailyTransport } from './daily-transport.mjs';

const appRoot = resolve(import.meta.dirname, '..');

async function loadChromium() {
  const candidates = [
    process.env.PLAYWRIGHT_CORE_PATH,
    '/opt/kat-resize-review-20261113-2324/node_modules/playwright-core/index.mjs',
    '/opt/kat-windows-client-20261028/tools/node_modules/playwright-core/index.mjs',
  ].filter(Boolean);
  for (const raw of candidates) {
    const target = raw.endsWith('.mjs') ? resolve(raw) : resolve(raw, 'index.mjs');
    try {
      await access(target);
      return (await import(pathToFileURL(target).href)).chromium;
    } catch {
      /* next */
    }
  }
  return (await import('playwright-core')).chromium;
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://127.0.0.1');
    let p = resolve(appRoot, 'dist', '.' + decodeURIComponent(url.pathname));
    if (url.pathname === '/') p = resolve(appRoot, 'dist/index.html');
    if (!p.startsWith(resolve(appRoot, 'dist') + '/')) throw new Error('forbidden');
    const data = await readFile(p);
    const mime =
      {
        '.html': 'text/html; charset=utf-8',
        '.js': 'application/javascript; charset=utf-8',
        '.css': 'text/css; charset=utf-8',
        '.svg': 'image/svg+xml',
        '.woff2': 'font/woff2',
      }[extname(p)] ?? 'application/octet-stream';
    res.setHeader('Content-Type', mime);
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;

const chromium = await loadChromium();
const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_PATH || '/usr/bin/chromium',
  headless: true,
  // CI hosts have no GPU: draw the backdrop in software.
  args: ['--no-sandbox', '--disable-dev-shm-usage', '--use-gl=angle', '--use-angle=swiftshader', '--enable-unsafe-swiftshader'],
});

const failures = [];
const consoleIssues = [];

try {
  // --- PART 2: Main Window across 3 Viewports (900x600 min, 1080x810 default 4:3, 1440x900 wide) & Dark/Light ---
  const viewports = [
    { name: 'default-1080x810', width: 1080, height: 810 },
    { name: 'min-900x600', width: 900, height: 600 },
    { name: 'narrow-880x600', width: 880, height: 600 },
    { name: 'wide-1440x900', width: 1440, height: 900 },
  ];

  for (const vp of viewports) {
    const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, colorScheme: 'dark' });
    await ctx.addInitScript(installTransport, { empty: false });
    await ctx.addInitScript(installDailyTransport);
    await ctx.addInitScript(() => {
      const inv = window.__TAURI_INTERNALS__.invoke;
      const nowS = Math.floor(Date.now() / 1000);
      const now = Date.now();
      window.__TAURI_INTERNALS__.invoke = async (cmd, args = {}) => {
        if (cmd === "tray_sync" || cmd === "window_action") return null;
        if (cmd === "lan_addresses") return ["192.168.1.20"];
        if (cmd === "update_state" || cmd === "update_recover" || cmd === "update_settings" || cmd === "update_check") {
          return {
            confirmation: { pending: false, running: false, message: "" },
            auto_check: true,
            last_check: nowS - 1800,
            checking: false,
            rows: [
              { kind: "client", current: "0.2.38", latest: "0.2.38", phase: "idle", message: "", offer: null, received: 0, total: null, downloaded: false },
              { kind: "core", current: "0.8.23", latest: "0.8.23", phase: "idle", message: "", offer: null, received: 0, total: null, downloaded: false },
            ],
            proposal: null,
            notice: false,
            preparing: false,
            error: "",
          };
        }
        if (cmd === "core_request") {
          const m = args.method, prm = args.params ?? {};
          if (m === "icon.cached") return {};
          if (m === "icon.get") return { data_uri: "" };
          if (m === "subscription.status") return {};
          if (m === "logs.dns") return { instance: 1, next_seq: 3, dropped: 0, entries: [
            { seq: 1, time: new Date(now - 5000).toISOString(), name: "api.github.com", qtype: "A", addresses: ["140.82.114.6", "140.82.114.5", "140.82.114.4"], server: "1.1.1.1", cached: false, duration_ms: 14, outcome: "ok", source: "tun" },
            { seq: 2, time: new Date(now - 2000).toISOString(), name: "chatgpt.com", qtype: "A", addresses: ["104.18.37.228"], server: "system", cached: true, duration_ms: 0, outcome: "ok", source: "kernel" },
          ]};
          if (m === "dns.cache.list") return { capacity: 4096, entries: [
            { name: "api.github.com", qtype: "A", addresses: ["140.82.114.6", "140.82.114.5", "140.82.114.4"], server: "1.1.1.1", ttl_sec: 120 },
          ]};
          if (m === "dns.query") return { name: prm.name, addresses: [{ addr: "140.82.114.6", type: "A" }], server: "1.1.1.1", duration_ms: 12, cached: false };
          if (m === "resources.list") return { items: ['AI', 'Binary', 'Truncated', 'Mixed', 'Domain', 'Pending', 'Failed'].map((name) => ({ kind: "rule_set", name, updated_at: new Date(now - 86400e3).toISOString(), size_bytes: 5.2e6, entries: name === 'Binary' ? 252 : 13000, state: "ok" })) };
          if (m === "resources.read") {
            if (prm.kind !== 'rule_set' || typeof prm.name !== 'string') throw new Error('bad resources.read params');
            const sample = (items, behavior = 'classical') => ({ name: prm.name, format: 'yaml', behavior, items, total: items.length });
            if (prm.name === 'Failed') throw { code: 'resource_read_failed', message: '' };
            if (prm.name === 'Pending') return new Promise(resolve => { window.finishReader = () => resolve(sample([])); });
            if (prm.name === 'Domain') return sample(['+.example.org', '.example.org', '*.example.org'], 'domain');
            if (prm.name === 'Mixed') return sample(['DOMAIN,aa.example','DOMAIN-SUFFIX,example.net','DOMAIN-KEYWORD,xyz','PROCESS-NAME,İApp.exe','IP-CIDR,10.0.0.0/8','GEOIP,cn']);
            return { name: prm.name, format: prm.name === 'Binary' ? 'mrs' : 'yaml', behavior: 'classical', total: prm.name === 'Binary' ? 252 : prm.name === 'Truncated' ? 25000 : 13000,
              items: prm.name === 'Binary' ? null : prm.name === 'Truncated' ? ['DOMAIN,first.example', 'DOMAIN-SUFFIX,last.example'] : Array.from({ length: 13000 }, (_, i) => `DOMAIN-SUFFIX,domain${i}.example`),
              updated_at: new Date(now).toISOString(), binary: prm.name === 'Binary', truncated: prm.name === 'Truncated' };
          }
          if (m === "diagnostics.network") return { at: new Date(now - 600e3).toISOString(), items: [{ name: "Google", url: "https://www.google.com", result: "ok", chain: ["Final"], http_status: 204, duration_ms: 98 }] };
          if (m === "routing.previewTarget") return { target: { input: prm.target, host: "openai.com", addresses: ["104.18.37.228"] }, matched: { source: "final", rule: "MATCH", policy: "Final" }, chain: ["Final"], resolved: true };
        }
        return inv(cmd, args);
      };
    });
    const p = await ctx.newPage();
    p.on('pageerror', (e) => consoleIssues.push(`${vp.name}: ${e.message}`));
    p.on('console', (m) => {
      if (m.text().includes('GL Driver Message')) return; // software renderer timing notes
      if (m.type() === 'error' || m.type() === 'warning') consoleIssues.push(`${vp.name} ${m.type()}: ${m.text()}`);
    });
    await p.goto(base + '/', { waitUntil: 'networkidle' });
    await p.waitForSelector('.navcard');

    const themes = ['dark', 'light'];
    for (const th of themes) {
      if (th === 'light') {
        await p.click('[data-page="settings"]');
        await p.getByRole('tab', { name: '浅色', exact: true }).click();
        await p.waitForTimeout(50);
      }

      const steps = [
        ['overview', async () => p.click('[data-page="overview"]')],
        ['overview-usage-7d', async () => { await p.getByRole('tab', { name: '用量', exact: true }).click(); await p.getByRole('tab', { name: '7 天', exact: true }).click(); }],
        ['overview-usage-policy', async () => p.getByRole('tab', { name: '策略组', exact: true }).click()],
        ['overview-check', async () => p.getByRole('tab', { name: '检测', exact: true }).click()],
        ['overview-diag-exit', async () => {
          await p.getByRole('button', { name: '检测服务解锁', exact: true }).waitFor();
          await p.getByRole('button', { name: '检测出口 IP', exact: true }).click();
          await p.locator('.exit-row').first().waitFor();
        }],
        ['overview-flow', async () => p.getByRole('tab', { name: '流向', exact: true }).click()],
        ['connections-active', async () => p.click('[data-page="connections"]')],
        ['connections-grouped', async () => { await p.locator('.pb-filter').getByRole('button', { name: '按进程分组' }).click(); }],
        ['connections-closed', async () => p.getByRole('tab', { name: /已关闭/ }).click()],
        ['dns-recent', async () => { await p.click('[data-page="dns"]'); await p.getByRole('tab', { name: '最近解析' }).click(); }],
        ['dns-cache', async () => p.getByRole('tab', { name: '解析缓存' }).click()],
        ['dns-settings', async () => p.getByRole('tab', { name: 'DNS 设置' }).click()],
        ['logs-conn', async () => { await p.click('[data-page="logs"]'); await p.getByRole('tab', { name: '连接日志' }).click(); }],
        ['logs-kernel', async () => p.getByRole('tab', { name: '内核日志' }).click()],
        ['logs-events', async () => p.getByRole('tab', { name: '事件' }).click()],
        ['policies', async () => p.click('[data-page="policies"]')],
        ['nodes', async () => p.click('[data-page="nodes"]')],
        ['rules-list', async () => { await p.click('[data-page="rules"]'); await p.getByRole('tab', { name: /^规则 \d+$/ }).click(); }],
        ['rules-resources', async () => p.getByRole('tab', { name: /^规则集 \d+$/ }).click()],
        ['config', async () => p.click('[data-page="config"]')],
        ['settings', async () => p.click('[data-page="settings"]')],
      ];

      for (const [stepName, runStep] of steps) {
        await runStep();
        await p.waitForTimeout(35);
        // Measure the page, not its transition.
        await p.waitForFunction(() => !document.querySelector('.page-stage, .swap-old, .kat-leaving'));
        const stepIssues = await p.evaluate(async (tag) => {
          const out = [];
          // 1. Check horizontal overflow on shells, cards and toolbars
          for (const el of document.querySelectorAll('.app, .sidebar, .main, .content, .card, .page-bar')) {
            const cs = getComputedStyle(el);
            if (cs.display === 'none') continue;
            if (el.scrollWidth - el.clientWidth > 1 && cs.overflowX !== 'auto' && cs.overflowX !== 'scroll') {
              out.push(`${tag}: overflowX=${el.scrollWidth - el.clientWidth}px on ${el.tagName}.${[...el.classList].join('.')}`);
            }
          }
          // 2. Window keys fill the title bar.
          const keyRadius = '0px';
          for (const b of document.querySelectorAll('.winbtns button')) {
            const r = b.getBoundingClientRect();
            const rad = getComputedStyle(b).borderRadius;
            const expectedWidth = 44;
            if (Math.round(r.width) !== expectedWidth || Math.round(r.height) !== 32 || rad !== keyRadius) {
              out.push(`${tag}: winbtn=${Math.round(r.width)}x${Math.round(r.height)} radius=${rad}`);
            }
          }
          // 3. One frame: every page bar slot keeps its place and size on every page
          const slots = [...document.querySelectorAll('.winbtns, .mode-seg')]
            .map((el) => { const r = el.getBoundingClientRect(); return [el.classList[0] === 'seg' ? 'mode' : el.classList[0], [r.x, r.y, r.width, r.height].map(Math.round).join(',')]; });
          window.__slots ??= {};
          for (const [name, at] of slots) {
            window.__slots[name] ??= at;
            if (window.__slots[name] !== at) out.push(`${tag}: ${name} moved ${window.__slots[name]} -> ${at}`);
          }
          for (const c of document.querySelectorAll('.page-bar .seg, .page-bar .search, .pb-group > *, .pb-action > .btn')) {
            const h = Math.round(c.getBoundingClientRect().height);
            const want = c.classList.contains('seg') ? 32 : 34;
            if (h !== want) out.push(`${tag}: page bar ${c.className} height=${h}px != ${want}px`);
          }
          for (const b of document.querySelectorAll('.pb-tabs button:not(:disabled)')) {
            const r = b.getBoundingClientRect();
            for (const frac of [0.08, 0.5, 0.92]) {
              const hit = document.elementFromPoint(r.left + r.width * frac, r.top + r.height / 2);
              if (!b.contains(hit)) out.push(`${tag}: ${b.innerText} blocked by ${hit?.className} at fraction ${frac}`);
            }
          }
          // The bar was measured mid-transition on purpose; panels are measured once they have settled.
          await Promise.all(document.querySelector('.content').getAnimations({ subtree: true })
            .filter((x) => x.animationName === 'kat-page-in').map((x) => x.finished.catch(() => {})));
          // 4. Panels stay inside the window frame (12px margin) unless their page scrolls
          for (const c of document.querySelectorAll('.split > .card, .content .table-card, .cfg-editor-card')) {
            const r = c.getBoundingClientRect();
            if (r.bottom > innerHeight - 11 || r.right > innerWidth - 11) out.push(`${tag}: panel ${c.className} ends at ${Math.round(r.right)},${Math.round(r.bottom)}`);
          }
          // 5. Two-line rows are 52px, one-line rows 44px
          for (const c of document.querySelectorAll('.content .row, .ac-row')) {
            const h = Math.round(c.getBoundingClientRect().height);
            if (h !== (c.classList.contains('is-cols') ? 44 : 52)) { out.push(`${tag}: row ${c.className} height=${h}px`); break; }
          }
          return out;
        }, `${vp.name}/${th}/${stepName}`);
        failures.push(...stepIssues);
        if (stepName === 'connections-grouped') {
          assert.equal(await p.locator('.proc-group-toggle').getAttribute('aria-pressed'), 'true');
          await p.waitForSelector('.conn-proc-group-grid');
          // Restore the initial state so the second theme exercises grouping too.
          await p.locator('.proc-group-toggle').click();
        }
        if (stepName === 'config') {
          const first = p.locator('.cfg-outline button').first();
          await first.click();
          await p.waitForSelector('.g-in .hl');
          assert.equal(await p.locator('.g-in .hl').textContent(), '1');
          const last = p.locator('.cfg-outline button:not(:disabled)').last();
          await last.click();
          assert.equal(await last.getAttribute('aria-selected'), 'true');
          const scrollTop = await p.locator('.editor textarea').evaluate(el => el.scrollTop);
          assert.equal(scrollTop % 22, 0);
        }
        if (stepName === 'rules-resources') {
          // Verify the new read-only viewer at every supported viewport/theme,
          // including search beyond the 500-row DOM cap and null binary arrays.
          for (const name of ['AI', 'Binary', 'Truncated']) {
            await p.getByRole('button', { name: '查看 ' + name, exact: true }).click();
            const dialog = p.getByRole('dialog', { name, exact: true });
            await dialog.waitFor();
            if (name === 'AI') {
              await p.waitForFunction(() => document.querySelectorAll('.resource-content-row').length === 500);
              assert.match(await dialog.getByRole('status').textContent(), /显示前 500 条，还有 12500 条/);
              await dialog.getByRole('textbox', { name: '搜索规则集内容' }).fill('DOMAIN12999.EXAMPLE');
              await p.waitForFunction(() => document.querySelectorAll('.resource-content-row').length === 1);
              assert.equal(await dialog.locator('.resource-content-value').textContent(), 'domain12999.example');
              assert.equal(await dialog.locator('.reader-group-name').textContent(), 'DOMAIN-SUFFIX');
            } else if (name === 'Binary') {
              await dialog.getByText('二进制格式规则集，无法逐条查看，共 252 条索引条目', { exact: true }).waitFor();
              assert.equal(await dialog.locator('.resource-content-row').count(), 0);
            } else {
              await dialog.getByText(/内容已截断/).waitFor();
              assert.deepEqual(await dialog.locator('.reader-kind small').allTextContents(), ['50%', '50%']);
              assert.equal(await dialog.locator('.resource-content-row').count(), 2);
            }
            const geometry = await dialog.evaluate((el) => {
              const r = el.getBoundingClientRect();
              const list = el.querySelector('.resource-content-list');
              return { width: r.width, height: r.height, top: r.top, bottom: r.bottom,
                expectedWidth: Math.min(880, innerWidth - 48),
                overflow: Math.max(el.scrollWidth - el.clientWidth, list.scrollWidth - list.clientWidth),
                searchHeight: Math.round(el.querySelector('.search').getBoundingClientRect().height) };
            });
            if (geometry.overflow > 1 || Math.abs(geometry.width - geometry.expectedWidth) > 1 || geometry.top < 0 || geometry.bottom > vp.height || geometry.searchHeight !== 34) failures.push(`${vp.name}/${th}/${name}: ${JSON.stringify(geometry)}`);
            await dialog.getByRole('button', { name: '关闭', exact: true }).last().click();
            await dialog.waitFor({ state: 'detached' });
          }
          if (vp.name === 'default-1080x810' && th === 'dark') {
            const openReader = async name => {
              await p.getByRole('button', { name: '查看 ' + name, exact: true }).click();
              const dialog = p.getByRole('dialog', { name, exact: true });
              await dialog.waitFor();
              return dialog;
            };
            const mixed = await openReader('Mixed');
            const search = mixed.getByRole('textbox');
            assert(await search.evaluate(e => e === document.activeElement));
            const other = mixed.getByRole('button', { name: /其它/ });
            const all = mixed.getByRole('button', { name: /全部/ });
            assert.equal(await other.locator('small').textContent(), '33%');
            await other.press('Space');
            assert.equal(await other.getAttribute('aria-pressed'), 'true');
            assert.equal(await all.getAttribute('aria-pressed'), 'false');
            assert.deepEqual(await mixed.locator('.reader-group-name').allTextContents(), ['IP-CIDR', 'GEOIP']);
            await search.fill('10.0.0.0/8');
            assert.equal(await mixed.locator('mark').textContent(), '10.0.0.0/8');
            await search.fill('App');
            await mixed.getByText('没有匹配的条目').waitFor();
            await all.press('Enter');
            assert.equal(await all.getAttribute('aria-pressed'), 'true');
            await search.fill('APP');
            assert.equal(await mixed.locator('mark').textContent(), 'App');
            await search.fill('nonmatching text');
            await mixed.getByText('没有匹配的条目').waitFor();
            await search.press('Escape');
            assert.equal(await search.inputValue(), '');
            await search.press('Escape');
            await mixed.waitFor({ state: 'detached' });
            assert(await p.getByRole('button', { name: '查看 Mixed', exact: true }).evaluate(e => e === document.activeElement));
            const domains = await openReader('Domain');
            assert.deepEqual(await domains.locator('.resource-content-value').allTextContents(), ['+.example.org', '.example.org', '*.example.org']);
            await p.keyboard.press('Escape');
            const pending = await openReader('Pending');
            await pending.getByText('加载中…', { exact: true }).waitFor();
            await p.evaluate(() => window.finishReader());
            await pending.getByText('没有可查看的条目').waitFor();
            await p.keyboard.press('Escape');
            const failed = await openReader('Failed');
            await failed.getByRole('alert').getByText(/尚未加载成功/).waitFor();
            await p.keyboard.press('Escape');
          }
        }
      }
    }

    // --- PART 3: Modals & Popovers geometry on default 1080x810 ---
    if (vp.name === 'default-1080x810') {
      // 3a. NodeEditor modal
      await p.click('[data-page="nodes"]');
      await p.locator('.nodes-panel, .nodes-card, .table-card').first().getByRole('button', { name: '添加', exact: true }).click();
      await p.waitForSelector('[role="dialog"]');
      await p.waitForTimeout(180);
      const nodeModal = await p.evaluate(() => {
        const dlg = document.querySelector('[role="dialog"]');
        const secretH = Math.round(dlg.querySelector('.secret-input').getBoundingClientRect().height);
        const inpH = Math.round(dlg.querySelector('.editor-field input.inp').getBoundingClientRect().height);
        const toolsDisplay = getComputedStyle(dlg.querySelector('.modal-tools')).display;
        return { secretH, inpH, toolsDisplay, overflowX: dlg.scrollWidth - dlg.clientWidth };
      });
      if (nodeModal.secretH !== 34 || nodeModal.inpH !== 34) failures.push(`NodeEditor heights: secret=${nodeModal.secretH}, inp=${nodeModal.inpH}`);
      if (nodeModal.toolsDisplay !== 'flex') failures.push(`NodeEditor .modal-tools display=${nodeModal.toolsDisplay}`);
      if (nodeModal.overflowX > 1) failures.push(`NodeEditor overflowX=${nodeModal.overflowX}`);
      await p.keyboard.press('Escape');
      await p.waitForTimeout(50);

      // 3b. SubscriptionImport modal (both Segmented controls share the one 28px size)
      const subs = p.getByRole('button', { name: /^订阅 \d+$/ });
      await subs.click();
      assert.equal(await subs.getAttribute('aria-expanded'), 'false');
      assert(await p.locator('.node-table-scroll').isVisible());
      await subs.click();
      assert.equal(await subs.getAttribute('aria-expanded'), 'true');
      await p.getByRole('button', { name: '添加订阅', exact: true }).click();
      await p.waitForSelector('[role="dialog"]');
      await p.waitForTimeout(180);
      const subModal = await p.evaluate(() => {
        const dlg = document.querySelector('[role="dialog"]');
        const segHeights = [...dlg.querySelectorAll('.seg')].map((s) => Math.round(s.getBoundingClientRect().height));
        const secretH = Math.round(dlg.querySelector('.secret-input').getBoundingClientRect().height);
        return { segHeights, secretH, overflowX: dlg.scrollWidth - dlg.clientWidth };
      });
      if (subModal.segHeights.some((h) => h !== 28)) failures.push(`SubscriptionModal .seg heights=${JSON.stringify(subModal.segHeights)} (expected all 28)`);
      if (subModal.secretH !== 34) failures.push(`SubscriptionModal secretH=${subModal.secretH}`);
      if (subModal.overflowX > 1) failures.push(`SubscriptionModal overflowX=${subModal.overflowX}`);
      await p.keyboard.press('Escape');
      await p.waitForTimeout(50);

      // 3c. PolicyEditor modal
      await p.click('[data-page="policies"]');
      await p.locator('[data-action="new-group"]').click();
      await p.waitForSelector('[role="dialog"]');
      await p.waitForTimeout(180);
      await p.click('summary:has-text("添加手动成员")');
      const polModal = await p.evaluate(() => {
        const dlg = document.querySelector('[role="dialog"]');
        const searchH = Math.round(dlg.querySelector('.pe-details .search').getBoundingClientRect().height);
        return { searchH, overflowX: dlg.scrollWidth - dlg.clientWidth };
      });
      if (polModal.searchH !== 34) failures.push(`PolicyModal searchH=${polModal.searchH}`);
      if (polModal.overflowX > 1) failures.push(`PolicyModal overflowX=${polModal.overflowX}`);
      await p.keyboard.press('Escape');
      await p.waitForTimeout(50);

      // 3d. RuleEditor modal + RuleJudge popover + DnsQuery popover + DnsAddrPopover
      await p.click('[data-page="rules"]');
      await p.getByRole('tab', { name: /^规则 \d+$/ }).click();
      await p.click('[data-action="add-rule"]');
      await p.waitForSelector('[role="dialog"]');
      await p.waitForTimeout(180);
      const ruleModal = await p.evaluate(() => {
        const dlg = document.querySelector('[role="dialog"]');
        const inpH = [...dlg.querySelectorAll('.editor-field .inp')].map((el) => Math.round(el.getBoundingClientRect().height));
        const toolsDisplay = getComputedStyle(dlg.querySelector('.modal-tools')).display;
        return { inpH, toolsDisplay, overflowX: dlg.scrollWidth - dlg.clientWidth };
      });
      if (ruleModal.inpH.some((h) => h !== 34)) failures.push(`RuleModal inp heights=${JSON.stringify(ruleModal.inpH)}`);
      if (ruleModal.toolsDisplay !== 'flex') failures.push(`RuleModal .modal-tools display=${ruleModal.toolsDisplay}`);
      if (ruleModal.overflowX > 1) failures.push(`RuleModal overflowX=${ruleModal.overflowX}`);
      await p.keyboard.press('Escape');
      await p.waitForTimeout(50);

      await p.getByRole('button', { name: '规则测试', exact: true }).click();
      await p.waitForSelector('.rule-judge-pop');
      const anchor = await p.locator('.judge-at-button:not(.kat-leaving)').evaluate(async pop => {
        await Promise.all(pop.getAnimations().map(a => a.finished));
        const box = pop.getBoundingClientRect(), trigger = document.querySelector('.judge-trigger').getBoundingClientRect();
        return { gap: box.top - trigger.bottom, dx: box.left - trigger.left, right: innerWidth - box.right };
      });
      assert.ok(Math.abs(anchor.gap - 8) < 1 && anchor.right >= 15);
      assert.ok(Math.abs(anchor.dx) < 1 || (anchor.dx < 0 && anchor.right <= 17));
      const judgeH = await p.evaluate(() => [...document.querySelector('.rule-judge-form').children].map((c) => Math.round(c.getBoundingClientRect().height)));
      if (judgeH.some((h) => h !== 34)) failures.push(`RuleJudge heights=${JSON.stringify(judgeH)}`);
      const input = p.locator('.rule-judge-form input');
      await input.fill('openai.com');
      await input.press('Enter');
      await p.waitForSelector('.rule-judge-res-grid');
      await input.fill('example.org');
      assert.equal(await p.locator('.rule-judge-res-grid').count(), 0);
      await p.keyboard.press('Escape');
      assert.ok(await p.locator('.judge-trigger').evaluate(b => document.activeElement === b));
      await p.waitForTimeout(50);

      await p.click('[data-page="dns"]');
      await p.getByRole('tab', { name: '最近解析' }).click();
      await p.getByRole('button', { name: '解析', exact: true }).click();
      await p.waitForSelector('.dns-query-pop');
      const dnsPopH = await p.evaluate(() => [...document.querySelector('.dns-query-pop .rule-judge-form').children].map((c) => Math.round(c.getBoundingClientRect().height)));
      if (dnsPopH.some((h) => h !== 34)) failures.push(`DnsQueryPop heights=${JSON.stringify(dnsPopH)}`);
      await p.keyboard.press('Escape');
      await p.waitForTimeout(50);

      await p.click('.dns-ip-more-btn');
      await p.waitForSelector('.dns-addr-pop');
      await p.keyboard.press('Escape');

      // 3e. Settings new cards & controls geometry (hotkeys 34px, mixed port 34px, TUN exclude, DNS respect_rules)
      await p.click('[data-page="settings"]');
      await p.waitForSelector('.hk-inp');
      const setChecks = await p.evaluate(() => {
        const hkInputs = [...document.querySelectorAll('.hk-inp')].map((el) => Math.round(el.getBoundingClientRect().height));
        const mixedInp = document.querySelector('input[aria-label="混合端口"]');
        const tunArea = document.querySelector('textarea[aria-label="TUN 排除网段"]');
        return {
          hkCount: hkInputs.length,
          hkHeights: hkInputs,
          mixedH: mixedInp ? Math.round(mixedInp.getBoundingClientRect().height) : 0,
          hasTunExclude: !!tunArea,
        };
      });
      if (setChecks.hkCount !== 6 || setChecks.hkHeights.some((h) => h !== 34)) failures.push(`Settings hotkey inputs=${JSON.stringify(setChecks)}`);
      if (setChecks.mixedH !== 34) failures.push(`Settings mixed port height=${setChecks.mixedH}`);
      if (!setChecks.hasTunExclude) failures.push(`Settings missing TUN exclude textarea`);
    }

    await ctx.close();
  }

  // --- PART 4: PolicyReveal, reversible menus, rapid Escape and virtual scrolling ---
  {
    const vCtx = await browser.newContext({ viewport: { width: 1280, height: 860 }, colorScheme: 'dark' });
    await vCtx.addInitScript(installTransport, { empty: false });
    await vCtx.addInitScript(installDailyTransport);
    await vCtx.addInitScript(() => {
      const d = JSON.parse(window.__TEST.text);
      d.kernel.routing ??= { final: 'direct', rules: [] };
      // Exercise real member rendering as well as the synthetic column checks.
      const pinned = '新加坡自动选择';
      const members = [pinned, '美国一', '美国二'];
      const exits = ['🇸🇬 新加坡 01', '🇺🇸-1', '🇺🇸1'];
      d.kernel.groups.push({ name: 'Nested', type: 'smart', members, fixed: pinned,
        priority: { [pinned]: 1.25 }, probe: d.kernel.groups[1].probe });
      members.forEach((name, i) => {
        const leaf = `example-${i}`;
        d.kernel.outbounds.push({ ...d.kernel.outbounds[0], name: leaf, filter_name: exits[i] });
        d.kernel.groups.push({ name, type: 'select', members: [leaf], selected: leaf });
        window.__TEST.probes[leaf] = window.__TEST.probes[name] = 148;
      });
      d.kernel.routing.rules = Array.from({ length: 5000 }, (_, i) => ({
        domain_suffix: `virtual-rule-${i}.example.com`,
        action: i % 2 === 0 ? 'direct' : 'route',
        ...(i % 2 === 1 ? { outbound: d.kernel.groups?.[0]?.name ?? 'direct' } : {}),
      }));
      window.__TEST.text = JSON.stringify(d);

      const bigConns = Array.from({ length: 2000 }, (_, i) => ({
        id: i + 1,
        network: i % 3 === 0 ? 'udp' : 'tcp',
        source: `127.0.0.1:${30000 + i}`,
        target: `conn-host-${i}.example.com:443`,
        process: i % 2 === 0 ? 'chrome.exe' : 'curl.exe',
        rule: 'DOMAIN-SUFFIX,example.com',
        chain: ['direct'],
        up: 1024 * (i + 1),
        down: 4096 * (i + 1),
        start: new Date(Date.now() - i * 1000).toISOString(),
      }));

      const inv = window.__TAURI_INTERNALS__.invoke;
      window.__TAURI_INTERNALS__.invoke = async (cmd, args = {}) => {
        if (cmd === 'tray_sync' || cmd === 'window_action') return null;
        if (cmd === 'update_state') {
          return { confirmation: { pending: false, running: false, message: '' }, auto_check: true, last_check: 0, checking: false, rows: [], proposal: null, notice: false, preparing: false, error: '' };
        }
        if (cmd === 'core_request') {
          const m = args.method;
          if (m === 'icon.cached') return {};
          if (m === 'icon.get') return { data_uri: '' };
          if (m === 'subscription.status') return {};
          if (m === 'connections.list') {
            return { connection_instance: 'v-inst-1', active: bigConns, closed: [], total: bigConns.length };
          }
          if (m === 'status') {
            const s = await inv(cmd, args);
            const nested = s.groups.find(g => g.name === 'Nested');
            if (nested) {
              nested.most_used_member = pinned;
              nested.members[0].tcp_dials_10m = 12;
            }
            s.traffic.daily = [{ date: '2026-11-27', up: NaN, down: Infinity, direct: -500, proxy: NaN }, { date: '2026-11-28', up: 4096, down: 8192 }];
            s.connections = { active: bigConns.length, total: bigConns.length, tcp: 1334, udp: 666, items: bigConns.slice(0, 20) };
            s.rules = d.kernel.routing.rules.map((r, idx) => ({
              index: idx,
              type: 'domain_suffix',
              value: r.domain_suffix,
              action: r.action,
              outbound: r.outbound,
              hits: idx % 7,
            }));
            return s;
          }
        }
        return inv(cmd, args);
      };
    });

    const vp = await vCtx.newPage();
    vp.on('pageerror', (e) => consoleIssues.push(`virtual-gate: ${e.message}`));

    // This part times list filtering, not the software renderer: draw it without glass.
    await vp.addInitScript(() => addEventListener('DOMContentLoaded', () => {
      const flat = document.createElement('style');
      flat.textContent = '*, *::before { backdrop-filter: none !important } .orbit { display: none }';
      document.head.append(flat);
    }));

    // 4a-pre. Overview WeekBars/TrafficDistribution NaN/Infinity resilience
    await vp.goto(`${base}/#overview`, { waitUntil: 'networkidle' });
    const badSvgCount = await vp.evaluate(() =>
      [...document.querySelectorAll('svg *')].filter((el) =>
        [...el.attributes].some((a) => a.value.includes('NaN') || a.value.includes('Infinity')),
      ).length,
    );
    if (badSvgCount !== 0) failures.push(`Overview SVG had ${badSvgCount} NaN/Infinity attributes`);

    // 4a. PolicyReveal collapsed child DOM count === 0
    await vp.goto(`${base}/#policies`, { waitUntil: 'networkidle' });
    await vp.waitForSelector('[data-group]');
    const card = vp.locator('.pcard[data-group]').first();
    const head = card.locator('.pc-head');
    assert.equal(await head.getAttribute('aria-expanded'), 'false');
    const collapsedChildDom = await vp.locator('.pcard .pc-reveal-inner > *').count();
    assert.equal(collapsedChildDom, 0);
    await head.press('Enter');
    await card.locator('.pc-reveal.open .pc-reveal-inner > *').first().waitFor({ state: 'attached' });
    await head.press('Enter');
    await head.press('Enter');
    await vp.waitForTimeout(380);
    assert.ok(await card.locator('.pc-reveal.open .pc-reveal-inner > *').count());
    // Outer overflow checks miss ellipsized text. Exercise the real grid at column breaks
    // with representative labels, without changing the live selection or the rules fixture.
    const tileIssues = await card.locator('.member-grid').evaluate(async grid => {
      await document.fonts.ready;
      const issues = [];
      const centerY = el => { const r = el.getBoundingClientRect(); return (r.top + r.bottom) / 2; };
      const sample = grid.cloneNode(false);
      sample.style.cssText = 'position:absolute;visibility:hidden;inset:0 auto auto 0';
      grid.after(sample);
      try {
        for (const kind of ['node', 'subgroup', 'smart-subgroup']) {
          const nested = kind !== 'node';
          const tile = grid.querySelector(nested ? '.member[data-subgroup]' : '.member:not([data-subgroup])').cloneNode(true);
          tile.querySelector('.member-name').textContent = nested ? 'US' : '美国 洛杉矶 01';
          const subtitle = tile.querySelector('.row-s');
          subtitle.textContent = nested ? '→ 🇺🇸 美国 洛杉矶 01' : 'Shadowsocks';
          if (kind === 'smart-subgroup') {
            const usage = document.createElement('span');
            usage.className = 'smart-usage';
            usage.textContent = '最常使用';
            tile.querySelector('.row-t').append(usage);
          }
          sample.replaceChildren(tile);
          const latency = tile.querySelector('.nt-test');
          for (const weighted of [false, true]) {
            sample.toggleAttribute('data-weighted', weighted);
            latency.innerHTML = `<span><span class="metric-value">148 <span class="metric-unit">ms</span>${weighted ? ' × 1.25' : ''}</span></span>`;
            for (const width of [564, 640, 682, 730, 760, 784, 850, 904, 964, 1100]) {
              sample.style.width = `${width}px`;
              const tag = `member ${width}px ${kind} weighted=${weighted}`;
              const rect = tile.getBoundingClientRect();
              if (Math.abs(rect.width - 260) > 0.5 || Math.abs(rect.height - 56) > 0.5) {
                issues.push(`${tag} unexpected size ${rect.width} × ${rect.height}`);
              }
              for (const el of tile.querySelectorAll('.row-t, .member-name, .row-s, .nt-test, .nt-test > span')) {
                if (el.scrollWidth > el.clientWidth + 1) issues.push(`${tag} clipped ${el.textContent}`);
              }
              for (const el of [latency, tile.querySelector('.lead, .pc-icon-box')]) {
                if (Math.abs(centerY(el) - centerY(tile)) > 0.5) issues.push(`${tag} off center: ${el.className}`);
              }
            }
          }
        }
      } finally { sample.remove(); }
      return issues;
    });
    failures.push(...tileIssues);
    await head.press('Enter');
    await vp.waitForFunction(() => document.querySelector('.pcard') && !document.querySelector('.pcard .pc-reveal-inner > *'));
    const nestedCard = vp.locator('.pcard[data-group="Nested"]');
    await nestedCard.locator('.pc-head').click();
    const pinnedRow = nestedCard.locator('[data-member="新加坡自动选择"]');
    await pinnedRow.locator('.smart-usage').filter({ hasText: '最常使用' }).waitFor();
    await pinnedRow.locator('.nt-test').filter({ hasText: '1.25' }).waitFor();
    assert.deepEqual(await nestedCard.locator('.member .row-s').allInnerTexts(), ['→ 新加坡 01', '→ -1', '→ 1']);
    assert.ok(await pinnedRow.evaluate(row => {
      const title = row.querySelector('.row-t'), name = title.querySelector('.member-name');
      const pin = title.querySelector('svg').getBoundingClientRect();
      const usage = title.querySelector('.smart-usage').getBoundingClientRect();
      return name.scrollWidth > name.clientWidth && name.clientWidth > 0 && getComputedStyle(name).textOverflow === 'ellipsis' &&
        name.getBoundingClientRect().right <= pin.left && pin.width >= 12 && pin.right <= usage.left &&
        usage.width > 0 && usage.right <= title.getBoundingClientRect().right + 0.5 && title.scrollWidth <= title.clientWidth + 1;
    }), 'only the name can shrink; the pin and usage must fit');
    await nestedCard.locator('.pc-head').click();
    await vp.click('[data-page="connections"]');
    await vp.waitForSelector('.conn-entry');

    // The stopped core has two actions. Starting it changes that menu to
    // three actions before the closing transition necessarily finishes.
    await vp.locator('.ss-power').click();
    await vp.locator('.side-status[data-state=stopped]').waitFor();
    await vp.locator('.ss-core').click();
    const coreMenu = vp.locator('.menu-pop:not(.kat-leaving)[aria-label="内核"]');
    await coreMenu.getByText('启动内核', { exact: true }).click();
    await vp.locator('.side-status[data-state=running]').waitFor();
    await vp.locator('.ss-core').click();
    await coreMenu.getByText('重启内核', { exact: true }).waitFor();
    assert.equal(await coreMenu.evaluate(el => {
      const at = document.querySelector('.ss-core').getBoundingClientRect();
      return Math.abs(at.top - el.getBoundingClientRect().bottom - 6) <= 1;
    }), true, 'upward menu must stay aligned when action count changes');
    await vp.keyboard.press('Escape');
    await vp.waitForFunction(() => !document.querySelector('.menu-pop'));

    // Rapid double-Escape (20ms interval): select + dialog both close cleanly.
    await vp.click('[data-page="rules"]');
    await vp.getByRole('tab', { name: /^规则 \d+$/ }).click();
    await vp.click('[data-action="add-rule"]');
    await vp.waitForSelector('[role="dialog"]');
    const firstSelect = vp.locator('[role="dialog"] .kat-select').first();
    await firstSelect.focus();
    await vp.keyboard.press('Space');
    await vp.waitForSelector('.kat-pop:not(.kat-leaving)');
    await vp.keyboard.press('Escape');
    await vp.waitForTimeout(20);
    await vp.keyboard.press('Escape');
    await vp.waitForTimeout(260);
    const activeDialogCount = await vp.evaluate(
      () => document.querySelectorAll('[role="dialog"]:not(.kat-leaving *), [role="alertdialog"]:not(.kat-leaving *)').length,
    );
    if (activeDialogCount !== 0) {
      failures.push(`rapid 20ms double-Escape left active dialog count=${activeDialogCount}, expected 0`);
    }

    // With the same count after remount, the new element must still be observed.
    const scrollRules = async () => {
      await vp.waitForFunction(() => !document.querySelector('.swap-old'));
      await vp.locator('.rule-table-scroll').evaluate(el => { el.scrollTop = 6700; });
      await vp.waitForFunction(() => {
        const list = document.querySelector('.rule-table-scroll');
        const view = list.getBoundingClientRect();
        return list.scrollTop > 6600 && [...list.querySelectorAll('[data-rule]')].some(row => {
          const r = row.getBoundingClientRect();
          return Number(row.dataset.rule) > 100 && r.top >= view.top + 40 && r.bottom <= view.bottom;
        });
      }, null, {timeout: 3000});
    };
    await scrollRules();
    await vp.getByRole('tab', { name: /^规则集 / }).click();
    await vp.waitForFunction(() => !document.querySelector('.swap-old'));
    await vp.getByRole('tab', { name: /^规则 / }).click();
    await scrollRules();
    await vp.locator('.rule-table-scroll').evaluate(el => { el.scrollTop = 0; });

    // 4c. 5,000 Rules virtual scroll & search < 150ms
    const rulesDom = await vp.evaluate(() => document.querySelectorAll('*').length);
    const ruleSearch = vp.getByLabel('搜索规则', { exact: true });
    await ruleSearch.focus();
    const timerSearchMs = () => vp.evaluate(async () => {
      const inp = document.querySelector('input[aria-label="搜索规则"]');
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      const t0 = performance.now();
      setter.call(inp, 'virtual-rule-4999');
      inp.dispatchEvent(new Event('input', { bubbles: true }));
      await new Promise((r) => requestAnimationFrame(r));
      return Math.round(performance.now() - t0);
    });
    const firstrSearchMs = await timerSearchMs();
    await ruleSearch.fill('');
    const rSearchMs = Math.min(firstrSearchMs, await timerSearchMs());
    if (rulesDom >= 5000) failures.push(`5000-rules virtual scroll DOM=${rulesDom}, expected < 5000`);
    if (rSearchMs >= 150) failures.push(`5000-rules search filter=${rSearchMs}ms, expected < 150ms`);
    await ruleSearch.fill('');

    // 4d. 2,000 Connections virtual scroll & search < 150ms
    await vp.click('[data-page="connections"]');
    await vp.waitForSelector('.conn-entry');
    const connsDom = await vp.evaluate(() => document.querySelectorAll('*').length);
    const connSearch = vp.getByLabel('搜索连接', { exact: true });
    await connSearch.focus();
    const timecSearchMs = () => vp.evaluate(async () => {
      const inp = document.querySelector('input[aria-label="搜索连接"]');
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      const t0 = performance.now();
      setter.call(inp, 'conn-host-1999');
      inp.dispatchEvent(new Event('input', { bubbles: true }));
      await new Promise((r) => requestAnimationFrame(r));
      return Math.round(performance.now() - t0);
    });
    const firstcSearchMs = await timecSearchMs();
    await connSearch.fill('');
    const cSearchMs = Math.min(firstcSearchMs, await timecSearchMs());
    if (connsDom >= 5000) failures.push(`2000-conns virtual scroll DOM=${connsDom}, expected < 5000`);
    if (cSearchMs >= 150) failures.push(`2000-conns search filter=${cSearchMs}ms, expected < 150ms`);

    // Exercise the complete action, not the location of the function that sends it.
    await vp.evaluate(() => {
      const api = window.__TAURI_INTERNALS__, invoke = api.invoke;
      window.__closedCalls = [];
      api.invoke = async (cmd, args = {}) => {
        if (cmd === 'core_request' && args.method === 'connections.close') {
          window.__closedCalls.push(structuredClone(args.params));
          return { closed: 2 };
        }
        const result = await invoke(cmd, args);
        if (cmd === 'core_request' && args.method === 'connections.list') {
          result.active = [{ ...result.active[1999], member_ids: [2000, 4000] }];
        }
        return result;
      };
    });
    await vp.mouse.move(5, 5);
    await vp.locator('.pb-action button:enabled').click({ timeout: 9000 });
    await vp.getByRole('dialog').getByRole('button', {name:'关闭',exact:true}).last().click();
    await vp.waitForFunction(() => window.__closedCalls.length > 0);
    assert.deepEqual(await vp.evaluate(() => window.__closedCalls), [{connection_instance:'v-inst-1',ids:[2000,4000]}]);

    console.log(`VIRTUAL_AND_GHOST_GATE_METRICS: collapsedRevealDom=${collapsedChildDom}, rapidEscActiveDialogs=${activeDialogCount}, rules5000={dom:${rulesDom},searchMs:${rSearchMs}}, conns2000={dom:${connsDom},searchMs:${cSearchMs}}`);
    await vCtx.close();
  }

} finally {
  await browser.close();
  server.close();
}

assert.deepEqual(consoleIssues, [], `Browser console errors/warnings:\n${consoleIssues.join('\n')}`);
assert.deepEqual(failures, [], `Geometry & overflow gate failures:\n${failures.join('\n')}`);
console.log('GEOMETRY_GATE_PASSED: fixed slots, 4 viewports × dark/light × 20 sub-views × all modals/popovers (including rule-set read/search/binary/truncated) = 0 overflows, 0 height mismatches, 0 console issues');

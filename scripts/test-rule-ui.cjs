// Offline UI regression tests. Run with Node and Playwright, no driver or real profile required.
// node --test scripts/test-rule-ui.cjs   (optional PIDROUTE_BROWSER points to installed Chromium)
const { after, before, test } = require('node:test');
const assert = require('node:assert/strict');
const { pathToFileURL } = require('node:url');
const path = require('node:path');
const { chromium } = require('playwright');

let browser;
before(async () => {
  browser = await chromium.launch({ executablePath: process.env.PIDROUTE_BROWSER || undefined });
});
after(async () => browser?.close());

function fixture() {
  const rules = [
    { id: 'ide', displayName: 'Cursor', action: 'Proxy' },
    { id: 'other', displayName: 'Git & Tools', action: 'Block' },
    { id: 'git', displayName: 'Git & Tools', action: 'Direct' }
  ].map(rule => ({ enabled: true, includeSpawned: true, matchScope: 'ProcessName', ...rule }));
  return {
    isRunning: true, isAdmin: true, settings: {
      activeProfileId: 'dev', language: 'zh', proxies: [{ id: 'p', protocol: 'Http', name: 'Work', host: 'localhost', port: 8080 }],
      profiles: [{ id: 'dev', name: 'Work', rules }]
    },
    ruleTrees: { ide: { activeProcessCount: 2, roots: [{
      processName: 'Cursor.exe', pid: 100, depth: 0, status: 'RootMatch', effectiveAction: 'Proxy',
      children: [
        { processName: 'git.exe', pid: 101, depth: 1, status: 'Overridden', effectiveAction: 'Direct',
          overriddenByRuleName: 'Git & Tools', overriddenByRuleId: 'git' },
        { processName: 'node.exe', executablePath: 'C:\\Tools\\node.exe', pid: 102,
          depth: 1, status: 'Inherited', effectiveAction: 'Proxy' }
      ]
    }] } }, connections: [], logs: []
  };
}

async function openRules(t, state, preview = {}, save = { ok: false, error: 'Disk full' }) {
  const page = await browser.newPage({ offline: true, viewport: { width: 880, height: 560 } });
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  t.after(async () => { await page.close(); assert.deepEqual(errors, []); });
  page.setDefaultTimeout(2400);
  await page.addInitScript(({ state, preview, save }) => {
    let receive;
    state.revision ||= 'r1';
    const checks = state.checkFixtures || [];
    delete state.checkFixtures;
    state.routeCheckCount = checks.length;
    window.writes = [];
    let priorRules = null;
    window.chrome.webview = {
      addEventListener(_, handler) { receive = handler; },
      postMessage(request) {
        const { cmd, reqId } = request;
        if (cmd === 'exemptSubprocess') window.writes.push(request);
        if (cmd === 'elevateAndStart' || cmd === 'toggleEngine') {
          window.writes.push(request);
          const data = cmd === 'toggleEngine' ? { ok: true, state: { ...state, isRunning: request.enable } } : { ok: false };
          const reply = () => receive({ data: { reqId, data: structuredClone(data) } });
          if (cmd === 'elevateAndStart' && state.holdElevation) window.releaseElevation = reply;
          else queueMicrotask(reply);
          return;
        }
        if (cmd === 'getTraffic' || cmd === 'clearTraffic') {
          if (cmd === 'clearTraffic') {
            window.writes.push(request);
            state.usage = [];
          }
          const programs = state.usage ?? [];
          const selection = programs.find(p => p.program === request.focus);
          const last = selection?.rate ?? programs.reduce((sum, p) =>
            ({ sent: sum.sent + p.rate.sent, received: sum.received + p.rate.received }), { sent: 0, received: 0 });
          const history = Array.from({ length: 60 }, (_, i) => i === 59 ? last : { sent: 0, received: 0 });
          const data = { programs, history, focus: selection?.program ?? null, elapsedSeconds: programs.length ? 3602 : 0 };
          const reply = () => receive({ data: { reqId, data: structuredClone(data) } });
          if (window.deferNextRead && cmd === 'getTraffic') {
            window.deferNextRead = false;
            window.releaseRead = reply;
          } else queueMicrotask(reply);
          return;
        }
        if (cmd === 'detectLocalProxies') {
          window.scans = (window.scans || 0) + 1;
          const reply = () => receive({ data: { reqId, data: { proxies: state.listeners || [] } } });
          if (state.holdScan) window.releaseScan = reply;
          else queueMicrotask(reply);
          return;
        }
        if (cmd === 'testUdpProxy') {
          window.udpProbe = request.proxy;
          const data = state.udpFailure ? { ok: false, report: state.udpFailure } : { ok: true };
          queueMicrotask(() => receive({ data: { reqId, data } }));
          return;
        }
        if (cmd === 'testProxy' || cmd === 'testAllProxies') {
          const probes = state.probeResults || [];
          window.testCalls = [...(window.testCalls || []), cmd];
          const all = cmd === 'testAllProxies';
          const report = probes[0];
          state.settings.proxies.forEach((p, i) => {
            if (!all && (p.id !== request.proxy.id || p.port !== request.proxy.port)) return;
            const lastProbe = all ? probes[i] : report;
            p.lastLatencyMs = lastProbe?.rttMs ?? -1;
            p.lastProbe = lastProbe;
          });
          state.revision += 'c';
          const data = structuredClone({ ok: all || report?.ok, report, state });
          const reply = () => receive({ data: { reqId, data } });
          if (state.holdProbe) window.releaseProbe = reply;
          else queueMicrotask(reply);
          return;
        }
        if (cmd === 'upsertProxy') {
          window.writes.push(request);
          if (state.settings.proxies.some(p => p.id === request.proxy.id))
            state.settings.proxies = state.settings.proxies.map(p => p.id === request.proxy.id ? request.proxy : p);
          else state.settings.proxies.push(request.proxy);
          state.settings.defaultProxyId ||= request.proxy.id;
          queueMicrotask(() => receive({ data: { reqId, data: { ok: true, state: structuredClone(state) } } }));
          return;
        }
        if (cmd === 'pickProfile') {
          const file = { name: 'Work', proxyLabels: ['Local <test>'], rules: [
            { name: 'Git <script>', action: 'Proxy', proxySlot: 0, program: 'git.exe',
              includeSpawned: true, enabled: true, networks: '10.0.0.0/8', ports: '443' },
            { name: 'Node', action: 'Proxy', proxySlot: null, program: 'node.exe', enabled: false }
          ] };
          queueMicrotask(() => receive({ data: { reqId, data: { ok: true, token: 'preview', file } } }));
          return;
        }
        if (cmd === 'importProfile' || cmd === 'switchProfile') {
          window.writes.push(request);
          if (cmd === 'importProfile') state.settings.profiles.push({ id: 'prof-new', name: request.name, rules: [] });
          else state.settings.activeProfileId = request.profileId;
          queueMicrotask(() => receive({ data: { reqId, data: { ok: true, state: structuredClone(state) } } }));
          return;
        }
        if (cmd === 'previewRuleImpact') {
          window.lastDraft = structuredClone(request);
          const data = request.revision !== state.revision || request.profileId !== state.settings.activeProfileId || state.forceStale
            ? { ok: false, changed: true, state }
            : request.rules.some(rule => rule.targetPorts === '0')
            ? { ok: false, invalidField: 'targetPorts', invalidValue: '0' }
            : { ok: true, revision: state.revision, impact: state.impact };
          const response = structuredClone(data);
          const reply = () => receive({ data: { reqId, data: response } });
          if (state.holdImpact) window.releaseImpact = reply;
          else queueMicrotask(reply);
          return;
        }
        if (cmd === 'getRouteChecks') {
          const data = structuredClone({ ok: true, revision: state.revision, profileId: state.settings.activeProfileId, rows: checks });
          const reply = () => receive({ data: { reqId, data } });
          if (state.holdChecks) window.releaseChecks = reply;
          else queueMicrotask(reply);
          return;
        }
        if (cmd === 'addRouteCheck' || cmd === 'removeRouteCheck') {
          window.writes.push(request);
          const error = request.revision !== state.revision ? 'Stale' : state.checkError;
          if (!error) {
            if (cmd === 'removeRouteCheck') checks.splice(checks.findIndex(c => c.id === request.id), 1);
            else checks.push({ id: 'added', input: request.input, expected: 'Proxy', actual: 'Proxy',
              expectedProxy: 'Local <work>', actualProxy: 'Local <work>', status: 'Match' });
            state.revision += 'n';
            state.routeCheckCount = checks.length;
          }
          const data = error ? { ok: false, error } : structuredClone({ ok: true, state, rows: checks });
          queueMicrotask(() => receive({ data: { reqId, data } }));
          return;
        }
        if (cmd === 'previewRoute') {
          window.lastPreview = request.request;
          const data = { ok: true, revision: state.revision, canSave: !state.unavailable,
            result: { action: 'Proxy', reason: 'Parent', proxyName: 'Local <work>',
            steps: [{ position: 1, ruleName: 'Cursor', ruleId: 'ide', program: 'Cursor.exe', check: 'Match' }] } };
          queueMicrotask(() => receive({ data: { reqId, data } }));
          return;
        }
        if (cmd === 'downloadUpdate' || cmd === 'installUpdate') {
          window.writes.push(request);
          const changed = request.version !== state.latestUpdate.latestVersion ||
            request.sha256 !== state.latestUpdate.expectedSha256;
          if (!changed) state.latestUpdate.isPrepared = true;
          const data = { ok: !changed && cmd === 'downloadUpdate', changed,
            canceled: !changed && cmd === 'installUpdate', update: state.latestUpdate };
          queueMicrotask(() => receive({ data: { reqId, data: structuredClone(data) } }));
          return;
        }
        if (cmd === 'checkUpdate') {
          queueMicrotask(() => receive({ data: { reqId, data: structuredClone({ update: state.latestUpdate, state }) } }));
          return;
        }
        if (cmd === 'getNetworkProfiles') {
          const data = { ok: true, revision: state.revision, options: state.localOptions, networks: state.localNetworks };
          queueMicrotask(() => receive({ data: { reqId, data: structuredClone(data) } }));
          return;
        }
        if (cmd === 'saveNetworkProfiles') {
          window.writes.push(request);
          const data = state.forceStale ? { ok: false, changed: true, state } : { ok: true, state };
          queueMicrotask(() => receive({ data: { reqId, data: structuredClone(data) } }));
          return;
        }
        if (cmd === 'reviewRules') {
          const findings = state.findings || (state.settings.profiles[0].rules[0].id === 'ide'
            ? [{ index: 2, ruleId: 'git', earlierIndex: 0, reason: 'Shadowed' }] : []);
          const data = { ok: true, activeProfileId: state.settings.activeProfileId, revision: state.revision, findings };
          queueMicrotask(() => receive({ data: { reqId, data: structuredClone(data) } }));
          return;
        }
        if (cmd === 'pickExe' && state.appFixture) {
          const reply = () => receive({ data: { reqId, data: { ...state.appFixture, picked: true } } });
          if (state.holdPicker) window.releasePicker = reply;
          else queueMicrotask(reply);
          return;
        }
        if (cmd === 'discoverApps' && state.appFixture) {
          queueMicrotask(() => receive({ data: { reqId, data: { apps: [state.appFixture] } } }));
          return;
        }
        if (cmd === 'saveRules' || cmd === 'undoRules') {
          window.writes.push(structuredClone(request));
          const respond = result => {
            const data = structuredClone({ state, ...result });
            const reply = () => receive({ data: { reqId, data } });
            if (state.holdRuleWrite) window.releaseRuleWrite = reply;
            else queueMicrotask(reply);
          };
          if (request.revision !== state.revision || request.profileId !== state.settings.activeProfileId ||
              state.forceStale || (cmd === 'undoRules' && !priorRules)) {
            state.revision += 'x';
            state.ruleChange = null;
            respond({ ok: false, changed: true });
            return;
          }
          const profile = state.settings.profiles.find(p => p.id === request.profileId);
          const rules = cmd === 'undoRules' ? priorRules : request.rules;
          for (const rule of rules) {
            let field = rule.targetPorts === '0' ? 'targetPorts'
              : rule.targetNetworks === '192.0.2.25-192.0.2.10' ? 'targetNetworks'
              : rule.launcher === '*.exe' ? 'launcher' : '';
            if (rule.targetDomains && (rule.targetDomains.includes('://') || (rule.transport || 'Tcp') !== 'Tcp'))
              field = (rule.transport || 'Tcp') === 'Tcp' ? 'targetDomains' : 'domainTransport';
            if (field) {
              respond({ ok: false, invalidField: field, invalidValue: rule[field] || rule.targetDomains, state: undefined });
              return;
            }
          }
          if (state.failCommand === cmd) {
            state.failCommand = null;
            respond({ ok: false, error: 'Disk full' });
            return;
          }
          priorRules = cmd === 'undoRules' ? null : structuredClone(profile.rules);
          profile.rules = structuredClone(rules);
          state.ruleChange = priorRules ? (state.impactCounts || { total: 0, regressions: 0, fixes: 0 }) : null;
          state.revision += 'n';
          respond({ ok: true });
          return;
        }
        if (cmd === 'saveSettings') {
          window.writes.push(structuredClone(request));
          const stale = !!request.expectedRevision && (state.forceStale || request.expectedRevision !== state.revision);
          state.revision += stale ? 'x' : 'n';
          if (!stale) state.settings = structuredClone(request.settings);
          state.ruleChange = null;
          priorRules = null;
          queueMicrotask(() => receive({ data: { reqId, data: { ok: !stale, changed: stale, state: structuredClone(state) } } }));
          return;
        }
        const data = cmd === 'previewChildDirect' ? { ok: true, preview, limitedPreview: state.scoped && request.launcher
          ? { ...preview, launcher: request.launcher, includeSpawned: false } : null }
          : cmd === 'exemptSubprocess' ? save : state;
        queueMicrotask(() => receive({ data: { reqId, data: structuredClone(data) } }));
      }
    };
  }, { state, preview, save });
  await page.goto(pathToFileURL(path.resolve(__dirname, '../src/PidRoute/UI/index.html')).href);
  if (state.fresh) await page.locator('#firstProxy').waitFor();
  else await page.locator('#rule-exp-ide').click();
  return page;
}

test('shows action and source, then opens the winning rule even with duplicate names', async t => {
  const page = await openRules(t, fixture());
  const row = page.locator('.pt-row').filter({ hasText: 'git.exe' });
  assert.match(await row.innerText(), /直连/);
  assert.doesNotMatch(await row.innerText(), /豁免|无网络活动|Direct/);
  await page.locator('#ruleSearchInput').fill('git.exe');
  await row.getByRole('button', { name: /Git & Tools/ }).click();
  assert.equal(await page.locator('#rule-block-git.expanded').count(), 1);
  assert.equal(await page.locator('#rule-block-other.expanded').count(), 0);
});

test('direct rule requires explicit approval, cancellation and save failure never claim success', async t => {
  const preview = { profileId: 'dev', target: 'C:\\Tools\\node.exe', scope: 'ExactPath', includeSpawned: true };
  const page = await openRules(t, fixture(), preview);
  const change = page.getByRole('button', { name: /改为直连/ });
  await change.click();
  const dialog = page.getByRole('dialog');
  const copy = await dialog.innerText();
  assert.match(copy, /C:\\Tools\\node.exe/);
  assert.match(copy, /其他应用/);
  assert.match(copy, /子进程/);
  await page.keyboard.press('Escape');
  await dialog.waitFor({ state: 'hidden' });
  assert.equal(await page.evaluate(() => window.writes.length), 0);
  await change.click();
  await dialog.getByRole('button', { name: /直连/ }).click();
  await page.getByText(/Disk full/).waitFor();
  assert.deepEqual(await page.evaluate(() => window.writes.map(x => x.preview)), [preview]);
  assert.equal(await page.locator('#toastStack .success').count(), 0);
});

test('English preview distinguishes missing path and an existing rule with child routing off', async t => {
  const state = fixture();
  state.settings.language = 'en';
  state.ruleTrees.ide.roots[0].children[1].executablePath = '';
  const preview = { profileId: 'dev', scope: 'ProcessName', target: 'node.exe',
    existingRuleId: 'node', existingRuleName: 'Old Node', existingAction: 'Block', includeSpawned: false };
  const page = await openRules(t, state, preview);
  await page.getByRole('button', { name: /use direct|go direct/i }).click();
  const copy = await page.getByRole('dialog').innerText();
  assert.match(copy, /Old Node/);
  assert.match(copy, /same name|named node.exe/i);
  assert.match(copy, /only this program|does not apply to child|will not apply to child|children are not included/i);
});


test('preview is explicit when paused, disabled, or missing a proxy', async t => {
  const state = fixture();
  state.isRunning = false;
  state.settings.proxies = [];
  const page = await openRules(t, state);
  let text = await page.locator('#rule-drawer-ide').innerText();
  assert.match(text, /分流已暂停/);
  assert.match(text, /未设置可用节点/);
  assert.match(text, /阻止/);
  state.settings.profiles[0].rules[0].enabled = false;
  const root = state.ruleTrees.ide.roots[0];
  root.effectiveAction = root.children[1].effectiveAction = 'Direct';
  await page.evaluate(s => applyFullState(s), state);
  text = await page.locator('#rule-drawer-ide').innerText();
  assert.match(text, /本条规则已关闭/);
  assert.doesNotMatch(text, /跟随 Cursor|改为直连/);
});

test('editor explains each scope, disables irrelevant options and warns about missing proxies', async t => {
  const state = fixture();
  state.settings.proxies = [];
  const page = await openRules(t, state);
  await page.getByText('自定义规则', { exact: true }).click();
  const modal = page.locator('#ruleModal');
  await modal.getByRole('button', { name: '指定程序' }).click();
  assert.ok(await modal.locator('#rmExe').isVisible());
  await modal.getByRole('button', { name: '整个文件夹' }).click();
  assert.ok(await modal.locator('#rmDir').isVisible());
  assert.ok(await modal.locator('#rmExe').isHidden());
  await modal.getByRole('button', { name: '按名称' }).click();
  assert.ok(await modal.locator('#rmProc').isVisible());
  assert.match(await modal.innerText(), /添加节点前.*阻止/);
  await modal.locator('#rmAction').selectOption('Direct');
  assert.ok(await modal.locator('#rmProxyId').isDisabled());
  assert.match(await modal.innerText(), /不使用 PidRoute 的代理/);
  await modal.locator('#rmAction').selectOption('Block');
  assert.ok(await modal.locator('#rmProxyId').isDisabled());
  assert.match(await modal.innerText(), /不影响 UDP/);
});

test('only one confirmed change is sent, and Escape never repeats a previous confirmation', async t => {
  const preview = { profileId: 'dev', scope: 'ExactPath', target: 'C:\\Tools\\node.exe', includeSpawned: true };
  const page = await openRules(t, fixture(), preview, { ok: true, ruleName: 'Node' });
  const change = page.locator('.pt-exempt-btn');
  await change.click();
  await page.locator('#directApply').click();
  await page.locator('#toastStack .success').waitFor();
  await change.click();
  await page.getByRole('dialog').waitFor();
  await page.keyboard.press('Escape');
  await page.getByRole('dialog').waitFor({ state: 'hidden' });
  assert.equal(await page.evaluate(() => window.writes.length), 1);
});

test('long names and a blocked connection remain readable at laptop width', async t => {
  const state = fixture();
  const item = state.ruleTrees.ide.roots[0].children[0];
  item.overriddenByRuleName = 'Very long <name> & '.repeat(12);
  item.effectiveAction = 'Block';
  state.connections = [{
    time: '12:01:02', processName: item.processName, action: 'Block', status: 'Blocked',
    host: 'development.example.test', ipVersion: 'IPv6', destinationPort: 443, sent: 0, received: 0
  }];
  const page = await openRules(t, state);
  assert.match(await page.locator('.pt-row').filter({ hasText: 'git.exe' }).innerText(), /阻止/);
  assert.equal(await page.locator('.pt-source name').count(), 0);
  for (const width of [880, 1140]) {
    await page.setViewportSize({ width, height: 650 });
    await page.locator('#nav-rules').click();
    assert.ok(await page.locator('#rulesContainer').evaluate(el => el.scrollWidth <= el.clientWidth + 1));
    await page.locator('#nav-live').click();
    assert.match(await page.locator('#connTableBody').innerText(), /已阻止/);
    assert.ok(await page.locator('.table-scroll').evaluate(el => el.scrollWidth <= el.clientWidth + 1));
  }
});

test('edit a copy above the original, retain invalid drafts and reorder by absolute position', async t => {
  const state = fixture();
  state.settings.profiles[0].rules[0].processName = 'cursor.exe';
  const page = await openRules(t, state);
  await page.locator('#rule-block-ide .rule-more').click();
  await page.getByText('复制并编辑').click();
  await page.locator('#rmName').fill('Internal Git');
  await page.locator('#rmAction').selectOption('Direct');
  await page.locator('#rmTargets summary').click();
  await page.locator('#rmNetworks').fill('10.0.0.0/8, !10.2.0.0/16');
  await page.locator('#rmPorts').fill('0');
  await page.locator('#rmSave').click();
  await page.getByText(/端口范围是/).waitFor();
  assert.equal(await page.locator('#rmName').inputValue(), 'Internal Git');
  assert.equal(await page.locator('.rule-block').count(), 3);
  await page.locator('#rmPorts').fill('443, 8000-8080');
  await page.locator('#rmSave').click();
  await page.locator('#ruleModal').waitFor({ state: 'hidden' });
  const updated = await page.evaluate(() => getActiveProfile().rules);
  assert.equal(updated.length, 4);
  assert.notEqual(updated[0].id, updated[1].id);
  assert.equal(updated[0].targetPorts, '443, 8000-8080');
  assert.equal(updated[1].action, 'Proxy');
  await page.locator('#ruleSearchInput').fill('8000');
  const copy = page.locator('.rule-block');
  assert.equal(await copy.count(), 1);
  await copy.locator('.rule-more').click();
  await page.getByText('移到最后').click();
  assert.equal(await copy.locator('.rule-position').innerText(), '#4');
  assert.equal(await page.evaluate(() => getActiveProfile().rules[0].id), 'ide');
});

test('a conditional process cannot promise a single route or a blanket direct override', async t => {
  const state = fixture();
  const child = state.ruleTrees.ide.roots[0].children[1];
  child.status = child.effectiveAction = 'Conditional';
  const page = await openRules(t, state);
  const row = page.locator('.pt-row').filter({ hasText: 'node.exe' });
  assert.match(await row.innerText(), /按目标决定/);
  assert.doesNotMatch(await row.innerText(), /改为直连|跟随 Cursor/);
  await row.getByRole('button', { name: /查看连接记录/ }).click();
  assert.ok(await page.locator('#tab-live').isVisible());
});

test('inspect a process tree with parents and open a narrow unsaved rule draft', async t => {
  const page = await openRules(t, fixture());
  await page.getByRole('button', { name: 'node.exe', exact: true }).click();
  const dialog = page.locator('#routeDialog');
  await dialog.locator('#routeAddress').fill('203.0.113.6');
  await dialog.getByRole('button', { name: '查看结果' }).click();
  assert.match(await dialog.locator('#routeResult').innerText(), /Local <work>/);
  assert.equal(await dialog.locator('work').count(), 0);
  assert.deepEqual(await page.evaluate(() => window.lastPreview), {
    program: 'C:\\Tools\\node.exe', parents: ['Cursor.exe'], address: '203.0.113.6', port: 443, isUdp: false
  });
  await dialog.locator('#routeAdd').click();
  assert.equal(await page.locator('#rmExe').inputValue(), 'C:\\Tools\\node.exe');
  assert.equal(await page.locator('#rmPorts').inputValue(), '443');
  assert.equal(await page.locator('#rmNetworks').inputValue(), '203.0.113.6');
  assert.equal(await page.locator('#rmSpawnSwitch').getAttribute('aria-checked'), 'false');
  assert.equal(await page.evaluate(() => window.writes.length), 0);
});

test('freeze, search, compare recorded and current route, invalidate an edited result', async t => {
  const state = fixture();
  state.connections = [
    { id: 1, processName: 'git.exe', matchedRule: 'Old Git', time: '12:00:01', action: 'Block', status: 'Blocked',
      host: 'example.test', destinationPort: 443, destinationIp: '192.0.2.9', ipVersion: 'IPv4' },
    { id: 2, processName: 'node.exe', action: 'Proxy', host: 'external.test', destinationPort: 22 }
  ];
  const page = await openRules(t, state);
  await page.locator('#nav-live').click();
  await page.locator('#freezeActivity').click();
  await page.evaluate(() => { appState.connections = []; renderConnections(); });
  await page.locator('#activitySearch').fill('old git');
  assert.equal(await page.locator('#activityTotal').textContent(), '1 / 2');
  await page.locator('.destination').click();
  assert.match(await page.locator('#routeContext').innerText(), /阻止.*Old Git/);
  assert.equal(await page.locator('#routeAddress').inputValue(), '192.0.2.9');
  assert.match(await page.locator('#routeResult').innerText(), /代理/);
  await page.locator('#routePort').fill('123');
  assert.equal(await page.locator('#routeResult').textContent(), '');
  await page.keyboard.press('Escape');
  await page.locator('#freezeActivity').click();
  assert.equal(await page.locator('#activityTotal').textContent(), '0 / 0');
});

test('duplicate and rename preserve independent rule IDs and original conditions', async t => {
  const state = fixture();
  state.settings.profiles[0].rules[0].targetPorts = '22';
  const page = await openRules(t, state);
  await page.locator('#manageProfiles').click();
  await page.getByText('复制并切换').click();
  await page.locator('#dlgInput').fill('On the road');
  await page.locator('#dlgOkBtn').click();
  const result = await page.evaluate(() => appState.settings);
  const [original, copy] = result.profiles;
  assert.equal(copy.name, 'On the road');
  assert.equal(result.activeProfileId, copy.id);
  assert.equal(original.rules[0].id, 'ide');
  assert.notEqual(copy.rules[0].id, 'ide');
  assert.equal(copy.rules[0].targetPorts, '22');
  await page.locator('#manageProfiles').click();
  await page.getByText('重命名').click();
  await page.locator('#dlgInput').fill('Work');
  await page.locator('#dlgOkBtn').click();
  await page.getByText(/不重复/).waitFor();
  assert.equal(await page.evaluate(() => window.writes.length), 1);
});

test('import displays untrusted labels as text, requires local proxy mapping and does not auto-activate', async t => {
  const page = await openRules(t, fixture());
  await page.locator('#manageProfiles').click();
  await page.getByRole('button', { name: '导入方案', exact: true }).click();
  const dialog = page.locator('#importDialog');
  await dialog.waitFor();
  assert.equal(await dialog.locator('script, test').count(), 0);
  assert.match(await dialog.innerText(), /Git <script>.*代理/);
  assert.equal(await dialog.locator('#importName').inputValue(), 'Work (2)');
  await dialog.locator('#commitImport').click();
  assert.equal(await page.evaluate(() => window.writes.length), 0);
  await dialog.locator('#map-default').selectOption('p');
  await dialog.locator('#map-0').selectOption('p');
  await dialog.locator('#commitImport').click();
  await dialog.waitFor({ state: 'hidden' });
  const request = await page.evaluate(() => window.writes[0]);
  assert.equal(request.token, 'preview');
  assert.deepEqual(request.bindings, ['p']);
  assert.equal(request.defaultProxyId, 'p');
  assert.equal(await page.evaluate(() => getActiveProfile().id), 'dev');
  await page.locator('#profileTrigger').click();
  await page.locator('.popover-item').filter({ hasText: 'Work (2)' }).click();
  assert.equal(await page.evaluate(() => getActiveProfile().id), 'prof-new');
});

test('failover is opt-in, excludes self and never silently saves an invalid port', async t => {
  const state = fixture();
  state.settings.language = 'en';
  state.settings.proxies.push({ id: 'b', protocol: 'Socks5', host: '127.0.0.1', port: 1080, name: 'Standby <dev>' });
  state.connections.push({ id: 3, processName: 'node.exe', host: 'example.test', destinationPort: 443,
    proxyName: 'Standby <dev>', action: 'Proxy', failedPrimary: 'Work', status: 'Connected' });
  const page = await openRules(t, state);
  await page.locator('#nav-proxies').click();
  await page.evaluate(() => openProxyModal('p'));
  assert.equal(await page.locator('#pxBackup').inputValue(), '');
  assert.equal(await page.locator('#pxBackup option[value="p"]').count(), 0);
  await page.locator('#pxBackup').selectOption('b');
  await page.locator('#pxPort').fill('0');
  await page.locator('#proxyModal .btn-primary').click();
  assert.equal(await page.evaluate(() => window.writes.length), 0);
  await page.locator('#pxPort').fill('8080');
  await page.locator('#proxyModal .btn-primary').click();
  assert.equal(await page.evaluate(() => window.writes[0].proxy.backupProxyId), 'b');
  assert.match(await page.locator('.proxy-card').first().innerText(), /Backup proxy · Standby <dev>/);
  assert.equal(await page.locator('dev').count(), 0);
  await page.locator('#nav-live').click();
  await page.locator('#activitySearch').fill('Work');
  assert.match(await page.locator('#connTableBody').innerText(), /Standby <dev>.*\s.*Work/);
});

test('UDP must be opted into and a proxy rule requires a SOCKS5 selection', async t => {
  const state = fixture();
  state.settings.proxies.push({ id: 's', name: 'Relay', protocol: 'Socks5', host: 'localhost', port: 1080 });
  state.settings.profiles[0].rules[0].processName = 'Cursor.exe';
  const page = await openRules(t, state);
  await page.evaluate(() => openRuleModal(0));
  const transport = page.locator('#rmTransport');
  assert.equal(await transport.inputValue(), 'Tcp');
  await transport.selectOption('Both');
  await page.locator('#rmSave').click();
  assert.match(await page.locator('#rmActionHint').innerText(), /SOCKS5/);
  assert.equal(await page.evaluate(() => window.writes.length), 0);
  await page.locator('#rmProxyId').selectOption('s');
  assert.match(await page.locator('#rmActionHint').innerText(), /UDP ASSOCIATE/);
  await page.locator('#rmSave').click();
  await page.locator('#ruleModal').waitFor({ state: 'hidden' });
  const first = await page.evaluate(() => window.writes[0].rules[0]);
  assert.equal(first.transport, 'Both');
  assert.equal(first.proxyId, 's');
  assert.match(await page.locator('#rule-block-ide').innerText(), /TCP \+ UDP/);
  await page.evaluate(() => openRuleModal(0, true));
  assert.equal(await transport.inputValue(), 'Both');
});

test('UDP activity reopens the same protocol in preview and in a narrow rule draft', async t => {
  const state = fixture();
  state.connections = ['UDP','TCP'].map((transport, id) => ({
    id: id + 1, transport, processName: 'Cursor.exe', destinationIp: '203.0.113.4',
    destinationPort: 443, host: '203.0.113.4', status: 'Blocked', action: 'Block', time: '11:00:00'
  }));
  state.udpError = 'capture failed';
  const page = await openRules(t, state);
  assert.match(await page.locator('#udpNotice').innerText(), /UDP/);
  await page.evaluate(() => switchTab('live'));
  await page.locator('#liveFilterSeg').getByText('UDP').click();
  assert.equal(await page.locator('[data-connection]').count(), 1);
  await page.locator('[data-connection="1"]').click();
  assert.equal(await page.locator('#routeTransport').inputValue(), 'Udp');
  await page.locator('#routeAdd').waitFor();
  assert.equal(await page.evaluate(() => window.lastPreview.isUdp), true);
  await page.locator('#routeAdd').click();
  assert.equal(await page.locator('#rmTransport').inputValue(), 'Udp');
  assert.equal(await page.locator('#rmPorts').inputValue(), '443');
  assert.equal(await page.locator('#rmNetworks').inputValue(), '203.0.113.4');
});

test('UDP support is a separate negotiation-only test and edits invalidate its result', async t => {
  const page = await openRules(t, fixture());
  await page.evaluate(() => openProxyModal('p'));
  assert.equal(await page.locator('#pxTestUdp').isVisible(), false);
  await page.locator('[data-proto="Socks5"]').click();
  await page.locator('#pxTestUdp').click();
  assert.match(await page.locator('#pxModalTestMsg').innerText(), /未发送 UDP 数据/);
  assert.equal(await page.evaluate(() => window.udpProbe.protocol), 'Socks5');
  await page.locator('#pxPort').fill('8123');
  assert.equal(await page.locator('#pxModalTestMsg').innerText(), '');
  assert.equal(await page.evaluate(() => window.writes.length), 0);
});

test('editing a saved endpoint asks before using any stored credential', async t => {
  const state = fixture();
  Object.assign(state.settings.proxies[0], { protocol: 'Socks5', username: 'demo', hasPassword: true });
  const page = await openRules(t, state);
  await page.evaluate(() => openProxyModal('p'));
  await page.locator('#pxHost').fill('changed.example');
  await page.locator('#pxTestUdp').click();
  assert.match(await page.locator('#pxKeepMessage').innerText(), /重填密码/);
  assert.equal(await page.evaluate(() => window.udpProbe), undefined);
  await page.locator('#pxClearPassCheck').check();
  assert.ok(await page.locator('#pxPass').isDisabled());
  await page.locator('#pxTestUdp').click();
  assert.equal(await page.evaluate(() => window.udpProbe.host), 'changed.example');
});

test('encrypted proxies expose TLS-only backups, names and an explicit TCP limit', async t => {
  const state = fixture();
  state.settings.proxies.push(
    { id: 'b', protocol: 'Socks5', host: 'localhost', port: 1080, name: 'Local' },
    { id: 'e', protocol: 'Socks5Tls', host: 'relay.example', port: 1081, name: 'Secure' });
  state.settings.profiles[0].defaultProxyId = 'p';
  const page = await openRules(t, state);
  await page.evaluate(() => { switchTab('proxies'); openProxyModal('p'); });
  await page.locator('#pxBackup').selectOption('b');
  await page.locator('[data-proto="Https"]').click();
  assert.match(await page.locator('#pxProtoHint').innerText(), /证书.*TCP/);
  assert.equal(await page.locator('#pxBackup').inputValue(), '');
  assert.equal(await page.locator('#pxBackup option[value="b"]').count(), 0);
  await page.locator('#pxBackup').selectOption('e');
  await page.locator('[data-proto="Socks5Tls"]').click();
  assert.equal(await page.locator('#pxBackup').inputValue(), 'e');
  assert.equal(await page.locator('#pxTestUdp').isVisible(), false);
  assert.equal(await page.locator('[data-proto="Socks5Tls"]').getAttribute('aria-pressed'), 'true');
  await page.locator('#proxyModal .btn-primary').click();
  assert.equal(await page.evaluate(() => window.writes[0].proxy.protocol), 'Socks5Tls');
  assert.match(await page.locator('#proxiesContainer').innerText(), /SOCKS5 \+ TLS/);
  await page.evaluate(() => openProxyModal('p'));
  assert.equal(await page.locator('#pxBackup').inputValue(), 'e');
});

test('direct from the process tree defaults to the observed launcher with an explicit all-app alternative', async t => {
  const state = fixture();
  state.scoped = true;
  const root = state.ruleTrees.ide.roots[0];
  root.executablePath = 'C:\\Tools\\Cursor.exe';
  const plan = { profileId: 'dev', target: 'C:\\Tools\\node.exe', scope: 'ExactPath', includeSpawned: true };
  const page = await openRules(t, state, plan, { ok: true });
  await page.locator('.pt-exempt-btn').click();
  assert.equal(await page.locator('#directMode').inputValue(), 'limited');
  assert.equal(await page.locator('#directLauncher').innerText(), root.executablePath);
  assert.match(await page.locator('#directScope').innerText(), /其他来源/);
  await page.locator('#directMode').selectOption('all');
  assert.match(await page.locator('#directScope').innerText(), /其他应用/);
  await page.locator('#directMode').selectOption('limited');
  await page.locator('#directApply').click();
  await page.locator('#toastStack .success').waitFor();
  const [write] = await page.evaluate(() => window.writes);
  assert.equal(write.launcher, root.executablePath);
  assert.equal(write.preview.launcher, root.executablePath);
  assert.equal(write.preview.includeSpawned, false);
});

test('launcher conditions keep the observed root chain, reject wildcards and survive editing', async t => {
  const state = fixture();
  state.settings.profiles[0].rules[0].processName = 'Cursor.exe';
  state.settings.profiles[0].rules[0].launcher = 'Code.exe';
  state.ruleTrees.ide.roots[0].launcherParents = ['cmd.exe', 'C:\\IDE\\Code.exe'];
  const page = await openRules(t, state);
  await page.getByRole('button', { name: 'node.exe', exact: true }).click();
  assert.equal(await page.locator('#routeParents').inputValue(), 'Cursor.exe\ncmd.exe\nC:\\IDE\\Code.exe');
  await page.keyboard.press('Escape');
  await page.evaluate(() => openRuleModal(0));
  assert.equal(await page.locator('#rmLauncher').inputValue(), 'Code.exe');
  await page.locator('#rmLauncher').fill('*.exe');
  await page.locator('#rmSave').click();
  await page.locator('#rmLauncher[aria-invalid=true]').waitFor();
  assert.match(await page.locator('#ruleSaveError').innerText(), /通配符/);
  await page.locator('#rmLauncher').fill('cmd.exe');
  await page.locator('#rmSave').click();
  await page.locator('#ruleModal').waitFor({ state: 'hidden' });
  assert.equal(await page.evaluate(() => window.writes.at(-1).rules[0].launcher), 'cmd.exe');
});

test('domain drafts survive invalid input and UDP conflicts, save, search and copy', async t => {
  const state = fixture();
  state.settings.profiles[0].rules[1].processName = 'git.exe';
  const page = await openRules(t, state);
  await page.evaluate(() => openRuleModal(1));
  await page.locator('#rmTargets summary').click();
  const field = page.locator('#rmDomains');
  await field.fill('https://api.example.com');
  await page.locator('#rmSave').click();
  await page.locator('#rmDomains[aria-invalid=true]').waitFor();
  assert.match(await page.locator('#ruleSaveError').innerText(), /端口/);
  const pattern = '*.example.com, !office.example.com';
  await field.fill(pattern);
  await page.locator('#rmTransport').selectOption('Both');
  assert.match(await page.locator('#rmDomainHint').innerText(), /只适用于 TCP/);
  await page.locator('#rmSave').click();
  await page.locator('#rmDomains[aria-invalid=true]').waitFor();
  assert.equal(await field.inputValue(), pattern);
  await page.locator('#rmTransport').selectOption('Tcp');
  await page.locator('#rmSave').click();
  await page.locator('#ruleModal').waitFor({ state: 'hidden' });
  await page.locator('#ruleSearchInput').fill('office.example');
  assert.equal(await page.locator('#rule-block-other').count(), 1);
  assert.equal(await page.locator('#rule-block-ide').count(), 0);
  await page.evaluate(() => openRuleModal(1, true));
  assert.equal(await field.inputValue(), pattern);
  assert.equal(await field.isVisible(), true);
});

test('activity reuses only observed TCP names, never DNS hints or hidden UDP fields', async t => {
  const state = fixture();
  state.connections = [null, 'api.example.com'].map((observedHost, index) => ({
    id: index + 1, observedHost, transport: 'TCP', host: 'cache.example.net', processName: 'Cursor.exe',
    destinationIp: '203.0.113.4', destinationPort: 443, status: 'Blocked', action: 'Block', time: '11:00:00'
  }));
  const page = await openRules(t, state);
  await page.evaluate(() => switchTab('live'));
  await page.locator('[data-connection="1"]').click();
  await page.locator('#routeAdd').waitFor();
  assert.equal(await page.evaluate(() => window.lastPreview.host), undefined);
  await page.keyboard.press('Escape');
  await page.locator('[data-connection="2"]').click();
  await page.locator('#routeAdd').waitFor();
  assert.equal(await page.evaluate(() => window.lastPreview.host), 'api.example.com');
  await page.locator('#routeTransport').selectOption('Udp');
  assert.equal(await page.locator('#routeHost').isVisible(), false);
  assert.equal(await page.evaluate(() => previewInput().host), undefined);
  await page.locator('#routeTransport').selectOption('Tcp');
  await page.evaluate(() => runRoutePreview());
  await page.locator('#routeAdd').click();
  assert.equal(await page.locator('#rmDomains').inputValue(), 'api.example.com');
  assert.equal(await page.locator('#rmNetworks').inputValue(), '203.0.113.4');
});

test('disabling observation explains why hostname rules are unavailable in the editor and preview', async t => {
  const state = fixture();
  state.settings.sniffTlsSni = false;
  state.settings.profiles[0].rules[0].targetDomains = 'example.com';
  const page = await openRules(t, state);
  await page.evaluate(() => openRuleModal(0));
  assert.match(await page.locator('#rmDomainHint').innerText(), /已关闭/);
  await page.evaluate(() => { closeModal('ruleModal'); openRoutePreview(['app.exe']); });
  assert.equal(await page.locator('#routeHost').isDisabled(), true);
  assert.match(await page.locator('#routeHint').innerText(), /已关闭/);
});

test('review explains a conflict, confirms a move by actual position and undoes it without changing rules', async t => {
  const state = fixture();
  state.revision = 'r1';
  const before = state.settings.profiles[0].rules;
  before[2].targetDomains = 'corp.example.com';
  const page = await openRules(t, state);
  await page.locator('#ruleSearchInput').fill('corp.example');
  await page.locator('#reviewBtn').click();
  const dialog = page.locator('#reviewDialog');
  assert.match(await dialog.innerText(), /#3.*Git & Tools.*直连/);
  assert.match(await dialog.innerText(), /#1.*Cursor.*代理/);
  await dialog.getByRole('button', { name: '移到 #1 前面' }).click();
  assert.match(await dialog.innerText(), /UDP.*重置/);
  await dialog.getByRole('button', { name: '取消' }).click();
  assert.deepEqual(await page.evaluate(() => window.writes), []);
  await dialog.getByRole('button', { name: '移到 #1 前面' }).click();
  await dialog.getByRole('button', { name: '确认移动' }).click();
  await page.locator('#reviewUndo').waitFor();
  assert.match(await page.locator('#reviewStatus').innerText(), /没有发现/);
  let writes = await page.evaluate(() => window.writes);
  assert.equal(writes[0].revision, 'r1');
  assert.deepEqual(writes[0].rules, [before[2], before[0], before[1]]);
  await page.locator('#reviewUndo').click();
  await page.locator('.review-item').waitFor();
  writes = await page.evaluate(() => window.writes);
  assert.equal(writes[1].revision, 'r1n');
  assert.equal(writes[1].cmd, 'undoRules');
  assert.equal(writes[1].rules, undefined);
  assert.deepEqual(await page.evaluate(() => getActiveProfile().rules), before);
  assert.equal(await page.locator('#reviewUndo').isVisible(), false);
});

test('a stale profile cannot accept a proposed move or claim it succeeded', async t => {
  const state = fixture();
  state.revision = 'r1';
  state.forceStale = true;
  const page = await openRules(t, state);
  await page.locator('#reviewBtn').click();
  await page.getByRole('button', { name: '移到 #1 前面' }).click();
  await page.getByRole('button', { name: '确认移动' }).click();
  await page.getByRole('button', { name: '重新排查' }).waitFor();
  assert.equal(await page.locator('#reviewUndo').isVisible(), false);
  assert.equal(await page.evaluate(() => getActiveProfile().rules[0].id), 'ide');
  assert.match(await page.locator('#reviewStatus').innerText(), /方案已变化/);
});

test('review renders untrusted names and links to the exact rule or hostname setting', async t => {
  const state = fixture();
  state.revision = 'r1';
  state.settings.language = 'en';
  state.settings.profiles[0].rules[2].displayName = 'Tool <script>bad()</script>';
  state.findings = [{ index: 2, ruleId: 'git', reason: 'NoObservation' }];
  const page = await openRules(t, state);
  await page.locator('#reviewBtn').click();
  const dialog = page.locator('#reviewDialog');
  assert.match(await dialog.innerText(), /<script>bad/);
  assert.equal(await dialog.locator('script').count(), 0);
  await dialog.getByRole('button', { name: 'Edit rule' }).click();
  assert.equal(await page.locator('#rmName').inputValue(), 'Tool <script>bad()</script>');
  await page.evaluate(() => closeModal('ruleModal'));
  await page.locator('#reviewBtn').click();
  await dialog.getByRole('button', { name: 'Settings' }).click();
  await page.locator('#tab-settings').waitFor();
  assert.equal(await dialog.isVisible(), false);
  assert.deepEqual(await page.evaluate(() => window.writes), []);
});

function networkFixture() {
  const state = fixture();
  state.revision = 'r1';
  state.settings.profiles.push({ id: 'home', name: 'Home', rules: [] });
  state.localOptions = { enabled: false, bindings: [] };
  state.localNetworks = [{ id: 'wi', name: 'Wi-Fi <script>hi</script>' }, { id: 'vpn', name: 'VPN' }];
  return state;
}

test('network profiles show the target, flag conflicting networks and submit only the chosen local ID and label', async t => {
  const page = await openRules(t, networkFixture());
  await page.evaluate(() => switchTab('settings'));
  await page.locator('#networkManage').click();
  const rows = page.locator('.network-item');
  assert.equal(await rows.count(), 2);
  assert.match(await rows.first().innerText(), /<script>/);
  assert.equal(await rows.first().locator('script').count(), 0);
  assert.equal(await page.locator('#networkEnabled').isChecked(), false);
  await page.locator('#networkEnabled').check();
  assert.equal(await page.locator('#networkSave').isDisabled(), true);
  await rows.first().locator('select').selectOption('home');
  await rows.first().locator('input').fill('  本机备注  ');
  assert.match(await page.locator('#networkPreview').innerText(), /Home/);
  assert.equal(await page.locator('#networkSave').innerText(), '保存并切换');
  await rows.last().locator('select').selectOption('dev');
  assert.match(await page.locator('#networkPreview').innerText(), /不同方案/);
  assert.equal(await page.locator('#networkSave').innerText(), '保存');
  await rows.last().locator('select').selectOption('');
  await page.locator('#networkSave').click();
  await page.locator('#networkDialog').waitFor({ state: 'hidden' });
  const [write] = await page.evaluate(() => window.writes);
  assert.equal(write.revision, 'r1');
  assert.deepEqual(write.options, { enabled: true, bindings: [{ networkId: 'wi', profileId: 'home', label: '本机备注' }] });
  assert.equal(JSON.stringify(write).includes('Wi-Fi'), false);
  assert.equal(await rows.count(), 0);
});

test('network settings allow pausing and removing an offline binding even if Windows network reads fail', async t => {
  const state = networkFixture();
  state.localNetworks = null;
  state.localOptions = { enabled: true, bindings: [{ networkId: 'wi', profileId: 'dev', label: 'Office' }] };
  const page = await openRules(t, state);
  await page.evaluate(() => networkEditor.open());
  assert.match(await page.locator('#networkRows').innerText(), /Office/);
  assert.equal(await page.locator('#networkSave').isDisabled(), true);
  await page.locator('#networkEnabled').uncheck();
  assert.equal(await page.locator('#networkSave').isDisabled(), false);
  await page.locator('#networkRows select').selectOption('');
  assert.match(await page.locator('#networkPreview').innerText(), /解除 1 个/);
  await page.locator('#networkSave').click();
  assert.deepEqual(await page.evaluate(() => window.writes[0].options), { enabled: false, bindings: [] });
});

test('network changes reject an outdated editor and deleting a profile discloses its local assignments', async t => {
  const state = networkFixture();
  state.networkSummary = { enabled: true, count: 2, activeCount: 1, status: 'Manual' };
  state.forceStale = true;
  const page = await openRules(t, state);
  await page.evaluate(() => networkEditor.open());
  await page.locator('#networkSave').click();
  await page.locator('#networkReload').waitFor();
  assert.match(await page.locator('#networkError').innerText(), /已变化/);
  assert.equal(await page.locator('#networkSave').isDisabled(), true);
  await page.keyboard.press('Escape');
  await page.evaluate(() => { deleteCurrentProfile(); });
  assert.match(await page.locator('#dialogModal').innerText(), /解除 1 个网络/);
  assert.equal(await page.evaluate(() => window.writes.length), 1);
});

function updateFixture() {
  const state = fixture();
  state.isAdmin = false;
  state.appVersion = '1.0.0';
  state.latestUpdate = { ok: true, hasUpdate: true, latestVersion: '1.1.0', currentVersion: '1.0.0',
    expectedSha256: 'a'.repeat(64), assetName: 'PidRoute-Setup-v1.1.0-x64.exe', assetSizeBytes: 12,
    isInstalledEdition: true, assetDownloadUrl: 'https://github.com/Zia6/pidroute/releases/download/v1.1.0/PidRoute-Setup-v1.1.0-x64.exe',
    releaseNotes: '### News\n- UI <script>test</script>' };
  return state;
}

test('download only never launches an installer and a canceled install keeps a reusable package', async t => {
  const state = updateFixture();
  const page = await openRules(t, state);
  await page.evaluate(() => triggerManualUpdateCheck());
  assert.deepEqual(await page.evaluate(() => window.writes), []);
  assert.match(await page.locator('#updActionHint').innerText(), /不安装.*确认权限/);
  assert.equal(await page.locator('#updNotesBox script').count(), 0);
  await page.locator('#updBtnDownload').click();
  await page.locator('#updBtnDownload').waitFor({ state: 'hidden' });
  assert.match(await page.locator('#updActionHint').innerText(), /已下载并校验/);
  assert.equal(await page.locator('#updBtnPrimary').innerText(), '安装并重启');
  await page.locator('#updBtnSecondary').click();
  assert.deepEqual(await page.evaluate(() => window.writes.map(w => w.cmd)), ['downloadUpdate']);
  await page.evaluate(() => openUpdateModal());
  await page.locator('#updBtnPrimary').click();
  assert.match(await page.locator('#updActionHint').innerText(), /已取消安装/);
  const writes = await page.evaluate(() => window.writes);
  assert.equal(writes[1].cmd, 'installUpdate');
  assert.equal(writes[1].version, '1.1.0');
  assert.equal(writes[1].sha256, state.latestUpdate.expectedSha256);
  assert.equal(await page.locator('#updBtnSecondary').isEnabled(), true);
});

test('no verified package disables both actions and an old selection triggers a check without installing', async t => {
  const state = updateFixture();
  state.settings.language = 'en';
  const page = await openRules(t, state);
  await page.evaluate(() => {
    appState.latestUpdate.expectedSha256 = null;
    openUpdateModal();
  });
  assert.equal(await page.locator('#updBtnPrimary').isEnabled(), false);
  assert.equal(await page.locator('#updBtnDownload').isVisible(), false);
  await page.evaluate(() => {
    appState.latestUpdate.expectedSha256 = 'b'.repeat(64);
    openUpdateModal();
    appState.latestUpdate.latestVersion = '1.2.0';
  });
  await page.locator('#updBtnDownload').click();
  await page.locator('#updBtnDownload').waitFor();
  assert.deepEqual(await page.evaluate(() => window.writes.map(w => [w.cmd,w.version])), [['downloadUpdate','1.1.0']]);
  assert.match(await page.locator('#updVersionPill').innerText(), /1\.1\.0/);
  assert.equal(await page.locator('#updBtnPrimary').innerText(), 'Update now');
});

function trafficFixture() {
  const state = fixture();
  state.usage = [
    { program: 'Git.exe', total: { sent: 2048, received: 1024 }, rate: { sent: 2, received: 1024 } },
    { program: 'node.exe', total: { sent: 4, received: 2 ** 31 }, rate: { sent: 0, received: 12 } }
  ];
  state.connections = [
    { id: 1, processName: 'git.exe', host: 'example.test', action: 'Proxy', destinationPort: 443 },
    { id: 2, processName: 'not-git.exe', host: 'git.exe', action: 'Proxy', destinationPort: 80 }
  ];
  return state;
}

test('traffic ranks by total or speed, focuses the graph and supports keyboard inspection', async t => {
  const page = await openRules(t, trafficFixture());
  await page.locator('#nav-traffic').click();
  assert.equal(await page.locator('.traffic-name').first().innerText(), 'node.exe');
  assert.equal(await page.locator('#trafficReceived').innerText(), '2.0 GiB');
  assert.equal(await page.locator('#trafficSent').innerText(), '2.0 KiB');
  assert.match(await page.locator('#trafficElapsed').innerText(), /01:00:02/);
  await page.locator('#trafficSort').selectOption('rate');
  assert.equal(await page.locator('.traffic-name').first().innerText(), 'Git.exe');
  await page.locator('.traffic-name').first().click();
  assert.match(await page.locator('#trafficFocus').textContent(), /^Git\.exe/);
  assert.equal(await page.locator('#trafficReceived').innerText(), '1.0 KiB');
  const chart = page.locator('#trafficChart');
  await chart.press('End');
  assert.match(await page.locator('#trafficHint').innerText(), /1\.0 KiB\/s.*2 B\/s/);
  await chart.press('Home');
  assert.match(await chart.getAttribute('aria-label'), /60 秒前.*0 B\/s/);
  await chart.press('Escape');
  assert.equal(await page.locator('#trafficHint').isHidden(), true);
  await page.locator('#trafficFocus').click();
  assert.equal(await page.locator('#trafficReceived').innerText(), '2.0 GiB');
  assert.deepEqual(await page.evaluate(() => window.writes), []);
});

test('traffic to activity uses the exact name, keeps a paused view and allows normal search again', async t => {
  const page = await openRules(t, trafficFixture());
  await page.locator('#nav-live').click();
  await page.locator('#freezeActivity').click();
  await page.locator('#liveFilterSeg .seg-opt').last().click();
  await page.locator('#nav-traffic').click();
  await page.locator('.traffic-activity').last().click();
  assert.equal(await page.locator('#freezeActivity').getAttribute('aria-pressed'), 'true');
  assert.equal(await page.locator('#activitySearch').inputValue(), '=Git.exe');
  assert.equal(await page.locator('#activityTotal').textContent(), '1 / 2');
  assert.match(await page.locator('#connTableBody').innerText(), /example\.test/);
  await page.locator('#activitySearch').fill('git.exe');
  assert.equal(await page.locator('#activityTotal').textContent(), '2 / 2');
});

test('traffic reset is explicit, leaves activity intact and ignores pre-reset replies', async t => {
  const page = await openRules(t, trafficFixture());
  await page.locator('#nav-traffic').click();
  await page.locator('#resetTraffic').click();
  await page.locator('#dlgCancelBtn').click();
  assert.deepEqual(await page.evaluate(() => window.writes), []);
  await page.evaluate(() => { window.deferNextRead = true; trafficView.refresh(); });
  await page.waitForFunction(() => typeof window.releaseRead === 'function');
  await page.locator('#resetTraffic').click();
  await page.locator('#dlgOkBtn').click();
  await page.evaluate(() => window.releaseRead());
  assert.deepEqual(await page.evaluate(() => window.writes.map(r => r.cmd)), ['clearTraffic']);
  assert.equal(await page.locator('#resetTraffic').isDisabled(), true);
  assert.equal(await page.locator('#trafficRows tr').count(), 0);
  assert.equal(await page.locator('#trafficEmpty').isVisible(), true);
  assert.equal(await page.locator('#trafficSent').textContent(), '0 B');
  await page.locator('#nav-live').click();
  assert.equal(await page.locator('#activityTotal').textContent(), '2 / 2');
});

test('traffic fits in the minimum window, safely groups overflow and renders long program names as text', async t => {
  const state = trafficFixture();
  state.settings.language = 'en';
  const hostile = '<img src=x onerror=alert(1)>'.repeat(6) + '.exe';
  state.usage[0].program = hostile;
  state.usage.push({ program: '', total: { sent: 44, received: 64 }, rate: { sent: 0, received: 0 } });
  const page = await openRules(t, state);
  await page.locator('#nav-traffic').click();
  assert.equal(await page.locator('#trafficRows img').count(), 0);
  assert.equal(await page.locator('.traffic-name').nth(1).getAttribute('title'), hostile);
  assert.equal(await page.locator('.traffic-name').last().textContent(), 'Other apps');
  assert.equal(await page.locator('.traffic-activity').last().isHidden(), true);
  await page.locator('.traffic-name').last().click();
  assert.equal(await page.locator('#trafficReceived').innerText(), '64 B');
  await page.locator('.traffic-name').nth(1).click();
  assert.equal(await page.locator('#trafficLimit').isVisible(), true);
  const overflow = await page.evaluate(() =>
    [...document.querySelectorAll('.sidebar, #tab-traffic, #tab-traffic .scroll-area, .traffic-overview, .traffic-metrics, .traffic-table td:not(:first-child)')]
      .filter(e => e.scrollWidth > e.clientWidth + 1).map(e => e.className || e.textContent));
  assert.deepEqual(overflow, []);
  assert.equal(await page.locator('.sidebar-footer').evaluate(el => el.getBoundingClientRect().bottom <= innerHeight), true);
});

test('the public feature gallery loads all packaged UI previews in both languages and fits mobile widths', async t => {
  const page = await browser.newPage({ offline: true, locale: 'zh-CN', viewport: { width: 390, height: 840 } });
  t.after(() => page.close());
  await page.goto(pathToFileURL(path.resolve(__dirname, '../docs/index.html')).href);
  page.setDefaultTimeout(2500);
  for (const suffix of ['_cn', '']) {
    const views = page.locator('.preview-tab');
    assert.equal(await views.count(), 6);
    assert.equal(await page.locator('.preview-tabs').evaluate(el => el.scrollWidth <= el.clientWidth + 1 &&
      el.getBoundingClientRect().right <= innerWidth), true);
    for (const tab of await views.all()) {
      const name = await tab.getAttribute('data-view');
      await tab.click();
      const image = page.locator('#showcaseImg');
      assert.equal(await image.getAttribute('src'), './images/' + name + suffix + '.png');
      assert.equal(await image.getAttribute('alt'), 'PidRoute · ' + await tab.innerText());
      assert.ok(await image.evaluate(async el => { await el.decode(); return el.naturalWidth; }) >= 880);
    }
    await page.locator('#langBtn').click();
  }
});

test('the website selects the paired official installers by version and ignores unrelated assets', async t => {
  const page = await browser.newPage({ offline: true });
  t.after(() => page.close());
  await page.addInitScript(() => {
    const tag = 'v9.8.7';
    const make = name => ({ name, size: 10000000, digest: 'sha256:' + '9'.repeat(64), state: 'uploaded',
      browser_download_url: 'https://github.com/Zia6/pidroute/releases/download/' + tag + '/' + name });
    const assets = [make('extra.exe'), make('old.zip'), make('PidRoute-Setup-v9.8.7-x64.exe'), make('PidRoute-Portable-v9.8.7-x64.zip')];
    window.fetch = async () => ({ ok: true, json: async () => ({ tag_name: tag, assets }) });
  });
  await page.goto(pathToFileURL(path.resolve(__dirname, '../docs/index.html')).href);
  assert.match(await page.locator('#downloadBtn').getAttribute('href'), /v9\.8\.7\/PidRoute-Setup-v9\.8\.7-x64\.exe$/);
  assert.match(await page.locator('#portableBtn').getAttribute('href'), /v9\.8\.7\/PidRoute-Portable-v9\.8\.7-x64\.zip$/);
  assert.match(await page.locator('#releaseNotesLink').getAttribute('href'), /\/tag\/v9\.8\.7$/);
  assert.match(await page.locator('#downloadSha256').textContent(), /^Setup sha256:9{64}$/);
});

test('rule management and startup preferences do not ask to start the engine', async t => {
  const state = trafficFixture();
  state.isAdmin = state.isRunning = state.settings.autoStartEngine = false;
  const page = await openRules(t, state);
  assert.match(await page.locator('#uacPill').getAttribute('title'), /编辑规则/);
  assert.match(await page.locator('#engineSwitch').getAttribute('aria-label'), /管理员/);
  assert.equal(await page.locator('#engineSwitch').getAttribute('aria-checked'), 'false');
  await page.locator('#nav-settings').click();
  await page.locator('#autoStartSwitch').press('Space');
  assert.equal(await page.locator('#autoStartSwitch').getAttribute('aria-checked'), 'true');
  await page.locator('#autoStartSwitch').click();
  assert.equal(await page.locator('#autoStartSwitch').getAttribute('aria-checked'), 'false');
  assert.deepEqual(await page.evaluate(() => window.writes.map(x => [x.cmd, x.settings.autoStartEngine])),
    [['saveSettings', true], ['saveSettings', false]]);
  assert.equal(await page.locator('#engineSwitch').getAttribute('aria-checked'), 'false');
});

test('one deliberate start at a time and canceled consent leaves the editor usable', async t => {
  const state = fixture();
  state.isRunning = state.isAdmin = false;
  state.holdElevation = true;
  const page = await openRules(t, state);
  await page.locator('#engineSwitch').press('Space');
  await page.waitForFunction(() => typeof window.releaseElevation === 'function');
  assert.equal(await page.locator('#uacPill').isDisabled(), true);
  await page.evaluate(() => { renderHeaderAndSidebar(); onToggleEngine(); });
  assert.equal(await page.locator('#engineSwitch').isDisabled(), true);
  await page.evaluate(() => window.releaseElevation());
  assert.equal(await page.locator('#engineSwitch').isEnabled(), true);
  assert.equal(await page.locator('#engineSwitch').getAttribute('aria-checked'), 'false');
  assert.equal(await page.getByText('分流未开启，仍可编辑规则和检查更新。').isVisible(), true);
  await page.locator('#nav-settings').click();
  assert.equal(await page.locator('#btnManualCheckUpdate').isEnabled(), true);
  assert.deepEqual(await page.evaluate(() => window.writes.map(x => x.cmd)), ['elevateAndStart']);
});

test('a paused administrator can start directly without another elevation request', async t => {
  const state = fixture();
  state.isRunning = false;
  const page = await openRules(t, state);
  assert.equal(await page.locator('#uacPill').isHidden(), true);
  await page.locator('#engineSwitch').click();
  assert.equal(await page.locator('#engineSwitch').getAttribute('aria-checked'), 'true');
  assert.deepEqual(await page.evaluate(() => window.writes.map(x => x.cmd)), ['toggleEngine']);
});

test('closing the network editor discards local names synchronously and a rapid reopen is independent', async t => {
  const page = await openRules(t, networkFixture());
  const result = await page.evaluate(async () => {
    const dialog = document.getElementById('networkDialog');
    const count = () => dialog.querySelectorAll('.network-item').length;
    await networkEditor.open();
    const before = count();
    dialog.querySelector('[data-i18n="reviewCancel"]').click();
    const after = count();
    await networkEditor.open();
    return [before, after, count(), dialog.open];
  });
  assert.deepEqual(result, [2, 0, 2, true]);
  await page.keyboard.press('Escape');
  await page.locator('#networkDialog').waitFor({ state: 'hidden' });
  assert.equal(await page.locator('.network-item').count(), 0);
  assert.deepEqual(await page.evaluate(() => window.writes), []);
});

test('an invalid range keeps the rule draft and corrected IPv4 and IPv6 intervals survive editing', async t => {
  const state = fixture();
  state.settings.profiles[0].rules[0].processName = 'cursor.exe';
  const page = await openRules(t, state);
  await page.locator('#rule-block-ide .rule-more').click();
  await page.getByText('复制并编辑').click();
  await page.locator('#rmTargets summary').click();
  const addresses = page.locator('#rmNetworks');
  assert.match(await addresses.getAttribute('placeholder'), /192\.168\.1\.10-192\.168\.1\.25/);
  await addresses.fill('192.0.2.25-192.0.2.10');
  await page.locator('#rmSave').click();
  assert.equal(await addresses.getAttribute('aria-invalid'), 'true');
  assert.equal(await addresses.evaluate(el => el === document.activeElement), true);
  assert.equal(await addresses.inputValue(), '192.0.2.25-192.0.2.10');
  const value = '192.0.2.10-192.0.2.25, !192.0.2.16, 2001:db8::2-2001:db8::20';
  await addresses.fill(value);
  await page.locator('#rmSave').click();
  await page.locator('#ruleModal').waitFor({ state: 'hidden' });
  assert.equal(await page.evaluate(() => getActiveProfile().rules[0].targetNetworks), value);
  await page.locator('.rule-more').first().click();
  await page.getByText('复制并编辑').click();
  assert.equal(await addresses.inputValue(), value);
});

function checksFixture() {
  const state = fixture();
  const input = { program: 'git.exe', parents: ['pwsh.exe', 'Code.exe'], address: '2001:db8::4', port: 9443,
    host: 'work.example', isUdp: false };
  state.checkFixtures = [
    { id: 'a', input, expected: 'Direct', actual: 'Proxy', actualProxy: 'Work', status: 'ChangedAction' },
    { id: 'b', input: { ...input, program: 'updater.exe', parents: [], isUdp: true, host: null },
      expected: 'Block', actual: 'Block', status: 'Match' }
  ];
  return state;
}

async function inspectFixtureRoute(page) {
  await page.getByRole('button', { name: 'node.exe', exact: true }).click();
  await page.locator('#routeAddress').fill('192.0.2.7');
  await page.locator('#routeHost').fill('work.example');
  await page.locator('#routeDialog [type=submit]').click();
  await page.locator('#routeResult strong').waitFor();
}

test('route checks save only the explicitly chosen preview and invalidate edited inputs', async t => {
  const page = await openRules(t, fixture());
  await inspectFixtureRoute(page);
  assert.match(await page.locator('#checksPrivacy').innerText(), /本机配置及备份/);
  assert.equal(await page.evaluate(() => window.writes.length), 0);
  await page.locator('#routePort').fill('8443');
  assert.equal(await page.locator('#routeRemember').isVisible(), false);
  await page.locator('#routeDialog [type=submit]').click();
  await page.locator('#saveRouteCheck').dblclick();
  assert.equal(await page.locator('#saveRouteCheck').isDisabled(), true);
  assert.equal(await page.locator('#saveRouteCheck').innerText(), '已保存');
  assert.equal(await page.locator('#openRouteChecks').innerText(), '规则自测 (1)');
  const writes = await page.evaluate(() => window.writes);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].cmd, 'addRouteCheck');
  assert.equal(writes[0].revision, 'r1');
  assert.equal('expected' in writes[0], false);
  assert.deepEqual(writes[0].input, { program: 'C:\\Tools\\node.exe', parents: ['Cursor.exe'],
    host: 'work.example', port: 8443, isUdp: false, address: '192.0.2.7' });
  await page.locator('#openRouteChecks').click();
  assert.match(await page.locator('#routeCheckStatus').innerText(), /1 \/ 1/);
  await page.locator('#closeRouteChecks').click();
  assert.equal(await page.locator('#routeCheckRows').innerHTML(), '');
  assert.equal(await page.locator('#routeDialog').isVisible(), true);
});

test('route checks trace a changed action back to its exact launcher, target and domain', async t => {
  const page = await openRules(t, checksFixture());
  await page.locator('#manageProfiles').click();
  await page.locator('.popover-item').filter({ hasText: '规则自测 (2)' }).click();
  assert.match(await page.locator('#routeCheckStatus').innerText(), /1 \/ 2/);
  const row = page.locator('.check-card').first();
  assert.match(await row.innerText(), /Code.exe → pwsh.exe → git.exe/);
  assert.match(await row.innerText(), /预期 · 直连/);
  assert.match(await row.innerText(), /当前 · 代理 · Work/);
  assert.match(await row.innerText(), /\[2001:db8::4\]:9443/);
  await row.locator('.inspect-check').click();
  assert.equal(await page.locator('#routeChecksDialog').isVisible(), false);
  assert.deepEqual(await page.evaluate(() => window.lastPreview), checksFixture().checkFixtures[0].input);
  assert.equal(await page.locator('#routeContext').innerText(), '预期 · 直连');
  assert.equal(await page.evaluate(() => window.writes.length), 0);
});

test('route checks require confirmation, remove the right entry and clear private rows on Escape', async t => {
  const page = await openRules(t, checksFixture());
  await page.locator('#testRouteBtn').click();
  await page.locator('#openRouteChecks').click();
  const last = page.locator('.check-card').last();
  await last.locator('.remove-check').click();
  await last.locator('.cancel-check').click();
  assert.equal(await page.evaluate(() => window.writes.length), 0);
  await last.locator('.remove-check').click();
  await last.locator('.confirm-check').click();
  await page.locator('#runRouteChecks').click();
  assert.equal(await page.locator('.check-card').count(), 1);
  assert.match(await page.locator('#routeCheckRows').innerText(), /git\.exe/);
  assert.deepEqual(await page.evaluate(() => window.writes.map(w => [w.cmd, w.id, w.revision])),
    [['removeRouteCheck', 'b', 'r1']]);
  await page.keyboard.press('Escape');
  await page.locator('#routeCheckRows .check-card').waitFor({ state: 'detached' });
  assert.equal(await page.locator('#openRouteChecks').innerText(), '规则自测 (1)');
});

test('route checks do not offer an unavailable baseline or accept a changed revision', async t => {
  const page = await openRules(t, { ...fixture(), unavailable: true });
  await inspectFixtureRoute(page);
  assert.equal(await page.locator('#routeRemember').isVisible(), false);
  const changed = await openRules(t, fixture());
  await inspectFixtureRoute(changed);
  await changed.evaluate(() => applyFullState({ ...appState, revision: 'r2' }));
  assert.ok(await changed.locator('#saveRouteCheck').isDisabled());
  assert.match(await changed.locator('#saveCheckStatus').innerText(), /重新模拟/);
  assert.equal(await changed.evaluate(() => window.writes.length), 0);
});

test('route checks discard held replies when switching profiles', async t => {
  const page = await openRules(t, { ...checksFixture(), appVersion: 'test', holdChecks: true });
  await page.locator('#testRouteBtn').click();
  await page.locator('#openRouteChecks').click();
  await page.evaluate(() => {
    const next = structuredClone(appState);
    next.settings.profiles = [{ id: 'other', name: 'Other', rules: [] }];
    next.settings.activeProfileId = 'other';
    next.revision = 'r2';
    next.routeCheckCount = 0;
    applyFullState(next);
    window.releaseChecks();
  });
  assert.equal(await page.locator('#routeChecksDialog').isVisible(), false);
  assert.equal(await page.locator('#routeDialog').isVisible(), false);
  assert.equal(await page.locator('#routeCheckRows').innerHTML(), '');
  assert.equal(await page.locator('#openRouteChecks').innerText(), '规则自测');
});

test('route checks use plain text for long paths and proxy labels at minimum window size', async t => {
  const state = checksFixture();
  state.settings.language = 'en';
  const first = state.checkFixtures[0];
  first.expected = 'Proxy';
  first.expectedProxy = '<img src=x onerror="window.bad=1">';
  first.actualProxy = '<b>Other</b>';
  first.status = 'ChangedProxy';
  first.input.program = 'C:\\' + 'very-long-'.repeat(95) + 'git.exe';
  const page = await openRules(t, state);
  await page.locator('#testRouteBtn').click();
  await page.locator('#openRouteChecks').click();
  assert.equal(await page.locator('#routeCheckStatus').innerText(), '1 of 2 checks passed');
  assert.match(await page.locator('#routeCheckRows').innerText(), /Primary changed/);
  assert.equal(await page.locator('#routeCheckRows img, #routeCheckRows b').count(), 0);
  assert.ok(await page.locator('#routeChecksDialog .modal-content').evaluate(el => el.scrollWidth <= el.clientWidth));
  assert.ok(await page.locator('#routeChecksDialog .modal-foot').evaluate(el => el.getBoundingClientRect().bottom <= innerHeight));
  await page.locator('.check-card').last().locator('.inspect-check').click();
  assert.equal(await page.locator('#routeTransport').inputValue(), 'Udp');
  assert.equal(await page.locator('#routeHost').isVisible(), false);
  assert.equal(await page.evaluate(() => window.lastPreview.isUdp), true);
});

for (const [code, text] of [['Limit', /64 条/], ['Duplicate', /已有预期/], ['Stale', /重新模拟/], ['SaveError', /可写/]]) {
  test('route checks surface ' + code + ' without reporting success or changing counts', async t => {
    const page = await openRules(t, { ...fixture(), checkError: code });
    await inspectFixtureRoute(page);
    await page.locator('#saveRouteCheck').click();
    assert.match(await page.locator('#saveCheckStatus').innerText(), text);
    assert.equal(await page.locator('#openRouteChecks').innerText(), '规则自测');
    assert.equal(await page.locator('#saveRouteCheck').isDisabled(), code !== 'SaveError');
  });
}

test('proxy diagnostics explain an auth error without echoing server text and keep the sidebar in sync', async t => {
  const state = fixture();
  state.settings.defaultProxyId = 'p';
  Object.assign(state.settings.proxies[0], { username: 'private-user', hasPassword: true });
  state.probeResults = [{ ok: false, issue: 'Credentials', stage: 'Tunnel', httpCode: 407, raw: '<img>super-secret' }];
  const page = await openRules(t, state);
  await page.locator('#nav-proxies').click();
  assert.match(await page.locator('#proxyProbeNote').innerText(), /cp\.cloudflare\.com/);
  assert.equal(await page.evaluate(() => window.testCalls), undefined);
  const card = page.locator('.proxy-card');
  await card.getByRole('button', { name: '测速' }).click();
  const label = await card.innerText();
  assert.match(label, /认证未通过/);
  assert.match(label, /建立代理隧道 · HTTP 407/);
  assert.match(label, /已保存密码/);
  assert.doesNotMatch(label, /Timeout|超时|private-user|super-secret|DPAPI/);
  assert.equal(await page.locator('#sidebarPing').innerText(), '认证未通过');
  assert.deepEqual(await page.evaluate(() => window.testCalls), ['testProxy']);
});

test('proxy diagnostics keep historical failures generic with no made-up timeout', async t => {
  const state = fixture();
  state.settings.defaultProxyId = 'p';
  state.settings.language = 'en';
  state.settings.proxies[0].lastLatencyMs = -1;
  const page = await openRules(t, state);
  await page.locator('#nav-proxies').click();
  assert.match(await page.locator('.probe-result').innerText(), /No details/);
  assert.equal(await page.locator('#sidebarPing').innerText(), 'Test failed');
  assert.doesNotMatch(await page.locator('#proxiesContainer').innerText(), /timeout|timed out/i);
  assert.equal(await page.evaluate(() => window.testCalls), undefined);
});

test('proxy diagnostics distinguish proxy TLS from test-site failures in a mixed batch', async t => {
  const state = fixture();
  state.settings.language = 'en';
  state.settings.proxies = ['a', 'b', 'c', 'd'].map(id => ({...state.settings.proxies[0], id, name: 'Server ' + id}));
  state.probeResults = [
    { ok: false, stage: 'ProxyTls', issue: 'Tls' },
    { ok: false, stage: 'Response', issue: 'TargetStatus', httpCode: 407 },
    { ok: true, stage: 'Response', httpCode: 204, rttMs: 51 },
    { ok: false, stage: 'Connect', issue: 'Timeout' }
  ];
  const page = await openRules(t, state);
  await page.locator('#nav-proxies').click();
  await page.locator('#btnTestAll').click();
  const cards = page.locator('.proxy-card');
  assert.match(await cards.nth(0).innerText(), /Proxy TLS.+certificate/);
  assert.match(await cards.nth(1).innerText(), /Test site response · HTTP 407/);
  assert.doesNotMatch(await cards.nth(1).innerText(), /Auth failed/);
  assert.match(await cards.nth(2).innerText(), /51 ms/);
  assert.equal(await cards.nth(2).locator('.probe-result').count(), 0);
  assert.match(await cards.nth(3).innerText(), /Timed out/);
  assert.ok(await page.locator('#tab-proxies').evaluate(el => el.scrollWidth <= el.clientWidth));
  assert.ok(await page.locator('#proxiesContainer').evaluate(el => el.scrollWidth <= el.clientWidth));
  assert.deepEqual(await page.evaluate(() => window.testCalls), ['testAllProxies']);
});

test('proxy diagnostics ignore forged codes and describe UDP errors independently from TCP', async t => {
  const state = fixture();
  state.settings.proxies[0].protocol = 'Socks5';
  state.settings.proxies[0].lastLatencyMs = 37;
  state.udpFailure = { ok: false, stage: 'Udp', issue: 'UdpUnsupported', socksReply: 7 };
  state.probeResults = [{ ok: false, stage: 'Response', issue: 'TargetStatus', httpCode: '<i>bad</i>', socksReply: 9999 }];
  const page = await openRules(t, state);
  await page.locator('#nav-proxies').click();
  await page.evaluate(() => openProxyModal('p'));
  await page.locator('#pxTestUdp').click();
  assert.match(await page.locator('#pxModalTestMsg').innerText(), /不支持 UDP.+SOCKS5 0x07/);
  assert.match(await page.locator('.proxy-card').innerText(), /37 ms/);
  await page.locator('#pxTestTcp').click();
  assert.match(await page.locator('#pxModalTestMsg').innerText(), /测试站点异常/);
  assert.doesNotMatch(await page.locator('#pxModalTestMsg').innerText(), /bad|9999/);
  assert.equal(await page.evaluate(() => window.writes.length), 0);
});

test('proxy diagnostics discard a late test after editing the draft', async t => {
  const state = { ...fixture(), holdProbe: true,
    probeResults: [{ ok: false, stage: 'Connect', issue: 'Refused' }] };
  const page = await openRules(t, state);
  await page.evaluate(() => openProxyModal('p'));
  await page.locator('#pxTestTcp').click();
  assert.ok(await page.locator('#pxTestTcp').isDisabled());
  await page.locator('#pxPort').fill('9999');
  await page.evaluate(() => window.releaseProbe());
  assert.equal(await page.locator('#pxModalTestMsg').innerText(), '');
  assert.equal(await page.locator('#pxPort').inputValue(), '9999');
  assert.equal(await page.locator('#pxTestTcp').isDisabled(), false);
});

test('local proxy candidates are tentative until a reviewed draft is saved', async t => {
  const state = fixture();
  state.listeners = [
    { host: '127.0.0.1', port: 10808, suggestedProtocol: 'Socks5', hint: 'Possibly a proxy' },
    { host: '192.0.2.1', port: 80, suggestedProtocol: 'Http', hint: 'Non-local' },
    { host: '127.0.0.1', port: 0, suggestedProtocol: 'Http', hint: 'Invalid' }
  ];
  const page = await openRules(t, state);
  await page.locator('#nav-proxies').click();
  await page.locator('#scanLocalProxies').click();
  const options = page.locator('.scan-candidate');
  assert.equal(await options.count(), 1);
  assert.match(await options.first().innerText(), /可能是 SOCKS5/);
  assert.equal(await page.locator('.proxy-card').count(), 1);
  await options.first().click();
  assert.equal(await page.locator('#pxPort').inputValue(), '10808');
  assert.equal(await page.locator('#pxHost').inputValue(), '127.0.0.1');
  assert.equal(await page.locator('#pxUser').inputValue(), '');
  assert.equal(await page.locator('#pxPass').inputValue(), '');
  assert.ok(await page.locator('#pxTestUdp').isVisible());
  assert.equal(await page.evaluate(() => window.testCalls), undefined);
  assert.equal(await page.evaluate(() => window.writes.length), 0);
  await page.locator('[data-proto="Http"]').click();
  await page.locator('#proxyModal .btn-primary').click();
  assert.deepEqual(await page.evaluate(() => window.writes.map(w => [w.cmd, w.proxy.port, w.proxy.protocol])),
    [['upsertProxy', 10808, 'Http']]);
});

test('local proxy candidates recognize an existing localhost port and skip duplicate import', async t => {
  const state = fixture();
  state.settings.language = 'en';
  state.listeners = [{ host: '127.0.0.1', port: 8080, suggestedProtocol: 'Socks5' }];
  const page = await openRules(t, state);
  await page.locator('#nav-proxies').click();
  await page.locator('#scanLocalProxies').click();
  assert.match(await page.locator('.scan-candidate').innerText(), /Saved · Work/);
  await page.locator('.scan-candidate').click();
  assert.equal(await page.locator('#pxName').inputValue(), 'Work');
  assert.equal(await page.locator('#pxHost').inputValue(), 'localhost');
  assert.equal(await page.locator('#pxTestUdp').isVisible(), false);
  await page.evaluate(() => closeModal('proxyModal'));
  assert.equal(await page.evaluate(() => window.writes.length), 0);
  assert.equal(await page.locator('#localProxyPanel').isVisible(), false);
});

test('local proxy candidates discard an outstanding result on navigation or close', async t => {
  const state = { ...fixture(), holdScan: true,
    listeners: [{ host: '127.0.0.1', port: 1080, suggestedProtocol: 'Socks5' }] };
  const page = await openRules(t, state);
  await page.locator('#nav-proxies').click();
  for (const close of ['#closeLocalScan', '#nav-rules']) {
    await page.locator('#scanLocalProxies').click();
    assert.equal(await page.locator('#scanLocalProxies').isDisabled(), true);
    await page.locator(close).click();
    await page.evaluate(() => window.releaseScan());
    await page.locator('#nav-proxies').click();
    assert.equal(await page.locator('#localProxyPanel').isVisible(), false);
    assert.equal(await page.locator('#scanLocalProxies').isDisabled(), false);
    assert.equal(await page.locator('.scan-candidate').count(), 0);
    assert.equal(await page.evaluate(() => window.writes.length), 0);
  }
});

function emptyDesktop(admin = false) {
  const state = fixture();
  state.fresh = true;
  state.isRunning = false;
  state.isAdmin = admin;
  state.settings.profiles[0].rules = [];
  state.settings.proxies = [];
  state.ruleTrees = {};
  return state;
}

test('first run stays paused, avoids implicit detection or elevation and guides a manual save', async t => {
  const page = await openRules(t, emptyDesktop());
  assert.equal(await page.locator('#uacPill').isVisible(), false);
  assert.match(await page.locator('#engineSwitch').getAttribute('title'), /先添加/);
  await page.locator('#firstManual').click();
  await page.locator('#pxPort').fill('8123');
  await page.locator('#pxName').fill('Local dev');
  await page.locator('#proxyModal .btn-primary').click();
  await page.locator('#firstProxySaved').waitFor();
  assert.equal(await page.locator('#sidebarProxyLabel').innerText(), 'Local dev');
  await page.locator('#firstProxySaved button').click();
  assert.equal(await page.locator('#tab-rules').isVisible(), true);
  assert.equal(await page.locator('#firstProxy').count(), 0);
  assert.match(await page.locator('#rulesContainer').innerText(), /添加应用/);
  assert.equal(await page.locator('#uacPill').isVisible(), true);
  assert.equal(await page.locator('#engineSwitch').getAttribute('aria-checked'), 'false');
  assert.deepEqual(await page.evaluate(() => window.writes.map(w => w.cmd)), ['upsertProxy']);
  assert.equal(await page.evaluate(() => window.scans), undefined);
  assert.equal(await page.evaluate(() => window.testCalls), undefined);
});

test('first run asks for an endpoint instead of elevation when starting with no proxy', async t => {
  for (const admin of [true, false]) {
    const state = emptyDesktop(admin);
    state.settings.language = 'en';
    const page = await openRules(t, state);
    await page.locator('#engineSwitch').click();
    assert.ok(await page.locator('#tab-proxies').isVisible());
    assert.ok(await page.locator('#btnTestAll').isDisabled());
    assert.equal(await page.evaluate(() => window.writes.length), 0);
    assert.equal(await page.evaluate(() => window.scans), undefined);
    await page.locator('#nav-rules').click();
    await page.locator('#firstScan').click();
    assert.match(await page.locator('#localProxyStatus').innerText(), /No listeners/);
    assert.equal(await page.locator('#proxiesContainer .empty-state').isVisible(), false);
    assert.equal(await page.evaluate(() => window.scans), 1);
    assert.equal(await page.evaluate(() => appState.settings.proxies.length), 0);
    assert.equal(await page.evaluate(() => window.writes.length), 0);
  }
});

function impactFixture() {
  const state = checksFixture();
  Object.assign(state.settings.profiles[0].rules[0], { processName: 'git.exe', displayName: 'Git' });
  state.impact = { total: 2, passingBefore: 1, passingAfter: 1, regressions: 1, fixes: 1, changes: [
    { index: 1, input: state.checkFixtures[0].input, kind: 'Fixed', expected: 'Direct',
      before: { action: 'Proxy', proxy: 'Work', status: 'ChangedAction' }, after: { action: 'Direct', status: 'Match' } },
    { index: 2, input: state.checkFixtures[1].input, kind: 'Regression', expected: 'Block',
      before: { action: 'Block', status: 'Match' }, after: { action: 'Direct', status: 'ChangedAction' } }
  ] };
  return state;
}

test('rule impact is hidden in a profile with no saved checks', async t => {
  const page = await openRules(t, fixture());
  await page.evaluate(() => openRuleModal(null));
  assert.equal(await page.locator('#rmImpact').isVisible(), false);
  assert.equal(await page.locator('#rmSave').isEnabled(), true);
  assert.equal(await page.evaluate(() => window.lastDraft), undefined);
});

test('rule impact reports a regression and a fix even when totals tie, saving only on request', async t => {
  const page = await openRules(t, impactFixture());
  await page.evaluate(() => openRuleModal(0));
  await page.locator('#rmAction').selectOption('Direct');
  await page.locator('#rmImpact').click();
  const panel = page.locator('#draftImpact');
  await panel.waitFor();
  assert.match(await panel.innerText(), /当前 1\/2 → 保存后 1\/2/);
  const fixed = await panel.locator('[data-kind=Fixed]').innerText();
  assert.match(fixed, /Code.exe → pwsh.exe → git.exe/);
  assert.match(fixed, /TCP · work.example · \[2001:db8::4\]:9443/);
  assert.match(fixed, /Work/);
  assert.match(await panel.locator('[data-kind=Regression]').innerText(), /#2 · 将偏离预期[\s\S]*updater.exe[\s\S]*UDP/);
  const draft = await page.evaluate(() => window.lastDraft);
  assert.equal(draft.revision, 'r1');
  assert.equal(draft.profileId, 'dev');
  assert.equal(draft.settings, undefined);
  assert.equal(draft.rules[0].action, 'Direct');
  assert.deepEqual(await page.evaluate(() => [writes.length, getActiveProfile().rules[0].action]), [0, 'Proxy']);
  await page.locator('#rmSave').click();
  await page.locator('#ruleModal').waitFor({ state: 'hidden' });
  const [write] = await page.evaluate(() => writes);
  assert.equal(write.revision, 'r1');
  assert.deepEqual(write.rules, draft.rules);
  assert.equal(await panel.innerHTML(), '');
});

test('rule impact reuses the exact insertion position and identity of a copied draft', async t => {
  const state = impactFixture();
  Object.assign(state.impact, { changes: [], fixes: 0, regressions: 0 });
  const page = await openRules(t, state);
  await page.evaluate(() => openRuleModal(0, true));
  await page.locator('#rmImpact').click();
  await page.locator('#draftImpact').waitFor();
  assert.match(await page.locator('#draftImpact').innerText(), /不会改变/);
  const rules = await page.evaluate(() => lastDraft.rules);
  assert.equal(rules.length, 4);
  assert.notEqual(rules[0].id, 'ide');
  assert.equal(rules[1].id, 'ide');
  await page.locator('#rmSave').click();
  assert.deepEqual(await page.evaluate(() => writes[0].rules), rules);
});

test('rule impact keeps an invalid draft editable and drops stale results after a switch and text edits', async t => {
  const page = await openRules(t, impactFixture());
  await page.evaluate(() => openRuleModal(0));
  await page.locator('#rmTargets summary').click();
  const port = page.locator('#rmPorts');
  await port.fill('0');
  await page.locator('#rmImpact').click();
  assert.equal(await port.getAttribute('aria-invalid'), 'true');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'rmPorts');
  await port.fill('443');
  const panel = page.locator('#draftImpact');
  await page.locator('#rmImpact').click();
  await panel.waitFor();
  await page.locator('#rmSpawnSwitch').click();
  assert.equal(await panel.innerHTML(), '');
  await page.locator('#rmImpact').click();
  assert.equal(await page.evaluate(() => lastDraft.rules[0].includeSpawned), false);
  await port.fill('8443');
  assert.equal(await panel.isVisible(), false);
  await page.locator('#ruleModal [data-i18n="cancel"]').click();
  assert.equal(await page.evaluate(() => writes.length), 0);
});

for (const action of ['edit', 'close', 'switch', 'update']) {
  test('rule impact discards a held result after ' + action, async t => {
    const page = await openRules(t, { ...impactFixture(), appVersion: 'test', holdImpact: true });
    await page.evaluate(() => openRuleModal(0));
    await page.locator('#rmImpact').click();
    assert.equal(await page.locator('#rmSave').isEnabled(), false);
    if (action === 'edit') await page.locator('#rmName').fill('New name');
    await page.evaluate(action => {
      if (action === 'close') {
        closeModal('ruleModal');
        openRuleModal(null);
      } else if (action === 'switch' || action === 'update') {
        const next = structuredClone(appState);
        if (action === 'switch') {
          next.settings.profiles = [{ id: 'other', name: 'Other', rules: [] }];
          next.settings.activeProfileId = 'other';
          next.routeCheckCount = 0;
        }
        next.revision = 'r2';
        applyFullState(next);
      }
      window.releaseImpact();
    }, action);
    assert.equal(await page.locator('#draftImpact').innerHTML(), '');
    if (action === 'switch') {
      assert.equal(await page.locator('#rmImpact').isVisible(), false);
      await page.evaluate(() => saveRuleModal());
    } else assert.equal(await page.locator('#rmSave').isEnabled(), true);
    assert.equal(await page.evaluate(() => writes.length), 0);
  });
}

test('rule impact displays same-name proxy changes as plain text at minimum window size', async t => {
  const state = impactFixture();
  state.settings.language = 'en';
  const name = '<b>Work</b>';
  Object.assign(state.impact.changes[0], { kind: 'Different', expected: 'Proxy', expectedProxy: 'Home',
    before: { action: 'Proxy', proxy: name, status: 'ChangedProxy' },
    after: { action: 'Proxy', proxy: name, status: 'ChangedProxy' } });
  state.impact.changes[0].input.program = 'C:\\' + 'very-long-'.repeat(90) + 'git.exe';
  const page = await openRules(t, state);
  await page.evaluate(() => openRuleModal(0));
  await page.getByRole('button', { name: 'Preview impact' }).click();
  await page.locator('#draftImpact').waitFor();
  const text = await page.locator('#draftImpact').innerText();
  assert.match(text, /same name but different/);
  assert.match(text, /<b>Work<\/b>/);
  assert.equal(await page.locator('#draftImpact b').count(), 0);
  assert.ok(await page.locator('#ruleModal .modal-content').evaluate(el => el.scrollWidth <= el.clientWidth));
  assert.ok(await page.locator('#ruleModal .modal-foot').evaluate(el => el.getBoundingClientRect().bottom <= innerHeight));
});

test('rule impact leaves the editor open after native rejection of a stale draft', async t => {
  const page = await openRules(t, { ...impactFixture(), forceStale: true });
  await page.evaluate(() => openRuleModal(0));
  await page.locator('#rmImpact').click();
  assert.equal(await page.locator('#draftImpact').isVisible(), false);
  assert.ok(await page.locator('#ruleSaveError').innerText());
  assert.equal(await page.evaluate(() => writes.length), 0);
  await page.locator('#rmSave').click();
  assert.equal(await page.locator('#ruleModal').isVisible(), true);
  assert.ok(await page.locator('#ruleSaveError').innerText());
  assert.equal(await page.evaluate(() => writes[0].revision), 'r1');
});

test('rule undo restores a disabled rule without sending profiles or proxies through the quick action', async t => {
  const page = await openRules(t, fixture());
  const original = await page.evaluate(() => getActiveProfile().rules);
  assert.equal(await page.locator('#ruleChangeNotice').isVisible(), false);
  await page.locator('#rule-block-ide [role=switch]').click();
  await page.locator('#undoRuleChange').waitFor();
  const write = await page.evaluate(() => writes[0]);
  assert.deepEqual([write.cmd, write.profileId, write.revision], ['saveRules', 'dev', 'r1']);
  assert.equal(write.settings, undefined);
  assert.equal(write.proxies, undefined);
  assert.equal(write.rules[0].enabled, false);
  assert.equal(await page.locator('#ruleChangeChecks').isVisible(), false);
  await page.locator('#undoRuleChange').click();
  await page.locator('#ruleChangeNotice').waitFor({ state: 'hidden' });
  assert.deepEqual(await page.evaluate(() => getActiveProfile().rules), original);
  const undo = await page.evaluate(() => writes[1]);
  assert.deepEqual([undo.cmd, undo.profileId, undo.revision], ['undoRules', 'dev', 'r1n']);
  assert.equal(undo.rules, undefined);
});

test('rule undo brings a deleted rule back at its exact position even with a filter', async t => {
  const state = fixture();
  const page = await openRules(t, state);
  await page.locator('#ruleSearchInput').fill('Cursor');
  await page.locator('#rule-block-ide .rule-more').click();
  await page.getByText('删除规则', { exact: true }).click();
  await page.locator('#dlgOkBtn').click();
  await page.locator('#undoRuleChange').waitFor();
  assert.equal(await page.locator('#rule-block-ide').count(), 0);
  await page.locator('#undoRuleChange').click();
  await page.locator('#rule-block-ide').waitFor();
  assert.equal(await page.locator('#ruleSearchInput').inputValue(), 'Cursor');
  assert.deepEqual(await page.evaluate(() => getActiveProfile().rules), state.settings.profiles[0].rules);
});

test('rule undo applies to one edit at a time across child scope, action, proxy and list order', async t => {
  const state = fixture();
  state.settings.proxies.push({ id: 'other', protocol: 'Http', name: 'Home', host: 'localhost', port: 8081 });
  const page = await openRules(t, state);
  const undo = page.locator('#undoRuleChange');
  const rule = page.locator('#rule-block-ide');
  await rule.locator('.tree-toggle').click();
  const afterScope = await page.evaluate(() => getActiveProfile().rules);
  assert.equal(afterScope[0].includeSpawned, false);
  await rule.locator('.seg-opt').filter({ hasText: '直连' }).click();
  assert.equal(await page.evaluate(() => getActiveProfile().rules[0].action), 'Direct');
  await undo.click();
  assert.deepEqual(await page.evaluate(() => getActiveProfile().rules), afterScope);
  assert.equal(await undo.isVisible(), false);
  await rule.locator('.proxy-chip-trigger').click();
  await page.locator('#popoverMenu').getByText(/Home/).click();
  assert.equal(await page.evaluate(() => getActiveProfile().rules[0].proxyId), 'other');
  await undo.click();
  assert.deepEqual(await page.evaluate(() => getActiveProfile().rules), afterScope);
  await rule.locator('.rule-more').click();
  await page.getByText('移到最后').click();
  assert.equal(await page.evaluate(() => getActiveProfile().rules.at(-1).id), 'ide');
  await undo.click();
  assert.deepEqual(await page.evaluate(() => getActiveProfile().rules), afterScope);
});

test('rule undo links newly failing saved checks to details and preserves the notice after a failed undo', async t => {
  const state = impactFixture();
  state.impactCounts = { total: 2, passed: 1, changed: 1, fixes: 0, regressions: 1 };
  state.failCommand = 'undoRules';
  const page = await openRules(t, state);
  await page.evaluate(() => openRuleModal(0, true));
  await page.locator('#rmSave').click();
  const undo = page.locator('#undoRuleChange');
  await undo.waitFor();
  assert.match(await page.locator('#ruleChangeMessage').innerText(), /新增 1 条自测未通过/);
  assert.match(await page.locator('#ruleChangeChecks').innerText(), /1\/2/);
  await page.locator('#ruleChangeChecks').click();
  await page.locator('#routeChecksDialog').waitFor();
  await page.keyboard.press('Escape');
  await undo.click();
  assert.equal(await undo.isVisible(), true);
  assert.equal(await page.evaluate(() => getActiveProfile().rules.length), 4);
  await undo.click();
  assert.equal(await page.evaluate(() => getActiveProfile().rules.length), 3);
  assert.equal(await undo.isVisible(), false);
});

test('rule undo never publishes an unsaved quick edit and refuses a concurrent stale write', async t => {
  const page = await openRules(t, { ...fixture(), holdRuleWrite: true });
  await page.locator('#rule-block-ide [role=switch]').click();
  assert.equal(await page.evaluate(() => getActiveProfile().rules[0].enabled), true);
  assert.equal(await page.locator('#undoRuleChange').isVisible(), false);
  await page.locator('#rule-block-ide .tree-toggle').click();
  assert.equal(await page.evaluate(() => writes.length), 1);
  await page.evaluate(() => {
    const next = structuredClone(appState);
    next.settings.profiles = [{ id: 'other', name: 'Personal', rules: [] }];
    next.settings.activeProfileId = 'other';
    next.revision = 'new-profile';
    applyFullState(next);
    window.releaseRuleWrite();
  });
  assert.deepEqual(await page.evaluate(() => [getActiveProfile().id, getActiveProfile().rules.length]), ['other', 0]);
  assert.equal(await page.locator('#ruleChangeNotice').isVisible(), false);
});

test('rule undo retains a retryable editor and never mutates a list when a write fails', async t => {
  const quick = await openRules(t, { ...fixture(), failCommand: 'saveRules' });
  await quick.locator('#rule-block-ide [role=switch]').click();
  assert.equal(await quick.evaluate(() => getActiveProfile().rules[0].enabled), true);
  assert.equal(await quick.locator('#undoRuleChange').isVisible(), false);
  const page = await openRules(t, { ...impactFixture(), failCommand: 'saveRules' });
  await page.evaluate(() => openRuleModal(0));
  await page.locator('#rmName').fill('New label');
  await page.locator('#rmSave').click();
  assert.equal(await page.locator('#ruleSaveError').innerText(), 'Disk full');
  assert.equal(await page.locator('#rmName').inputValue(), 'New label');
  await page.locator('#rmSave').click();
  await page.locator('#undoRuleChange').click();
  assert.equal(await page.evaluate(() => getActiveProfile().rules[0].displayName), 'Git');
});

const appFixture = { displayName: 'Worker', executablePath: 'C:\\Tools\\worker.exe', processName: 'worker.exe' };
test('rule undo removes both browsed and discovered applications and fits the English minimum layout', async t => {
  const state = { ...fixture(), appFixture, impactCounts: { total: 64, passed: 64, changed: 64, fixes: 64, regressions: 0 } };
  state.settings.language = 'en';
  const page = await openRules(t, state);
  for (const picker of [true, false]) {
    if (picker) await page.locator('#btnPickExe').click();
    else {
      await page.locator('#btnDiscoverApp').click();
      await page.locator('#discoverList .btn-primary').click();
    }
    const bar = page.locator('#ruleChangeNotice');
    await bar.waitFor();
    assert.match(await bar.innerText(), /Checks fixed · 64/);
    assert.match(await bar.innerText(), /Route checks 64\/64/);
    assert.ok(await bar.evaluate(el => el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().right <= innerWidth));
    assert.equal(await page.evaluate(() => getActiveProfile().rules[0].executablePath), appFixture.executablePath);
    await page.getByRole('button', { name: 'Undo last edit' }).click();
    assert.deepEqual(await page.evaluate(() => getActiveProfile().rules), state.settings.profiles[0].rules);
  }
});

test('rule undo does not accept a picker result intended for a previous profile', async t => {
  const page = await openRules(t, { ...fixture(), appFixture, holdPicker: true, appVersion: 'test' });
  await page.locator('#btnPickExe').click();
  await page.evaluate(() => {
    const next = structuredClone(appState);
    next.settings.profiles = [{ id: 'other', name: 'Personal', rules: [] }];
    next.settings.activeProfileId = 'other';
    next.revision = 'new-profile';
    applyFullState(next);
    window.releasePicker();
  });
  assert.deepEqual(await page.evaluate(() => [writes.length, getActiveProfile().rules.length]), [0, 0]);
});

test('rule undo discards the notice when settings change and a second click cannot reapply it', async t => {
  const page = await openRules(t, fixture());
  await page.locator('#rule-block-ide .tree-toggle').click();
  await page.locator('#undoRuleChange').waitFor();
  await page.evaluate(() => applyFullState({ ...appState, revision: 'r2', ruleChange: null }));
  assert.equal(await page.locator('#ruleChangeNotice').isVisible(), false);
  await page.evaluate(() => document.getElementById('undoRuleChange').click());
  assert.equal(await page.evaluate(() => writes.length), 1);
});

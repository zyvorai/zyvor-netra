// Run with Vite (preview or dev) on localhost:5173 and Playwright available to Node.
// All API calls are intercepted. It covers the guards on state-changing controls and
// the dropping of answers that arrive after the selection or filter has changed.
const { chromium } = require('playwright');
const assert = require('node:assert/strict');

const BASE = process.env.NETRA_URL || 'http://127.0.0.1:5173';
const later = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const browser = await chromium.launch({ headless: true, executablePath: process.env.NETRA_CHROMIUM_EXECUTABLE || undefined, args: ['--no-sandbox'] });

  // Opens one page with its own mocked API. `routes` maps "METHOD /path" to a body or a function.
  async function open(hash, routes = {}) {
    const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    const sent = [], errors = [], dialogs = [];
    let accept = true;
    page.on('pageerror', (e) => errors.push(e.message));
    page.on('dialog', (d) => { dialogs.push(d.message()); void (accept ? d.accept() : d.dismiss()); });
    await page.route('**/api/**', async (route) => {
      const req = route.request();
      const url = new URL(req.url());
      const method = req.method();
      if (method !== 'GET') sent.push({ method, path: url.pathname, body: req.postData() });
      const hit = routes[`${method} ${url.pathname}`];
      const out = typeof hit === 'function' ? await hit(url, req) : hit;
      if (out && out.status) return route.fulfill(out);
      return route.fulfill({ contentType: 'application/json', body: JSON.stringify(out ?? {}) });
    });
    await page.goto(`${BASE}/#page=${hash}`);
    return { page, sent, errors, dialogs, dismiss: () => { accept = false; }, close: async () => { assert.deepEqual(errors, [], `page errors on ${hash}`); await page.close(); } };
  }

  // --- Firewall ---------------------------------------------------------------
  {
    const cfg = { mode: 'enforce', shield: { mode: 'audit', synPps: 100, protectedIpv4: [], generation: 1 }, netPolV2Enabled: false };
    const t = await open('ebpf', {
      'GET /api/v1/ebpf/config': cfg,
      'POST /api/v1/ebpf/netpol/default-deny/plan': { risk: 'medium', matchedWorkloads: 1, workloadsWithAllowRule: 1, receipt: { token: 't' } },
    });
    const { page } = t;
    await page.getByRole('button', { name: 'Apply shield config' }).and(page.locator(':enabled')).waitFor();

    // An unapplied "enforce" in the shield form must not ride along with a protected address.
    await page.getByLabel('Shield mode').selectOption('enforce');
    await page.getByRole('button', { name: 'Add protected IP', exact: true }).locator('xpath=..').locator('input').first().fill('10.0.0.9');
    await page.getByRole('button', { name: 'Add protected IP', exact: true }).click();
    await page.waitForTimeout(200);
    const shield = t.sent.find((r) => r.path === '/api/v1/ebpf/shield');
    assert.equal(JSON.parse(shield.body).mode, 'audit');
    assert.deepEqual(JSON.parse(shield.body).protectedIpv4, ['10.0.0.9']);

    // A malformed label is refused, not dropped.
    const plan = page.getByRole('button', { name: 'Plan activation' });
    const dd = plan.locator('xpath=..');
    await dd.getByLabel('Namespace').fill('payments');
    await dd.getByLabel('Label selector').fill('app:web');
    await plan.click();
    await page.getByText('Label selector must be key=value').first().waitFor();
    assert.ok(!t.sent.some((r) => r.path.endsWith('/default-deny/plan')), 'a plan was sent for a malformed label');

    // Editing the selector discards the plan made from the old one.
    await dd.getByLabel('Label selector').fill('app=web');
    await plan.click();
    await page.getByRole('button', { name: 'Confirm and activate' }).waitFor();
    await dd.getByLabel('Namespace').fill('billing');
    await page.getByRole('button', { name: 'Confirm and activate' }).waitFor({ state: 'detached' });

    // While enforcing, a deny asks first; so does turning NetPol v2 on.
    t.dismiss();
    await page.getByLabel('CIDR', { exact: true }).fill('0.0.0.0/0');
    await page.getByRole('button', { name: 'Add CIDR' }).first().click();
    await page.getByRole('button', { name: 'Enable NetPol v2' }).click();
    await page.waitForTimeout(200);
    assert.ok(t.dialogs.some((m) => m.includes('cidr=0.0.0.0/0')), 'no question before a live deny');
    assert.ok(t.dialogs.some((m) => m.includes('NetPol v2')), 'no question before enabling NetPol v2');
    assert.ok(!t.sent.some((r) => r.path === '/api/v1/ebpf/cidr' || r.path === '/api/v1/ebpf/netpol/v2/config'), 'a dismissed action was sent');
    await t.close();
  }

  // --- A rule the lease rails refuse can be added with a justification ------------
  {
    const headers = [];
    const t = await open('ebpf', {
      'GET /api/v1/ebpf/config': { mode: 'enforce' },
      'POST /api/v1/ebpf/cidr': (url, req) => {
        const why = req.headers()['x-netra-break-glass'];
        headers.push(why);
        if (why) return {};
        return { status: 422, contentType: 'application/json', body: JSON.stringify({ error: 'enforcement is running, rule not added: catch-all deny needs a break-glass confirm; to add it anyway, resend with the X-Netra-Break-Glass header', code: 'lease_rail_catch_all', breakGlassRequired: true }) };
      },
    });
    const { page } = t;
    await page.getByLabel('CIDR', { exact: true }).fill('0.0.0.0/0');
    await page.getByRole('button', { name: 'Add CIDR' }).first().click();
    await page.getByRole('alert').filter({ hasText: 'catch-all deny needs a break-glass confirm' }).waitFor();
    const add = page.getByRole('button', { name: 'Add anyway' });
    await page.getByLabel('Break-glass justification for the rule').fill('short');
    assert.ok(await add.isDisabled(), 'a 5-character justification was accepted');
    await page.getByLabel('Break-glass justification for the rule').fill('INC-4411 isolating the subnet');
    await add.click();
    await add.waitFor({ state: 'detached' });
    assert.deepEqual(headers, [undefined, 'INC-4411 isolating the subnet']);
    await t.close();
  }

  // --- A flow stream that fails after it opened says so ------------------------------
  {
    const t = await open('flows', {
      'GET /api/v1/flows/stream': { status: 200, contentType: 'text/event-stream', body: 'event: ready\ndata: {}\n\nevent: error\ndata: {"error":"the Hubble relay closed the stream"}\n\n' },
    });
    await t.page.getByText('Flow stream stopped: the Hubble relay closed the stream').waitFor();
    await t.close();
  }

  // --- Workloads: a policy built for one pod must not arm Apply on another ----------
  {
    const pod = (name) => ({ namespace: 'shop', name, phase: 'Running' });
    const detail = (name) => ({ kind: 'pod', namespace: 'shop', name, recommendedSelector: { app: name }, lockedDown: false, policies: [], lockdownPolicy: '' });
    const t = await open('pods', {
      'GET /api/v1/pods': { items: [pod('alpha'), pod('beta')] },
      'GET /api/v1/workloads/pod/shop/alpha': detail('alpha'),
      'GET /api/v1/workloads/pod/shop/beta': detail('beta'),
      'POST /api/v1/policies/lockdown': async () => { await later(600); return { metadata: { name: 'lock-alpha' } }; },
      'POST /api/v1/policies/plan': { dryRun: { passed: true }, plan: { risk: 'low' }, receipt: { token: 't' } },
      'GET /api/v1/flows/stream': { status: 200, contentType: 'text/event-stream', body: 'event: error\ndata: {"error":"relay down"}\n\n' },
    });
    const { page } = t;
    await page.getByRole('button', { name: /alpha/ }).click();
    // A failed flow stream says so.
    await page.getByRole('alert').filter({ hasText: 'relay down' }).waitFor();
    await page.getByRole('button', { name: 'Lock down' }).click();
    await page.getByRole('button', { name: /beta/ }).click();
    await page.waitForTimeout(900);
    assert.ok(await page.getByRole('button', { name: 'Preflight' }).isDisabled(), "alpha's lockdown policy is armed on beta");
    // The success message survives the reload of the selected pod.
    await page.getByRole('button', { name: 'Lock down' }).click();
    await page.getByRole('button', { name: 'Preflight' }).and(page.locator(':enabled')).click();
    await page.getByRole('button', { name: 'Apply', exact: true }).and(page.locator(':enabled')).click();
    await page.getByText('Applied to shop/beta.').waitFor();
    await t.close();
  }

  // --- Capture: unreadable limits are refused; packet rows work from the keyboard ----
  {
    const t = await open('capture', {
      'GET /api/v1/fleet': { nodes: [{ node: 'edge-01' }] },
      'GET /api/v1/capture/status': { active: [{ node: 'edge-01', protocol: 'tcp' }] },
    });
    const { page } = t;
    const frame = Buffer.alloc(20 + 14);
    frame.writeUInt32LE(14, 8);
    frame.writeUInt32LE(14, 12);
    frame.writeUInt8(6, 18);
    await page.routeWebSocket(/\/capture\/ws$/, (ws) => { setTimeout(() => ws.send(frame), 100); });
    await page.locator('select').filter({ hasText: 'select…' }).first().selectOption('edge-01');
    await page.getByRole('button', { name: 'Add node' }).click();
    await page.getByLabel('Protocol').first().selectOption('tcp');
    await page.getByLabel('Port', { exact: true }).fill('44e');
    await page.getByRole('button', { name: 'Start capture' }).click();
    await page.getByText('Port must be a number').first().waitFor();
    assert.ok(!t.sent.some((r) => r.method === 'PUT'), 'a capture with an unreadable port was started');
    await page.getByRole('button', { name: 'Watch', exact: true }).click();
    const row = page.locator('.flowrow.capture');
    await row.focus();
    await page.keyboard.press('Enter');
    assert.equal(await row.getAttribute('aria-expanded'), 'true');
    await t.close();
  }

  // --- Confirmations that can be cancelled -------------------------------------
  {
    const t = await open('security-review', {
      'GET /api/v1/intel/history': { feed: { count: 1, revision: 3 }, revisions: [] },
      'GET /api/v1/security/optimizer': { rules: [], suggestions: [] },
      'GET /api/v1/security/incidents': { result: { items: [] } },
    });
    await t.page.getByLabel('Rollback revision').fill('2');
    await t.page.getByRole('button', { name: 'Rollback revision' }).click();
    await t.page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click();
    await t.page.waitForTimeout(200);
    assert.ok(!t.sent.length, 'a cancelled feed rollback was sent');
    await t.close();
  }
  {
    const t = await open('policies', {
      'GET /api/v1/policies': { items: [] },
      'GET /api/v1/policies/gitops/status': { dir: '/git', autoApply: false, manifests: [{ path: 'a', namespace: 'shop', name: 'web', drifted: true, applied: false, manifest: {}, plan: { risk: 'high' } }] },
    });
    await t.page.getByRole('button', { name: /^Resync/ }).click();
    await t.page.getByRole('dialog').getByText('HIGH risk', { exact: false }).waitFor();
    await t.page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click();
    await t.page.waitForTimeout(200);
    assert.ok(!t.sent.length, 'a cancelled resync was sent');
    await t.close();
  }

  // --- Deny preview: a result does not outlive its proposal ----------------------
  {
    const t = await open('deny-preview', { 'POST /api/v1/ebpf/deny/preview': { hitCount: 3, hits: [] } });
    await t.page.getByRole('button', { name: 'Preview blast radius' }).click();
    await t.page.getByText('LIVE HITS').waitFor();
    await t.page.getByLabel('Value').fill('198.51.100.0/24');
    await t.page.getByText('LIVE HITS').waitFor({ state: 'detached' });
    await t.close();
  }

  // --- A slow answer for an earlier filter is dropped ----------------------------
  {
    const t = await open('netlink', {
      'GET /api/v1/netlink': async (url) => {
        const node = url.searchParams.get('node') || 'all';
        if (node === 'a') await later(700);
        return { events: [{ node: `answer-for-${node}`, kind: 'link' }] };
      },
      'GET /api/v1/netlink/findings': { findings: [] },
    });
    const node = t.page.getByLabel('Node', { exact: false }).first();
    await node.fill('a');
    await node.fill('ab');
    await t.page.waitForTimeout(1000);
    assert.equal(await t.page.getByText('answer-for-a', { exact: true }).count(), 0, 'an old filter answer replaced the new one');
    await t.page.getByText('answer-for-ab', { exact: true }).first().waitFor();
    await t.close();
  }

  await browser.close();
  console.log('safety smoke passed');
})().catch((e) => { console.error(e); process.exit(1); });

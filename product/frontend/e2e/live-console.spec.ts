/**
 * F03 LIVE console browser qualification against the isolated laboratory (TEST DOUBLE upstream).
 * Every request goes to the real MEC04.02 product API through the preview proxy, except the tests named
 * "controlled response", which replace ONE response with page.route to exercise error handling; those are
 * labelled and never touch Registry or chain state.
 */
import { ok } from 'node:assert/strict';
import { apiGet, apiToken, assertTestDoubleBoundary, expect, go, login, password, sha256, test } from './live-helpers';

type Ev = { evidence_id: string; raw_sha256: string; state: string; registry_status: string; manifest: { sha256: string } | null };
type Intent = { intent_id: string; state: string; reason: string | null; upstream_kind: string; genuine_anchor: boolean };
type IntentDetail = Intent & { requalifications: Array<{ requalification_id: string; original_state: string }>; disposition: { product_disposition: string } };

test.beforeAll(async ({ request }) => { await assertTestDoubleBoundary(request); });

test.describe('live-console', () => {
  test('sign-in failure shows a safe message and keeps no credentials', async ({ page, problems }) => {
    await page.goto('/');
    await page.getByLabel('Tenant').fill('lab-alpha');
    await page.getByLabel('Username').fill('f03-nonexistent-user');
    await page.getByLabel('Password').fill('wrong-password-f03');
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByTestId('session-notice')).toContainText('Sign-in failed. Check the tenant, username and password.');
    await expect(page.getByLabel('Password')).toHaveValue('');
    expect(await page.content()).not.toContain('wrong-password-f03');
    expect(problems).toEqual([]);
  });

  test('session token never appears in URL, storage, cookies or the DOM', async ({ page, context, problems }) => {
    let token = '';
    page.on('request', (r) => { const a = r.headers().authorization; if (a?.startsWith('Bearer ')) token = a.slice(7); });
    await login(page, 'custodian');
    await go(page, '#/evidence-vault');
    await expect(page.locator('table').first()).toBeVisible();
    expect(token.length).toBeGreaterThan(10);
    const leak = await page.evaluate((t) => ({
      url: location.href.includes(t), local: JSON.stringify({ ...localStorage }).includes(t), session: JSON.stringify({ ...sessionStorage }).includes(t),
      cookie: document.cookie.includes(t), dom: document.documentElement.outerHTML.includes(t), storageCount: localStorage.length + sessionStorage.length,
    }), token);
    expect(leak).toEqual({ url: false, local: false, session: false, cookie: false, dom: false, storageCount: 0 });
    expect((await context.cookies()).length).toBe(0);
    expect(problems).toEqual([]);
  });

  // F03.01 (C5): six-role matrix recalculated from the MEC05 laboratory grants (custody.read now lists DASH-04).
  const NAV: Record<string, string[]> = {
    custodian: ['DASH-01', 'DASH-02', 'DASH-03', 'DASH-04', 'DASH-09', 'DASH-10', 'DASH-11', 'DASH-12'],
    auditor: ['DASH-01', 'DASH-02', 'DASH-03', 'DASH-04', 'DASH-09', 'DASH-10', 'DASH-11', 'DASH-12', 'DASH-15', 'DASH-16'],
    orgadmin: ['DASH-01', 'DASH-10', 'DASH-11', 'DASH-12', 'DASH-15'],
    platform: ['DASH-12', 'DASH-16'],
    forensic: ['DASH-01', 'DASH-02', 'DASH-03', 'DASH-04', 'DASH-10', 'DASH-11'],
    'collector-01': ['DASH-02'],
  };
  for (const [user, expected] of Object.entries(NAV)) {
    test(`navigation follows server-issued operations (${user})`, async ({ page, problems }) => {
      await login(page, user);
      const live = await page.locator('nav[aria-label="Dashboard sections"] a[data-section]:not([data-integration="BACKEND_UNAVAILABLE"])').evaluateAll((as) => as.map((a) => a.getAttribute('data-section')));
      expect(live).toEqual(expected);
      const off = await page.getByTestId('nav-unconnected').locator('a').evaluateAll((as) => as.map((a) => a.getAttribute('data-section')));
      expect(off).toEqual(['DASH-05', 'DASH-06', 'DASH-07', 'DASH-08', 'DASH-13', 'DASH-14']);
      expect(problems).toEqual([]);
    });
  }

  test('evidence vault list, filter, detail and digests', async ({ page, request, problems }) => {
    const tok = await apiToken(request, 'lab-alpha', 'custodian');
    const items = (await apiGet<{ items: Ev[] }>(request, tok, '/evidence')).items;
    await login(page, 'custodian');
    await go(page, '#/evidence-vault');
    await expect(page.getByText(`${items.length} most recent item(s)`)).toBeVisible();
    const target = items[items.length - 1];
    ok(target, 'The evidence vault fixture must contain an item');
    await page.getByLabel('Search by identifier, source, digest or media type').fill(target.raw_sha256.slice(5, 30));
    await expect(page.locator('table tbody tr')).toHaveCount(items.filter((e) => e.raw_sha256.includes(target.raw_sha256.slice(5, 30))).length);
    await page.locator(`a[href="#/evidence-vault/${target.evidence_id}"]`).click();
    const detail = await apiGet<Ev>(request, tok, `/evidence/${target.evidence_id}`);
    await expect(page.locator(`[data-evidence-id="${target.evidence_id}"]`)).toBeVisible();
    await expect(page.getByText(detail.raw_sha256, { exact: true }).first()).toBeVisible();
    if (detail.manifest) await expect(page.getByText(detail.manifest.sha256, { exact: true }).first()).toBeVisible();
    expect(problems).toEqual([]);
  });

  test('evidence submission with progress, replay and conflict (conflict = controlled response)', async ({ page, problems }) => {
    await login(page, 'forensic');
    await go(page, '#/evidence-vault');
    const bytes = Buffer.from(`F03 browser qualification evidence ${Date.now()}\n`);
    await page.getByLabel('File').setInputFiles({ name: 'f03-sample.txt', mimeType: 'text/plain', buffer: bytes });
    await page.getByLabel('Source identifier').fill('f03-browser-test');
    await page.getByRole('button', { name: 'Submit', exact: true }).click();
    const result = page.getByTestId('submit-result');
    await expect(result).toContainText('Evidence received (HTTP 201)');
    await expect(result).toContainText(sha256(bytes));
    await expect(page.locator('#upload-progress')).toHaveAttribute('value', '100');
    // Same file, same idempotency key: the server answers with the existing item.
    await page.getByRole('button', { name: 'Submit', exact: true }).click();
    await expect(result).toContainText('Replay — existing evidence returned (HTTP 200)');
    await expect(result).toContainText('Yes — no new item was created');
    // Controlled response: the server's 409 replay-conflict contract, to exercise quarantine handling.
    await page.route('**/api/v1/evidence?*', (r) => r.request().method() === 'POST'
      ? r.fulfill({ status: 409, contentType: 'application/json', body: JSON.stringify({ error: { code: 'REPLAY_CONFLICT', message: 'Replay key reused with different bytes.', correlation_id: 'f03ctrl0001', detail: { quarantined_intake_id: '11111111-1111-4111-8111-111111111111', original_evidence_id: '22222222-2222-4222-8222-222222222222' } } }) })
      : r.continue());
    await page.getByRole('button', { name: 'Submit', exact: true }).click();
    await expect(result).toContainText('Replay conflict — quarantined');
    await expect(result).toContainText('11111111');
    expect(problems).toEqual([]);
  });

  test('untrusted evidence metadata renders only as text', async ({ page, problems }) => {
    await login(page, 'forensic');
    await go(page, '#/evidence-vault');
    const payload = '<img src=x onerror="window.__f03xss=1">.html';
    await page.getByLabel('File').setInputFiles({ name: payload, mimeType: 'text/html', buffer: Buffer.from(`<script>window.__f03xss=2</script>${Date.now()}`) });
    await page.getByLabel('Source identifier').fill('f03-xss-probe');
    await page.getByRole('button', { name: 'Submit', exact: true }).click();
    const result = page.getByTestId('submit-result');
    await expect(result).toContainText(/HTTP 20[01]/);
    await result.locator('a[href^="#/evidence-vault/"]').first().click();
    await expect(page.getByText(payload, { exact: true })).toBeVisible();
    expect(await page.evaluate(() => (window as unknown as { __f03xss?: number }).__f03xss)).toBeUndefined();
    expect(await page.locator('main img, main iframe, main object, main embed, main script').count()).toBe(0);
    expect(problems).toEqual([]);
  });

  test('original download is an attachment, never rendered, and its SHA-256 is checked', async ({ page, request, problems }) => {
    const tok = await apiToken(request, 'lab-alpha', 'custodian');
    const items = (await apiGet<{ items: Ev[] }>(request, tok, '/evidence')).items;
    const ev = items[items.length - 1];
    ok(ev, 'The download fixture must contain an item');
    await login(page, 'custodian');
    await go(page, `#/evidence-vault/${ev.evidence_id}`);
    const pagesBefore = page.context().pages().length;
    const [dl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download original (audited)' }).click()]);
    const file = await dl.path();
    const { readFileSync } = await import('node:fs');
    expect(sha256(readFileSync(file!))).toBe(ev.raw_sha256);
    expect(dl.suggestedFilename()).toBe(`${ev.evidence_id}.bin`);
    await expect(page.getByTestId('action-result')).toContainText('matches the recorded digest');
    await expect(page.getByTestId('action-result')).toContainText('does not establish authenticity');
    expect(page.context().pages().length).toBe(pagesBefore);
    expect(await page.locator('main iframe, main object, main embed').count()).toBe(0);
    expect(problems).toEqual([]);
  });

  test('registry intents, assurance dimensions and bindings', async ({ page, request, problems }) => {
    const tok = await apiToken(request, 'lab-alpha', 'custodian');
    const { items } = await apiGet<{ items: Intent[] }>(request, tok, '/registry/intents');
    await login(page, 'custodian');
    await go(page, '#/registry');
    await expect(page.getByText(`${items.length} newest intent(s)`)).toBeVisible();
    await expect(page.getByTestId('upstream-notice')).toContainText('TEST DOUBLE');
    const verified = items.find((i) => i.state === 'VERIFIED')!;
    await go(page, `#/registry/${verified.intent_id}`);
    await expect(page.getByTestId('intent-headline')).toContainText('Simulated commitment (TEST DOUBLE)');
    const dims = page.getByRole('table', { name: 'Per-dimension assurance' });
    await expect(dims.locator('tbody tr')).toHaveCount((await apiGet<{ assurance: unknown[] }>(request, tok, `/registry/intents/${verified.intent_id}`)).assurance.length);
    await expect(page.getByRole('table', { name: 'Chain bindings' }).locator('tbody tr').first()).toContainText('TEST DOUBLE');
    await expect(page.getByTestId('attempts').locator('li').first()).toContainText('DISPATCH');
    expect(problems).toEqual([]);
  });

  test('requalification is a separate linked record; original INVALID retained', async ({ page, request, problems }) => {
    const tok = await apiToken(request, 'lab-alpha', 'custodian');
    const { items } = await apiGet<{ items: Intent[] }>(request, tok, '/registry/intents');
    let target: IntentDetail | null = null;
    for (const i of items.filter((x) => x.state === 'INVALID')) {
      const d = await apiGet<IntentDetail>(request, tok, `/registry/intents/${i.intent_id}`);
      if (d.requalifications.length === 0) { target = d; break; }
    }
    test.skip(!target, 'no unrequalified INVALID intent in this laboratory state');
    await login(page, 'custodian');
    await go(page, `#/registry/${target!.intent_id}`);
    await expect(page.getByTestId('original-observation')).toContainText('Invalid');
    await page.getByRole('button', { name: 'Requalify read-only' }).click();
    await page.getByLabel('Reason').fill('F03 browser qualification: read-only requalification against TEST DOUBLE');
    await page.getByRole('button', { name: 'Requalify', exact: true }).click();
    await expect(page.getByTestId('action-result')).toContainText('Requalification recorded as a new linked record (HTTP 201)');
    await expect(page.getByTestId('requalification')).toHaveCount(1);
    await expect(page.getByTestId('original-observation')).toContainText('Invalid');
    const after = await apiGet<IntentDetail>(request, tok, `/registry/intents/${target!.intent_id}`);
    expect(after.state).toBe('INVALID');
    expect(after.reason).toBe(target!.reason);
    expect(after.requalifications.length).toBe(1);
    expect(after.requalifications[0]?.original_state).toBe('INVALID');
    expect(problems).toEqual([]);
  });

  test('simulated commitments are never shown as genuine', async ({ page, request, problems }) => {
    const tok = await apiToken(request, 'lab-alpha', 'auditor');
    const { items } = await apiGet<{ items: Intent[] }>(request, tok, '/registry/intents');
    expect(items.every((i) => !i.genuine_anchor)).toBe(true);
    await login(page, 'auditor');
    for (const h of ['#/command', '#/evidence-vault', '#/registry', ...items.slice(0, 8).map((i) => `#/registry/${i.intent_id}`)]) {
      await go(page, h);
      await page.waitForLoadState('networkidle');
      expect(await page.locator('[data-assurance-class="GENUINE_VERIFIED"]').count(), h).toBe(0);
      await expect(page.getByText('Confirmed commitment (genuine laboratory)')).toHaveCount(0);
    }
    expect(problems).toEqual([]);
  });

  test('package lifecycle: prepare, server-side separation of duties, approve, verify, download', async ({ page, request, problems }) => {
    const ctok = await apiToken(request, 'lab-alpha', 'custodian');
    const items = (await apiGet<{ items: Ev[] }>(request, ctok, '/evidence')).items.filter((e) => e.state === 'PUBLISHED');
    const ev = items[0];
    ok(ev, 'The package fixture must contain published evidence');
    await login(page, 'custodian');
    await go(page, `#/evidence-vault/${ev.evidence_id}`);
    await page.getByRole('button', { name: 'Prepare verification package' }).click();
    await expect(page.getByTestId('action-result')).toContainText('Package prepared (HTTP 201)');
    const href = await page.getByTestId('action-result').locator('a[href^="#/independent-verification/"]').getAttribute('href');
    const pkgId = href!.split('/').pop()!;
    await go(page, `#/independent-verification/${pkgId}`);
    await expect(page.getByRole('button', { name: /Approve/ })).toHaveCount(0); // custodian lacks package.approve
    const sod = await request.post(`/api/v1/packages/${pkgId}/approve`, { headers: { Authorization: `Bearer ${ctok}` } });
    // The server enforces this independently of the console. Resource-scoped denials use the product's
    // uniform 404 (a denied resource is indistinguishable from a missing one), so assert denial + no effect.
    expect([403, 404]).toContain(sod.status());
    expect((await apiGet<{ state: string; approved_by: string | null }>(request, ctok, `/packages/${pkgId}`)).approved_by).toBeNull();
    await page.getByRole('button', { name: 'Sign out' }).click();
    await login(page, 'orgadmin');
    await go(page, `#/independent-verification/${pkgId}`);
    await page.getByRole('button', { name: 'Approve (separation of duties)' }).click();
    await expect(page.getByTestId('action-result')).toContainText('Package approved');
    await page.getByRole('button', { name: 'Sign out' }).click();
    await login(page, 'auditor');
    await go(page, `#/independent-verification/${pkgId}`);
    await page.getByRole('button', { name: 'Run verifier (diagnostic)' }).click();
    await expect(page.getByTestId('run-headline')).toContainText('Verified — simulated anchor (TEST DOUBLE)', { timeout: 60_000 });
    await expect(page.locator('[data-testid=run-report] [data-assurance-class]').first()).toHaveAttribute('data-assurance-class', 'SIMULATED_VERIFIED');
    await expect(page.getByRole('table', { name: /Required checks/ }).locator('tbody tr').first()).toBeVisible();
    expect(await page.content()).not.toContain('/var/tmp');
    await page.getByRole('button', { name: 'Sign out' }).click();
    await login(page, 'custodian');
    await go(page, `#/independent-verification/${pkgId}`);
    const [dl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download package' }).click()]);
    const pkg = await apiGet<{ package_sha256: string }>(request, ctok, `/packages/${pkgId}`);
    const { readFileSync } = await import('node:fs');
    expect(sha256(readFileSync((await dl.path())!))).toBe(pkg.package_sha256);
    await expect(page.getByTestId('action-result')).toContainText('does not establish authenticity');
    expect(problems).toEqual([]);
  });

  test('audit chain status and entries', async ({ page, problems }) => {
    await login(page, 'auditor');
    await go(page, '#/audit');
    await expect(page.getByTestId('audit-chain')).toContainText('Audit hash chain verified by the server');
    await expect(page.getByRole('table', { name: 'Audit entries' }).locator('tbody tr').first()).toBeVisible();
    // F03.01 (C2): the filter is applied by the server, not over a browser window.
    const req = page.waitForRequest((r) => r.url().includes('/api/v1/audit?') && r.url().includes('action_prefix=auth.login'));
    await page.getByLabel('Action prefix').fill('auth.login');
    await page.getByRole('button', { name: 'Apply' }).click();
    await req;
    await expect(page.getByRole('table', { name: 'Audit entries' }).locator('tbody tr').first()).toContainText('auth.login');
    const actions = await page.getByRole('table', { name: 'Audit entries' }).locator('tbody tr td:nth-child(3)').allTextContents();
    expect(actions.length).toBeGreaterThan(0);
    expect(new Set(actions)).toEqual(new Set(['auth.login']));
    expect(problems).toEqual([]);
  });

  test('users and effective operations', async ({ page, request, problems }) => {
    // F03.01: the MEC05 laboratory adds forensic-2 and custodian-2; the expected count comes from the API, not a constant.
    const users = (await apiGet<{ items: unknown[] }>(request, await apiToken(request, 'lab-alpha', 'orgadmin'), '/users')).items;
    expect(users.length).toBe(8);
    await login(page, 'orgadmin');
    await go(page, '#/users-and-roles');
    await expect(page.getByTestId('effective-operations')).toContainText('package.approve');
    await expect(page.getByRole('table', { name: 'Principals' }).locator('tbody tr')).toHaveCount(users.length);
    expect(problems).toEqual([]);
  });

  test('system health shows upstream kind and pins', async ({ page, problems }) => {
    await login(page, 'platform');
    await go(page, '#/system-health');
    await expect(page.locator('[data-dependency=registry]')).toContainText('Up — TEST DOUBLE');
    await expect(page.locator('[data-dependency=chain_trust]')).toContainText('Pinned');
    await expect(page.getByTestId('upstream-notice')).toContainText('TEST DOUBLE');
    expect(problems).toEqual([]);
  });

  test('command shows only live counts and labels missing summaries', async ({ page, request, problems }) => {
    const tok = await apiToken(request, 'lab-alpha', 'custodian');
    const items = (await apiGet<{ items: Ev[] }>(request, tok, '/evidence')).items;
    await login(page, 'custodian');
    await go(page, '#/command');
    await expect(page.getByTestId('evidence-count')).toContainText(String(items.length));
    await expect(page.getByTestId('command-missing')).toContainText('No aggregate or per-dimension trust value is shown');
    expect(problems).toEqual([]);
  });

  test('provenance lineage uses only stored identifiers', async ({ page, request, problems }) => {
    const tok = await apiToken(request, 'lab-alpha', 'custodian');
    const items = (await apiGet<{ items: Ev[] }>(request, tok, '/evidence')).items;
    const sample = items.at(-1);
    ok(sample, 'The lineage fixture must contain an evidence item');
    const ev = await apiGet<{ evidence_id: string; manifest: unknown; batch: unknown; registry_intents: unknown[] }>(
      request, tok, `/evidence/${sample.evidence_id}`);
    await login(page, 'custodian');
    await go(page, `#/evidence-provenance/${ev.evidence_id}?view=lineage`);
    const kinds = await page.getByTestId('lineage').locator('[data-node-kind]').evaluateAll((ls) => ls.map((l) => l.getAttribute('data-node-kind')));
    expect(kinds.slice(0, 3)).toEqual(['EVIDENCE', 'SOURCE', 'MANIFEST']);
    expect(kinds.filter((k) => k === 'REGISTRY_INTENT').length).toBe(ev.registry_intents.length);
    await expect(page.getByRole('table', { name: 'Lineage edges' }).locator('tbody tr')).toHaveCount(kinds.length - 1);
    expect(problems).toEqual([]);
  });

  test('reports lists packages only and labels missing report types', async ({ page, problems }) => {
    await login(page, 'orgadmin');
    await go(page, '#/reports');
    await expect(page.locator('main [data-integration=PARTIALLY_INTEGRATED]')).toContainText('Some functions of this section are not available in this version.');
    await page.locator('main [data-integration=PARTIALLY_INTEGRATED]').getByRole('button', { name: 'About this version' }).click();
    await expect(page.getByTestId('about-version').locator('[data-section="DASH-11"]')).toContainText('Incident, trust and audit reports are not available.');
    await page.getByRole('button', { name: 'Close dialog' }).click();
    await expect(page.getByRole('table', { name: 'Verification packages' })).toBeVisible();
    expect(problems).toEqual([]);
  });

  test('unconnected sections show no data and state the dependency', async ({ page, problems }) => {
    await login(page, 'auditor');
    for (const slug of ['incident-management', 'soc', 'threat-intelligence', 'artificial-intelligence', 'assets', 'organizations']) {
      await go(page, `#/${slug}`);
      await expect(page.getByTestId('unconnected-section')).toBeVisible();
      await expect(page.locator('main [data-integration=BACKEND_UNAVAILABLE]')).toBeVisible();
      expect(await page.locator('main table').count(), slug).toBe(0);
      const link = page.getByRole('link', { name: /design preview \(synthetic data\)/ });
      await expect(link).toHaveAttribute('href', `/fixture.html#/${slug}`);
      await expect(link).toHaveAttribute('target', '_blank');
    }
    expect(problems).toEqual([]);
  });

  test('fixture console is labelled synthetic, separate from the live console, and never calls the product API', async ({ page, problems }) => {
    const calls: string[] = [];
    page.on('request', (r) => { if (r.url().includes('/api/')) calls.push(r.url()); });
    await page.goto('/fixture.html#/command');
    await expect(page.getByTestId('mock-banner')).toContainText('MOCK MODE — synthetic data only');
    await expect(page.getByTestId('mock-banner')).toContainText('Not connected');
    expect(await page.title()).toContain('synthetic');
    for (const slug of ['evidence-vault', 'registry', 'chain-of-custody', 'soc']) {
      await page.evaluate((h) => { window.location.hash = h; }, `/${slug}`);
      await expect(page.getByTestId('mock-banner')).toBeVisible();
    }
    expect(calls).toEqual([]);
    await page.goto('/');
    await expect(page.getByLabel('Tenant')).toBeVisible();
    await expect(page.getByTestId('mock-banner')).toHaveCount(0);
    expect(problems).toEqual([]);
  });

  test('direct navigation to an unauthorized section makes no request', async ({ page, problems }) => {
    await login(page, 'collector-01');
    const calls: string[] = [];
    page.on('request', (r) => { if (r.url().includes('/api/')) calls.push(r.url()); });
    await go(page, '#/audit');
    await expect(page.getByTestId('not-authorized')).toContainText('Not authorized for your role');
    await go(page, '#/system-health');
    await expect(page.getByTestId('not-authorized')).toBeVisible();
    expect(calls).toEqual([]);
    expect(problems).toEqual([]);
  });

  test('logout revokes the session server-side and clears tenant data', async ({ page, request, problems }) => {
    let token = '';
    page.on('request', (r) => { const a = r.headers().authorization; if (a?.startsWith('Bearer ')) token = a.slice(7); });
    await login(page, 'custodian');
    await go(page, '#/evidence-vault');
    await expect(page.locator('table').first()).toBeVisible();
    await page.getByRole('button', { name: 'Sign out' }).click();
    await expect(page.getByTestId('session-notice')).toContainText('Cached data for the previous session was cleared');
    const r = await request.get('/api/v1/auth/me', { headers: { Authorization: `Bearer ${token}` } });
    expect(r.status()).toBe(401);
    expect(await page.locator('table').count()).toBe(0);
    expect(problems).toEqual([]);
  });

  test('expired or revoked session (controlled 401) returns to sign-in', async ({ page, problems }) => {
    await login(page, 'custodian');
    await page.route('**/api/v1/registry/intents', (r) => r.fulfill({ status: 401, contentType: 'application/json', headers: { 'www-authenticate': 'Bearer' }, body: JSON.stringify({ error: { code: 'UNAUTHENTICATED', message: 'Authentication is required.', correlation_id: 'f03ctrl0401' } }) }));
    await go(page, '#/registry');
    await expect(page.getByTestId('session-notice')).toContainText('expired or was revoked');
    await expect(page.getByLabel('Tenant')).toBeVisible();
    expect(problems).toEqual([]);
  });

  test('tenant isolation: cross-tenant identifiers are not visible and caches are cleared', async ({ page, request, problems }) => {
    const atok = await apiToken(request, 'lab-alpha', 'custodian');
    const alpha = (await apiGet<{ items: Ev[] }>(request, atok, '/evidence')).items;
    await login(page, 'custodian');
    await go(page, '#/evidence-vault');
    await expect(page.locator('table tbody tr').first()).toBeVisible();
    await page.getByRole('button', { name: 'Sign out' }).click();
    await login(page, 'custodian', 'lab-bravo');
    await expect(page.getByTestId('tenant')).toHaveText('lab-bravo');
    await go(page, '#/evidence-vault');
    await page.waitForLoadState('networkidle');
    const html = await page.content();
    for (const e of alpha) expect(html).not.toContain(e.evidence_id.slice(0, 8));
    const alphaItem = alpha[0];
    ok(alphaItem, 'The tenant isolation fixture must contain evidence in the first tenant');
    await go(page, `#/evidence-vault/${alphaItem.evidence_id}`);
    await expect(page.getByText('Not found in your tenant')).toBeVisible();
    expect(problems).toEqual([]);
  });

  test('malformed API responses are rejected without partial rendering (controlled response)', async ({ page, problems }) => {
    await login(page, 'custodian');
    await page.route('**/api/v1/evidence', (r) => r.request().method() === 'GET'
      ? r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: [{ evidence_id: 'not-a-uuid', raw_sha256: '<b>x</b>' }] }) }) : r.continue());
    await go(page, '#/evidence-vault');
    await expect(page.getByText('Response rejected')).toBeVisible();
    await expect(page.getByText(/items\[0\]\.evidence_id: expected UUID/)).toBeVisible();
    expect(await page.locator('main table').count()).toBe(0);
    expect(await page.locator('main b').count()).toBe(0);
    expect(problems).toEqual([]);
  });

  test('backend unavailable: bounded GET retries and no automatic POST retry (controlled response)', async ({ page, request, problems }) => {
    const tok = await apiToken(request, 'lab-alpha', 'custodian');
    const ev = (await apiGet<{ items: Ev[] }>(request, tok, '/evidence')).items[0];
    ok(ev, 'The transport failure fixture must contain evidence');
    await login(page, 'custodian');
    let gets = 0;
    await page.route('**/api/v1/packages', (r) => { gets++; return r.abort('connectionrefused'); });
    await go(page, '#/independent-verification');
    await expect(page.getByText('The product service did not respond. No cached or substitute data is shown.')).toBeVisible();
    await expect(page.getByTestId('mock-banner')).toHaveCount(0);
    expect(await page.locator('main table').count()).toBe(0);
    expect(gets).toBe(3);
    await go(page, `#/evidence-vault/${ev.evidence_id}`);
    let posts = 0;
    await page.route('**/api/v1/evidence/*/packages', (r) => { posts++; return r.abort('connectionreset'); });
    await page.getByRole('button', { name: 'Prepare verification package' }).click();
    await expect(page.getByTestId('action-result')).toContainText('may or may not have completed');
    await page.waitForTimeout(1200);
    expect(posts).toBe(1);
    expect(problems.filter((p) => !p.includes('net::ERR_'))).toEqual([]);
    problems.length = 0;
  });

  test('loading state is shown while a request is pending (controlled delay)', async ({ page, problems }) => {
    await login(page, 'auditor');
    await page.route('**/api/v1/audit**', async (r) => { await new Promise((res) => setTimeout(res, 1500)); await r.continue(); });
    await go(page, '#/audit');
    await expect(page.getByRole('status', { name: /Loading audit entries/ }).or(page.getByText('Loading audit entries'))).toBeVisible();
    await expect(page.getByTestId('audit-chain')).toBeVisible({ timeout: 10_000 });
    expect(problems).toEqual([]);
  });
});

test.describe('live-console accessibility and layout', () => {
  test('keyboard: skip link, navigation and dialog focus management', async ({ page, request, problems }) => {
    const tok = await apiToken(request, 'lab-alpha', 'custodian');
    const ev = (await apiGet<{ items: Ev[] }>(request, tok, '/evidence')).items.find((e) => e.state === 'PUBLISHED')!;
    await login(page, 'custodian');
    await page.keyboard.press('Tab');
    await expect(page.getByRole('link', { name: 'Skip to main content' })).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.locator('main#main')).toBeFocused();
    await page.locator('nav[aria-label="Dashboard sections"] a[data-section="DASH-09"]').first().focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('h1')).toHaveText('Registry');
    await expect(page.locator('#page-title')).toBeFocused();
    await go(page, `#/evidence-vault/${ev.evidence_id}`);
    const opener = page.getByRole('button', { name: 'Request Registry commitment' });
    await opener.focus();
    await page.keyboard.press('Enter');
    const dialog = page.getByRole('dialog', { name: 'Request a Registry commitment?' });
    await expect(dialog).toBeVisible();
    expect(await dialog.evaluate((d) => d.contains(document.activeElement))).toBe(true);
    for (let i = 0; i < 6; i++) { await page.keyboard.press('Tab'); expect(await dialog.evaluate((d) => d.contains(document.activeElement))).toBe(true); }
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    await expect(opener).toBeFocused();
    expect(problems).toEqual([]);
  });

  test('semantics: one h1, named controls, text status labels, captioned tables', async ({ page, problems }) => {
    await login(page, 'auditor');
    // F03.01 adds the MEC05 views (custody, examinations, provenance landing) to the targeted semantics check.
    for (const slug of ['command', 'evidence-vault', 'registry', 'independent-verification', 'audit', 'users-and-roles', 'system-health', 'soc', 'chain-of-custody', 'evidence-vault?view=examinations', 'evidence-provenance']) {
      await go(page, `#/${slug}`);
      await page.waitForLoadState('networkidle');
      const r = await page.evaluate(() => {
        const main = document.querySelector('main')!;
        const name = (el: Element) => (el.getAttribute('aria-label') || (el.id && document.querySelector(`label[for="${el.id}"]`)?.textContent) || el.closest('label')?.textContent || (el as HTMLElement).innerText || el.getAttribute('title') || '').trim();
        return {
          h1: document.querySelectorAll('h1').length,
          unnamedControls: [...main.querySelectorAll('input,select,textarea,button')].filter((e) => !name(e)).map((e) => e.outerHTML.slice(0, 80)),
          uncaptionedTables: [...main.querySelectorAll('table')].filter((t) => !t.querySelector('caption')?.textContent?.trim()).length,
          emptyStatus: [...main.querySelectorAll('[data-token],[data-status]')].filter((e) => !(e as HTMLElement).innerText.trim()).length,
          imgsWithoutAlt: [...document.querySelectorAll('img')].filter((i) => !i.hasAttribute('alt')).length,
        };
      });
      expect(r, slug).toEqual({ h1: 1, unnamedControls: [], uncaptionedTables: 0, emptyStatus: 0, imgsWithoutAlt: 0 });
    }
    expect(problems).toEqual([]);
  });

  test('contrast: rendered text meets WCAG AA against its effective background', async ({ page, problems }) => {
    await login(page, 'auditor');
    const failures: string[] = [];
    for (const slug of ['evidence-vault', 'registry', 'audit', 'system-health', 'chain-of-custody', 'evidence-vault?view=examinations', 'evidence-provenance']) {
      await go(page, `#/${slug}`);
      await page.waitForLoadState('networkidle');
      const f = await page.evaluate(() => {
        const parse = (color: string) => {
          const match = color.match(/rgba?\(([^)]+)\)/)?.[1];
          if (!match) return null;
          const [r, g, b, a = 1] = match.split(/[ ,/]+/).filter(Boolean).map(Number);
          if (r === undefined || g === undefined || b === undefined || ![r, g, b, a].every(Number.isFinite)) {
            throw new Error(`Invalid computed RGB color: ${color}`);
          }
          return { r, g, b, a };
        };
        const lum = (c: { r: number; g: number; b: number }) => { const f = (v: number) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }; return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b); };
        const bgOf = (el: Element | null): { r: number; g: number; b: number } => {
          const layers: Array<{ r: number; g: number; b: number; a: number }> = [];
          for (let e = el; e; e = e.parentElement) { const c = parse(getComputedStyle(e).backgroundColor); if (c && c.a > 0) { layers.push(c); if (c.a >= 1) break; } }
          let out = { r: 10, g: 16, b: 28 };
          for (const l of layers.reverse()) out = { r: l.r * l.a + out.r * (1 - l.a), g: l.g * l.a + out.g * (1 - l.a), b: l.b * l.a + out.b * (1 - l.a) };
          return out;
        };
        const bad: string[] = [];
        const walker = document.createTreeWalker(document.querySelector('main')!, NodeFilter.SHOW_TEXT);
        const seen = new Set<Element>();
        for (let n = walker.nextNode(); n; n = walker.nextNode()) {
          const el = n.parentElement; if (!el || seen.has(el) || !n.textContent?.trim()) continue; seen.add(el);
          const cs = getComputedStyle(el); if (cs.visibility === 'hidden' || cs.display === 'none' || el.closest('.sr-only') || el.getClientRects().length === 0) continue;
          const fg = parse(cs.color); if (!fg) continue;
          const bg = bgOf(el); const fgc = { r: fg.r * fg.a + bg.r * (1 - fg.a), g: fg.g * fg.a + bg.g * (1 - fg.a), b: fg.b * fg.a + bg.b * (1 - fg.a) };
          const L1 = lum(fgc), L2 = lum(bg); const ratio = (Math.max(L1, L2) + 0.05) / (Math.min(L1, L2) + 0.05);
          const large = parseFloat(cs.fontSize) >= 24 || (parseFloat(cs.fontSize) >= 18.66 && Number(cs.fontWeight) >= 700);
          if (ratio < (large ? 3 : 4.5)) bad.push(`${ratio.toFixed(2)} "${n.textContent.trim().slice(0, 30)}"`);
        }
        return bad;
      });
      failures.push(...f.map((x) => `${slug}: ${x}`));
    }
    expect(failures).toEqual([]);
    expect(problems).toEqual([]);
  });

  for (const vp of [{ name: 'desktop', width: 1440, height: 900 }, { name: 'tablet', width: 834, height: 1112 }, { name: 'mobile', width: 390, height: 844 }, { name: 'reflow-320', width: 320, height: 640 }]) {
    test(`responsive: no page-level horizontal overflow (${vp.name})`, async ({ page, problems }) => {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await login(page, 'auditor');
      for (const slug of ['command', 'evidence-vault', 'registry', 'independent-verification', 'audit', 'system-health', 'soc', 'chain-of-custody', 'evidence-vault?view=examinations', 'evidence-provenance']) {
        await go(page, `#/${slug}`);
        await page.waitForLoadState('networkidle');
        const { scroll, client } = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }));
        expect(scroll, `${slug} @ ${vp.width}px`).toBeLessThanOrEqual(client + 1);
      }
      if (vp.width < 1024) {
        await page.getByRole('button', { name: 'Open navigation' }).click();
        await expect(page.getByRole('dialog', { name: 'Navigation' })).toBeVisible();
        await page.keyboard.press('Escape');
        await expect(page.getByRole('dialog', { name: 'Navigation' })).toHaveCount(0);
      }
      expect(problems).toEqual([]);
    });
  }
});

/** Silence unused helper import in case of skips. */
void password;

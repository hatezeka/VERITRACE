/**
 * F03.01 MEC05 integration — browser qualification against the isolated laboratory (MEC05 ce489385, TEST DOUBLE
 * upstream). Covers F03_MEC05_INTEGRATION_REQUIREMENTS.md §5.3. Setup data is created through the real product API;
 * the tests named "controlled response" replace ONE response with page.route to exercise a presentation rule and
 * never touch Registry or chain state. No genuine external write is possible: assertTestDoubleBoundary refuses a
 * backend that declares a genuine upstream.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import type { APIRequestContext, Page } from '@playwright/test';
import { apiGet, apiToken, assertTestDoubleBoundary, expect, go, login, sha256, test } from './live-helpers';

const CONTRACT = fileURLToPath(new URL('../src/live/api/__contract__/mec05', import.meta.url));
/** The verified tone is the only one that uses the st-verified text colour (StatusBadge TONE_CLASS). */
const VERIFIED = '.text-st-verified';
const auth = (t: string) => ({ Authorization: `Bearer ${t}` });
const uid = () => crypto.randomUUID();

async function post<T>(request: APIRequestContext, tok: string, p: string, data?: unknown, headers: Record<string, string> = {}): Promise<{ status: number; body: T }> {
  const r = await request.post(`/api/v1${p}`, { headers: { ...auth(tok), ...headers }, ...(data === undefined ? {} : { data }) });
  return { status: r.status(), body: await r.json() as T };
}
async function newEvidence(request: APIRequestContext, tok: string): Promise<{ evidence_id: string; raw_sha256: string }> {
  const bytes = Buffer.from(`F03.01 synthetic laboratory evidence ${uid()}`);
  const r = await request.post(`/api/v1/evidence?source_id=f0301-e2e&media_type=text/plain&filename=f0301.txt`, { headers: { ...auth(tok), 'Idempotency-Key': uid(), 'Content-Type': 'text/plain' }, data: bytes });
  expect(r.status()).toBe(201);
  return await r.json() as { evidence_id: string; raw_sha256: string };
}
type Exam = { examination_id: string; revision: number; status: string; runs: Array<{ run_id: string }>; derived_artifacts: Array<{ derived_id: string; sha256: string }> };
async function runningExamination(request: APIRequestContext, tok: string, evidenceId: string): Promise<Exam> {
  const ex = (await post<Exam>(request, tok, '/forensics/examinations', { title: `F03.01 e2e ${uid().slice(0, 8)}`, purpose: 'Browser qualification in the isolated laboratory' }, { 'Idempotency-Key': uid() })).body;
  const scoped = (await post<Exam>(request, tok, `/forensics/examinations/${ex.examination_id}/evidence`, { evidence_id: evidenceId })).body;
  return (await post<Exam>(request, tok, `/forensics/examinations/${ex.examination_id}/transitions`, { to_status: 'RUNNING', expected_revision: scoped.revision, reason: 'Start browser qualification run' })).body;
}
async function tab(page: Page, name: RegExp) { await page.getByRole('tab', { name }).click(); }

test.beforeAll(async ({ request }) => { await assertTestDoubleBoundary(request); });

test.describe('mec05-console', () => {
  test('forensic examination lifecycle (create, replay, idempotency conflict, scope, run, reproduce, finding, derived, timeline, export)', async ({ page, request, problems }) => {
    const tok = await apiToken(request, 'lab-alpha', 'forensic');
    const ev = await newEvidence(request, tok);
    await login(page, 'forensic');
    await go(page, '#/evidence-vault?view=examinations');
    await expect(page.getByTestId('vault-subnav')).toBeVisible();
    await expect(page.getByTestId('placement-note')).toContainText('Examinations are separate from incident cases.');
    // create → 201; same form (same key) again → 200 replay; same key, different body → 409
    const title = `F03.01 browser exam ${uid().slice(0, 8)}`;
    await page.getByLabel('Title').fill(title);
    await page.getByLabel('Purpose').fill('Browser qualification of the MEC05 integration');
    await page.getByRole('button', { name: 'Register examination' }).click();
    await expect(page.getByTestId('exam-create-result')).toContainText('Examination registered (HTTP 201)');
    await page.getByRole('button', { name: 'Register examination' }).click();
    await expect(page.getByTestId('exam-create-result')).toContainText('Replay — existing examination returned (HTTP 200)');
    await page.getByLabel('Title').fill(`${title} changed`);
    await page.getByRole('button', { name: 'Register examination' }).click();
    await expect(page.getByTestId('exam-create-result')).toContainText('Idempotency key already used (HTTP 409)');
    const list = (await apiGet<{ items: Array<{ examination_id: string; title: string }> }>(request, tok, '/forensics/examinations')).items;
    expect(list.filter((x) => x.title === title).length).toBe(1);
    const eid = list.find((x) => x.title === title)!.examination_id;
    await go(page, `#/evidence-vault/${eid}?view=examinations`);
    await expect(page.getByTestId('exam-status')).toContainText('Proposed');
    // scope with fixed digest, then RUNNING
    await page.getByLabel('Add evidence (evidence id)').fill(ev.evidence_id);
    await page.getByRole('button', { name: 'Add to scope' }).click();
    await expect(page.getByRole('table', { name: 'Evidence scope' })).toContainText(ev.raw_sha256.slice(0, 10));
    await page.getByLabel('New status').selectOption('RUNNING');
    await page.getByLabel('Note (at least 10 characters)').fill('Begin browser qualification');
    await page.getByRole('button', { name: /^Apply \(revision/ }).click();
    await expect(page.getByTestId('exam-status')).toContainText('Running');
    // run + reproduce
    await tab(page, /^Runs/);
    await page.getByRole('button', { name: 'Start run' }).click();
    await expect(page.getByRole('table', { name: 'Tool observations' })).toBeVisible();
    await expect(page.getByRole('table', { name: 'Tool observations' })).toContainText('TOOL_OBSERVATION');
    await page.getByRole('button', { name: 'Reproduce selected run' }).click();
    await expect(page.getByText('Reproduced (same output digest)').first()).toBeVisible();
    // finding never verified
    const run = (await apiGet<Exam>(request, tok, `/forensics/examinations/${eid}`)).runs[0]!;
    const detail = await apiGet<{ observations: Array<{ observation_id: string }> }>(request, tok, `/forensics/examinations/${eid}/runs/${run.run_id}`);
    await tab(page, /^Findings/);
    await page.getByLabel('Statement').fill('The artifact contains the marker text recorded by the tool.');
    await page.getByLabel('Uncertainty').fill('Single laboratory run with an unvalidated tool.');
    await page.getByLabel('Supporting references').fill(`observation:${detail.observations[0]!.observation_id}`);
    await page.getByRole('button', { name: 'Record finding' }).click();
    const finding = page.getByTestId('findings').locator('li').first();
    await expect(finding).toContainText('not verified');
    await expect(finding).toHaveAttribute('data-finding-tone', 'pending');
    expect(await page.getByTestId('findings').locator(VERIFIED).count()).toBe(0);
    // derived upload + checksum-agreement download
    await tab(page, /^Derived/);
    const file = path.join(os.tmpdir(), `f0301-derived-${uid()}.bin`);
    fs.writeFileSync(file, Buffer.from(`derived bytes ${uid()}`));
    await page.getByLabel('File').setInputFiles(file);
    await page.getByLabel('Transformation').fill('extract');
    await page.getByLabel('Purpose').fill('browser qualification');
    await page.getByLabel('Tool name').fill('f0301-e2e');
    await page.getByLabel('Tool version').fill('1');
    await page.getByRole('button', { name: 'Register', exact: true }).click();
    await expect(page.getByText('Derived artifact registered')).toBeVisible();
    const uploadedSha = sha256(fs.readFileSync(file));
    const row = page.getByRole('table', { name: 'Derived artifacts' }).locator('tr', { hasText: uploadedSha.slice(0, 10) });
    const [dl] = await Promise.all([page.waitForEvent('download'), row.getByRole('button', { name: /Save/ }).click()]);
    expect(sha256(fs.readFileSync(await dl.path()))).toBe(uploadedSha);
    await expect(page.getByText(/This is checksum agreement only\. Both values come from the same server, so it does not establish authenticity/)).toBeVisible();
    // timeline preview is labelled; publish creates a revision
    await tab(page, /^Timeline/);
    await expect(page.getByTestId('timeline-preview-label')).toContainText('Computed preview');
    await page.getByRole('button', { name: 'Publish a new revision' }).click();
    await expect(page.getByText(/Timeline revision \d+ published/)).toBeVisible();
    // export (no original bytes) and history
    await tab(page, /^Export and history/);
    const [exp] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download export (JSON)' }).click()]);
    const doc = JSON.parse(fs.readFileSync(await exp.path(), 'utf8')) as { export: { schema: string; contains_original_bytes: boolean }; export_sha256: string };
    expect(doc.export.schema).toBe('veritrace.forensic-examination-export/v1');
    expect(doc.export.contains_original_bytes).toBe(false);
    await expect(page.getByText('The export contains no original evidence bytes')).toBeVisible();
    await expect(page.getByRole('table', { name: 'Examination history' })).toContainText('forensic.create');
    // "examinations using this evidence" from the evidence item
    await go(page, `#/evidence-vault/${ev.evidence_id}`);
    await expect(page.getByTestId('exams-for-evidence')).toContainText(title);
    expect(problems).toEqual([]);
  });

  test('stale revision 409 and reviewer is not an examiner', async ({ page, request, problems }) => {
    const tok = await apiToken(request, 'lab-alpha', 'forensic');
    const ex = await runningExamination(request, tok, (await newEvidence(request, tok)).evidence_id);
    await login(page, 'forensic');
    await go(page, `#/evidence-vault/${ex.examination_id}?view=examinations`);
    await expect(page.getByTestId('exam-revision')).toHaveText(String(ex.revision));
    // someone else changes the examination after it was displayed
    expect((await post(request, tok, `/forensics/examinations/${ex.examination_id}/transitions`, { to_status: 'PAUSED', expected_revision: ex.revision, reason: 'Paused by another examiner' })).status).toBe(200);
    let posts = 0;
    page.on('request', (r) => { if (r.method() === 'POST' && r.url().includes('/transitions')) posts++; });
    await page.getByLabel('New status').selectOption('COMPLETED');
    await page.getByLabel('Note (at least 10 characters)').fill('Completing on a stale view');
    await page.getByRole('button', { name: /^Apply \(revision/ }).click();
    await expect(page.getByText('Changed by someone else (HTTP 409)')).toBeVisible();
    await expect(page.getByText('nothing is retried automatically').first()).toBeVisible();
    await page.waitForTimeout(800);
    expect(posts).toBe(1);
    await expect(page.getByTestId('exam-status')).toContainText('Paused');
    // complete it, then: an examiner cannot review (no forensic.review; server refuses); a custodian (non-examiner) can
    const cur = await apiGet<Exam>(request, tok, `/forensics/examinations/${ex.examination_id}`);
    const done = (await post<Exam>(request, tok, `/forensics/examinations/${ex.examination_id}/transitions`, { to_status: 'FAILED', expected_revision: cur.revision, reason: 'Stopped for qualification' })).body;
    await go(page, '#/command');
    await go(page, `#/evidence-vault/${ex.examination_id}?view=examinations`);
    await expect(page.getByTestId('exam-status')).toContainText('pending independent review');
    await expect(page.getByText(/No transition is available to your role from FAILED/)).toBeVisible();
    const tok2 = await apiToken(request, 'lab-alpha', 'forensic-2');
    expect((await post(request, tok2, `/forensics/examinations/${ex.examination_id}/transitions`, { to_status: 'REVIEWED', expected_revision: done.revision, reason: 'Examiner trying to review' })).status).toBe(404);
    await login(page, 'custodian');
    await go(page, `#/evidence-vault/${ex.examination_id}?view=examinations`);
    await page.getByLabel('New status').selectOption('REVIEWED');
    await page.getByLabel('Note (at least 10 characters)').fill('Independent review by a non-examiner');
    await page.getByRole('button', { name: /^Apply \(revision/ }).click();
    await expect(page.getByTestId('exam-status')).toContainText('Reviewed (independent reviewer)');
    expect(await page.getByTestId('exam-status').locator(VERIFIED).count()).toBe(0);
    expect(problems).toEqual([]);
  });

  test('projection with PARTIAL truncation reasons, conflicted edge and table alternative', async ({ page, request, problems }) => {
    const ftok = await apiToken(request, 'lab-alpha', 'forensic');
    const ev = await newEvidence(request, ftok);
    const ex = await runningExamination(request, ftok, ev.evidence_id);
    await post(request, ftok, `/forensics/examinations/${ex.examination_id}/runs`, {});
    const ctok = await apiToken(request, 'lab-alpha', 'custodian');
    const node = await apiGet<{ node_id: string }>(request, ctok, `/provenance/lookup?type=EVIDENCE&key=${ev.evidence_id}`);
    const g = await apiGet<{ edges: Array<{ edge_id: string }> }>(request, ctok, `/provenance/nodes/${node.node_id}/graph?direction=reverse`);
    expect(g.edges.length).toBeGreaterThan(0);
    expect((await post(request, ftok, `/provenance/edges/${g.edges[0]!.edge_id}/disputes`, { reason: 'F03.01 browser dispute' })).status).toBe(201);
    await login(page, 'custodian');
    await go(page, `#/evidence-provenance/${ev.evidence_id}`);
    await expect(page.getByTestId('provenance-subnav')).toBeVisible();
    await expect(page.getByTestId('projection-completeness')).toContainText('Complete within the requested budget');
    await expect(page.getByTestId('engine-g-canvas').locator('canvas').first()).toBeVisible();
    await expect(page.getByTestId('projection-sha')).toBeVisible();
    await expect(page.getByTestId('open-decisions')).toContainText('OD-G-');
    await tab(page, /^Table/);
    await expect(page.getByRole('table', { name: 'Projection edges (assertions)' }).locator('[data-support="CONFLICTED"]')).toHaveCount(1);
    await expect(page.getByRole('table', { name: 'Projection edges (assertions)' })).toContainText('Conflicted');
    // PARTIAL: tighten the budget
    await page.getByLabel('Max nodes').fill('1');
    await page.getByLabel('Max fan-out').fill('1');
    await page.getByRole('button', { name: 'Project', exact: true }).click();
    await expect(page.getByTestId('projection-completeness')).toContainText('Partial — not proof of absence');
    // every truncation reason the server returned for the same request is shown, with its text
    const partial = await apiGet<{ completeness: string; truncated: Array<{ reason: string }> }>(request, ctok, `/provenance/nodes/${node.node_id}/graph?direction=reverse&edge_types=derived_from,generated_by,performed_by,custody_successor,reports,correlates_with,anchored_to&max_depth=6&max_nodes=1&max_fanout=1`);
    expect(partial.completeness).toBe('PARTIAL');
    expect(partial.truncated.length).toBeGreaterThan(0);
    for (const t of new Set(partial.truncated.map((x) => x.reason))) await expect(page.getByTestId('projection-truncated')).toContainText(t);
    await expect(page.getByTestId('projection-truncated')).not.toContainText('Unrecognised');
    // tenant landing: no list route is "unavailable", not "empty"
    await go(page, '#/evidence-provenance');
    await expect(page.getByTestId('projection-list-unavailable')).toContainText('Unavailable — there is no overall list');
    await expect(page.getByTestId('consistency')).toBeVisible();
    expect(problems).toEqual([]);
  });

  test('Engine G 422 rejection shows reason; custody_successor is never offered', async ({ page, request, problems }) => {
    const ftok = await apiToken(request, 'lab-alpha', 'forensic');
    const ev = await newEvidence(request, ftok);
    const ex = await runningExamination(request, ftok, ev.evidence_id);
    await post(request, ftok, `/forensics/examinations/${ex.examination_id}/runs`, {});
    await login(page, 'forensic');
    await go(page, `#/evidence-provenance/${ev.evidence_id}`);
    await expect(page.getByTestId('projection-completeness')).toBeVisible();
    const types = await page.getByLabel('Edge type').locator('option').allTextContents();
    expect(types).not.toContain('custody_successor');
    const options = await page.getByLabel('Source node').locator('option').allTextContents();
    const evidenceOpt = options.find((o) => o.startsWith('EVIDENCE'))!;
    const derivedOpt = options.find((o) => o.startsWith('DERIVED'))!;
    await page.getByLabel('Edge type').selectOption('derived_from');
    await page.getByLabel('Source node').selectOption({ label: evidenceOpt });
    await page.getByLabel('Target node').selectOption({ label: derivedOpt });
    await page.getByRole('button', { name: 'Assert' }).click();
    await expect(page.getByTestId('append-result')).toContainText('Rejected by the provenance rules (Engine G)');
    await expect(page.getByTestId('rejection-detail')).toContainText('INVALID_ENDPOINT_TYPE');
    expect(problems).toEqual([]);
  });

  test('custody establish, distinct approval, record, transfer, decline, challenge and correction', async ({ page, request, problems }) => {
    const ftok = await apiToken(request, 'lab-alpha', 'forensic');
    const ev = await newEvidence(request, ftok);
    await login(page, 'custodian');
    await go(page, `#/chain-of-custody/${ev.evidence_id}`);
    await expect(page.getByTestId('custody-status')).toContainText('Not established');
    for (const s of ['custody', 'integrity', 'receipt_attestation', 'record_signature']) await expect(page.getByTestId('custody-assurance').locator(`[data-assurance="${s}"]`)).not.toBeEmpty();
    await expect(page.getByTestId('custody-assurance')).toContainText('UNSIGNED (PD-04)');
    await expect(page.getByTestId('custody-assurance')).toContainText('BLOCKED (PD-02)');
    // ESTABLISH by custodian
    await page.getByRole('textbox', { name: 'Reason (required)', exact: true }).fill('Initial custody in the laboratory');
    await page.getByRole('button', { name: 'Propose' }).click();
    await expect(page.getByTestId('custody-propose-result')).toContainText('Custody action proposed (HTTP 201)');
    // the requester cannot approve: server refuses (separation of duties)
    await page.getByRole('table', { name: 'Custody actions' }).getByRole('button', { name: /select action/ }).first().click();
    await page.getByTestId('custody-action-panel').getByLabel('Reason for your decision').fill('Self approval attempt');
    await page.getByTestId('custody-action-panel').getByRole('button', { name: 'Approve' }).click();
    await expect(page.getByTestId('custody-action-result')).toContainText('Refused: separation of duties');
    // distinct approver
    await login(page, 'custodian-2');
    await go(page, `#/chain-of-custody/${ev.evidence_id}`);
    await page.getByRole('table', { name: 'Custody actions' }).getByRole('button', { name: /select action/ }).first().click();
    await page.getByTestId('custody-action-panel').getByLabel('Reason for your decision').fill('Approved by a distinct custodian');
    await page.getByTestId('custody-action-panel').getByRole('button', { name: 'Approve' }).click();
    await expect(page.getByRole('table', { name: 'Custody actions' })).toContainText('Authorized (not yet recorded)');
    // record by the named executor (the requester)
    await login(page, 'custodian');
    await go(page, `#/chain-of-custody/${ev.evidence_id}`);
    await page.getByRole('table', { name: 'Custody actions' }).getByRole('button', { name: /select action/ }).first().click();
    await page.getByTestId('custody-action-panel').getByRole('button', { name: 'Record (named executor)' }).click();
    await expect(page.getByTestId('custody-status')).toContainText('Recorded chain consistent (unsigned)');
    await expect(page.getByTestId('holders')).toContainText('ESTABLISH');
    await expect(page.getByRole('table', { name: 'Custody actions' }).locator('[data-signature="UNSIGNED"]').first()).toBeVisible();
    await expect(page.getByRole('table', { name: 'Custody actions' }).locator('[data-receipt="UNKNOWN"]').first()).toBeVisible();
    // TRANSFER to forensic → approved by custodian-2 → declined by the recipient
    await page.getByLabel('Kind').selectOption('TRANSFER');
    await page.getByRole('textbox', { name: 'Reason (required)', exact: true }).fill('Hand over to the forensic examiner');
    await expect(page.getByTestId('custody-problems')).toContainText('TRANSFER requires a recipient');
    await page.getByLabel('Recipient (username)').fill('forensic');
    await page.getByRole('button', { name: 'Propose' }).click();
    await expect(page.getByTestId('custody-propose-result')).toContainText('Custody action proposed (HTTP 201)');
    const ctok2 = await apiToken(request, 'lab-alpha', 'custodian-2');
    const tl = await apiGet<{ actions: Array<{ action_id: string; kind: string; state: string }> }>(request, ctok2, `/evidence/${ev.evidence_id}/custody`);
    const transfer = tl.actions.find((a) => a.kind === 'TRANSFER')!;
    const establish = tl.actions.find((a) => a.kind === 'ESTABLISH')!;
    expect((await post(request, ctok2, `/custody/actions/${transfer.action_id}/decision`, { decision: 'APPROVED', reason: 'Transfer approved' })).status).toBe(200);
    await login(page, 'forensic');
    await go(page, `#/chain-of-custody/${ev.evidence_id}`);
    await page.getByRole('table', { name: 'Custody actions' }).locator('tr', { hasText: 'TRANSFER' }).getByRole('button', { name: /select action/ }).click();
    await page.getByTestId('custody-action-panel').getByLabel('Reason for your decision').fill('Recipient declines the transfer');
    await page.getByTestId('custody-action-panel').getByRole('button', { name: 'Decline (named recipient)' }).click();
    await expect(page.getByRole('table', { name: 'Custody actions' }).locator('tr', { hasText: 'TRANSFER' })).toContainText('Disputed');
    // challenge the recorded ESTABLISH (custodian-2 is not a party)
    await login(page, 'custodian-2');
    await go(page, `#/chain-of-custody/${ev.evidence_id}`);
    await page.getByRole('table', { name: 'Custody actions' }).locator('tr', { hasText: 'ESTABLISH' }).getByRole('button', { name: /select action/ }).click();
    await page.getByTestId('custody-action-panel').getByLabel('Reason for your decision').fill('Challenge of the recorded establishment');
    await page.getByTestId('custody-action-panel').getByRole('button', { name: 'Challenge' }).click();
    await expect(page.getByTestId('custody-status')).toContainText('Disputed actions present');
    await expect(page.getByRole('table', { name: 'Custody conflicts' }).locator('tbody tr')).toHaveCount(2);
    // the recorded fact and the head remain
    await expect(page.getByTestId('holders')).toContainText('ESTABLISH');
    // CORRECTION referencing a DISPUTED action, proposed by the current holder (custodian)
    await expect(page.getByTestId('holder-note')).toContainText('Only the current custody holder (custodian)');
    await login(page, 'custodian');
    await go(page, `#/chain-of-custody/${ev.evidence_id}`);
    await page.getByLabel('Kind').selectOption('CORRECTION');
    await page.getByRole('textbox', { name: 'Reason (required)', exact: true }).fill('Correct the challenged establishment record');
    await page.getByLabel('Corrects (a DISPUTED action)').selectOption(establish.action_id);
    await page.getByRole('button', { name: 'Propose' }).click();
    await expect(page.getByTestId('custody-propose-result')).toContainText('Custody action proposed');
    await expect(page.getByRole('table', { name: 'Custody actions' })).toContainText('CORRECTION');
    // kinds are passed through unchanged
    const kinds = await page.getByRole('table', { name: 'Custody actions' }).locator('[data-kind]').evaluateAll((es) => es.map((e) => e.getAttribute('data-kind')));
    expect(new Set(kinds)).toEqual(new Set(['ESTABLISH', 'TRANSFER', 'CORRECTION']));
    // open actions view is labelled partial
    await go(page, '#/chain-of-custody');
    await expect(page.getByTestId('open-actions-partial')).toContainText('Partial view');
    expect(problems).toEqual([]);
  });

  test('examiner assignment and revocation, edge dispute and conflict review from the console', async ({ page, request, problems }) => {
    const ftok = await apiToken(request, 'lab-alpha', 'forensic');
    const ev = await newEvidence(request, ftok);
    const ex = await runningExamination(request, ftok, ev.evidence_id);
    await post(request, ftok, `/forensics/examinations/${ex.examination_id}/runs`, {});
    await login(page, 'forensic');
    await go(page, `#/evidence-vault/${ex.examination_id}?view=examinations`);
    // the last examiner cannot be revoked (server refusal shown), then assign forensic-2 and revoke them
    await page.getByRole('table', { name: 'Examiner assignments' }).getByRole('button', { name: /Revoke/ }).first().click();
    await expect(page.getByTestId('overview-result')).toContainText('conflicting request');
    await expect(page.getByTestId('overview-result')).not.toContainText('Changed by someone else (HTTP 409)');
    await expect(page.getByRole('table', { name: 'Examiner assignments' }).locator('tr', { hasText: 'forensic' }).first()).toContainText('Active');
    await page.getByLabel('Assign examiner (username)').fill('forensic-2');
    await page.getByRole('button', { name: 'Assign', exact: true }).click();
    await expect(page.getByRole('table', { name: 'Examiner assignments' })).toContainText('forensic-2');
    await page.getByRole('table', { name: 'Examiner assignments' }).locator('tr', { hasText: 'forensic-2' }).getByRole('button', { name: /Revoke/ }).click();
    await expect(page.getByRole('table', { name: 'Examiner assignments' }).locator('tr', { hasText: 'forensic-2' })).toContainText('Revoked');
    // dispute an edge from the graph view (forensic raises), review from another principal (custodian)
    await go(page, `#/evidence-provenance/${ev.evidence_id}`);
    await tab(page, /^Table/);
    await page.getByRole('table', { name: 'Projection edges (assertions)' }).getByRole('button', { name: /Inspect/ }).first().click();
    await page.getByLabel('Dispute reason').fill('Disputed from the console for qualification');
    await page.getByRole('button', { name: 'Dispute edge' }).click();
    await expect(page.getByText('Dispute recorded')).toBeVisible();
    await tab(page, /^Conflicts/);
    const conflictOption = (await page.getByRole('combobox', { name: 'Conflict', exact: true }).locator('option').allTextContents()).find((o) => o.startsWith('DISPUTED_ASSERTION'))!;
    await page.getByRole('combobox', { name: 'Conflict', exact: true }).selectOption({ label: conflictOption });
    await page.getByRole('combobox', { name: 'Decision', exact: true }).selectOption('RESOLVED');
    await page.getByRole('textbox', { name: 'Reason', exact: true }).fill('Raiser attempts to resolve own conflict');
    await page.getByRole('button', { name: 'Record review' }).click();
    await expect(page.getByTestId('review-result')).toContainText('separation of duties');
    await login(page, 'custodian');
    await go(page, `#/evidence-provenance/${ev.evidence_id}`);
    await tab(page, /^Conflicts/);
    await page.getByRole('combobox', { name: 'Conflict', exact: true }).selectOption({ label: conflictOption });
    await page.getByRole('combobox', { name: 'Decision', exact: true }).selectOption('UNDER_REVIEW');
    await page.getByRole('textbox', { name: 'Reason', exact: true }).fill('Independent review started');
    await page.getByRole('button', { name: 'Record review' }).click();
    await expect(page.getByTestId('review-result')).toContainText('Review recorded: UNDER_REVIEW');
    expect(problems).toEqual([]);
  });

  test('UNSIGNED and PD-02 labels; custody check never verified', async ({ page, problems }) => {
    await login(page, 'auditor');
    await go(page, '#/chain-of-custody');
    await expect(page.getByTestId('custody-assurance-fixed')).toContainText('Records UNSIGNED');
    await expect(page.getByTestId('custody-assurance-fixed')).toContainText('Receipt attestation BLOCKED — receipt UNKNOWN');
    await expect(page.getByTestId('custody-assurance-fixed')).toContainText('INCONCLUSIVE at best');
    const input = page.getByLabel('custody-check JSON report');
    await input.setInputFiles(path.join(CONTRACT, 'custody_check.json'));
    await expect(page.getByTestId('custody-check')).toContainText('INCONCLUSIVE (best possible result)');
    const scope = (JSON.parse(fs.readFileSync(path.join(CONTRACT, 'custody_check.json'), 'utf8')) as { scope: string }).scope;
    await expect(page.getByTestId('custody-check-scope')).toHaveText(scope);
    expect(await page.getByTestId('custody-check').locator(VERIFIED).count()).toBe(0);
    expect(await page.locator('main').locator(VERIFIED).count()).toBe(0);
    const forged = path.join(os.tmpdir(), `f0301-forged-${uid()}.json`);
    fs.writeFileSync(forged, JSON.stringify({ ...JSON.parse(fs.readFileSync(path.join(CONTRACT, 'custody_check.json'), 'utf8')), verified: true, disposition: 'VERIFIED' }));
    await input.setInputFiles(forged);
    await expect(page.getByText('Report rejected')).toBeVisible();
    await expect(page.getByTestId('custody-check')).toHaveCount(0);
    expect(problems).toEqual([]);
  });

  test('collection 403 and resource 404 are shown identically (controlled response for the 403)', async ({ page, problems }) => {
    await login(page, 'forensic');
    await go(page, `#/evidence-vault/${uid()}?view=examinations`);
    const notFound = await page.getByTestId('denied-or-not-found').innerText();
    await page.route('**/api/v1/forensics/examinations', (r) => r.fulfill({ status: 403, contentType: 'application/json', body: JSON.stringify({ error: { code: 'FORBIDDEN', message: 'forbidden', correlation_id: 'controlled' } }) }));
    await go(page, '#/evidence-vault?view=examinations');
    const forbidden = await page.getByTestId('denied-or-not-found').innerText();
    expect(forbidden.replace('forensic examinations', 'X')).toBe(notFound.replace('This examination', 'X'));
    expect(problems).toEqual([]);
  });

  test('backend failure shows an unavailable state, never substitute data (controlled response)', async ({ page, request, problems }) => {
    const ev = await newEvidence(request, await apiToken(request, 'lab-alpha', 'forensic'));
    await login(page, 'custodian');
    await page.route('**/api/v1/evidence/*/custody', (r) => r.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: { code: 'UNAVAILABLE', message: 'controlled', correlation_id: 'controlled' } }) }));
    await page.route('**/api/v1/provenance/**', (r) => r.fulfill({ status: 503, contentType: 'application/json', body: '{}' }));
    await go(page, `#/chain-of-custody/${ev.evidence_id}`);
    await expect(page.getByText('No cached or substitute data is shown.')).toBeVisible({ timeout: 15_000 });
    expect(await page.locator('main table').count()).toBe(0);
    await expect(page.getByTestId('mock-banner')).toHaveCount(0);
    await go(page, `#/evidence-provenance/${ev.evidence_id}`);
    await expect(page.getByText('No cached or substitute data is shown.')).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId('engine-g-canvas')).toHaveCount(0);
    expect(problems).toEqual([]);
  });

  test('cross-tenant evidence id is not found for custody and provenance', async ({ page, request, problems }) => {
    const alpha = await apiToken(request, 'lab-alpha', 'forensic');
    const ev = await newEvidence(request, alpha);
    await login(page, 'custodian', 'lab-bravo');
    await go(page, `#/chain-of-custody/${ev.evidence_id}`);
    await expect(page.getByTestId('denied-or-not-found')).toBeVisible();
    await go(page, `#/evidence-provenance/${ev.evidence_id}`);
    await expect(page.getByTestId('denied-or-not-found')).toBeVisible();
    expect(await page.content()).not.toContain(ev.raw_sha256);
    expect(problems).toEqual([]);
  });

  test('audit server filters and cursor show custody entries and committed denials', async ({ page, request, problems }) => {
    // A self-approval refusal is committed as a DENIED audit entry in its own transaction (MEC05 C6).
    const ctok = await apiToken(request, 'lab-alpha', 'custodian');
    const ev = await newEvidence(request, await apiToken(request, 'lab-alpha', 'forensic'));
    const prop = await post<{ action_id: string }>(request, ctok, `/evidence/${ev.evidence_id}/custody`, { kind: 'ESTABLISH', reason: 'Audit qualification' }, { 'Idempotency-Key': uid() });
    expect((await post(request, ctok, `/custody/actions/${prop.body.action_id}/decision`, { decision: 'APPROVED', reason: 'self approval' })).status).toBe(403);
    await login(page, 'auditor');
    await go(page, '#/audit');
    await page.getByLabel('Action prefix').fill('custody.');
    await page.getByRole('button', { name: 'Apply' }).click();
    const rows = page.getByRole('table', { name: 'Audit entries' }).locator('tbody tr');
    await expect(rows.first()).toContainText('custody.');
    const actions = await page.getByRole('table', { name: 'Audit entries' }).locator('tbody tr td:nth-child(3)').allTextContents();
    expect(actions.every((a) => a.startsWith('custody.'))).toBe(true);
    if ((await rows.count()) === 50) {
      const first = await rows.first().locator('th,td').first().innerText();
      await page.getByRole('button', { name: 'Older' }).click();
      await expect(rows.first().locator('th,td').first()).not.toHaveText(first);
    }
    await page.getByLabel('Action prefix').fill('');
    await page.getByLabel('Outcome').selectOption('DENIED');
    await page.getByRole('textbox', { name: 'Resource id' }).fill(prop.body.action_id);
    await page.getByRole('button', { name: 'Apply' }).click();
    await expect(rows.first()).toContainText('custody.decide');
    await expect(rows.first()).toContainText('Denied');
    // NOT_FOUND is accepted by the server filter and recognised by the console; the MEC05 laboratory records no
    // NOT_FOUND entries (observed), so the filter returns an empty page rather than an unrecognised value.
    await page.getByRole('textbox', { name: 'Resource id' }).fill('');
    await page.getByLabel('Outcome').selectOption('NOT_FOUND');
    await page.getByRole('button', { name: 'Apply' }).click();
    await expect(page.getByRole('table', { name: 'Audit entries' })).toBeVisible();
    expect(await page.getByText(/Unrecognised value/).count()).toBe(0);
    expect(problems).toEqual([]);
  });
});

/** Builds one evidence item with an examination (run, finding, derived), a recorded+challenged custody chain and a disputed edge. */
async function richFixture(request: APIRequestContext): Promise<{ evidenceId: string; examinationId: string }> {
  const f = await apiToken(request, 'lab-alpha', 'forensic');
  const c = await apiToken(request, 'lab-alpha', 'custodian');
  const c2 = await apiToken(request, 'lab-alpha', 'custodian-2');
  const ev = await newEvidence(request, f);
  const ex = await runningExamination(request, f, ev.evidence_id);
  const run = (await post<{ run_id: string; observations: Array<{ observation_id: string }> }>(request, f, `/forensics/examinations/${ex.examination_id}/runs`, {})).body;
  await post(request, f, `/forensics/examinations/${ex.examination_id}/findings`, { statement: 'Marker text observed by the tool in the evidence.', uncertainty: 'Single laboratory run.', supporting_refs: [`observation:${run.observations[0]!.observation_id}`] });
  const a = (await post<{ action_id: string }>(request, c, `/evidence/${ev.evidence_id}/custody`, { kind: 'ESTABLISH', reason: 'Initial custody for evidence capture' }, { 'Idempotency-Key': uid() })).body;
  await post(request, c2, `/custody/actions/${a.action_id}/decision`, { decision: 'APPROVED', reason: 'Approved by distinct custodian' });
  await post(request, c, `/custody/actions/${a.action_id}/record`);
  await post(request, c2, `/custody/actions/${a.action_id}/challenge`, { reason: 'Challenge for qualification view' });
  return { evidenceId: ev.evidence_id, examinationId: ex.examination_id };
}

test.describe('mec05-console accessibility, layout, screenshots and performance', () => {
  test('MEC05 detail views: one h1, named controls, captioned tables, no overflow at 1440 and 320 px', async ({ page, request, problems }) => {
    const fx = await richFixture(request);
    const views = [`evidence-vault/${fx.examinationId}?view=examinations`, `chain-of-custody/${fx.evidenceId}`, `evidence-provenance/${fx.evidenceId}`];
    for (const width of [1440, 320]) {
      await page.setViewportSize({ width, height: width === 320 ? 640 : 900 });
      await login(page, 'custodian');
      for (const v of views) {
        await go(page, `#/${v}`);
        await page.waitForLoadState('networkidle');
        const r = await page.evaluate(() => {
          const main = document.querySelector('main')!;
          const name = (el: Element) => (el.getAttribute('aria-label') || (el.id && document.querySelector(`label[for="${el.id}"]`)?.textContent) || el.closest('label')?.textContent || (el as HTMLElement).innerText || el.getAttribute('title') || '').trim();
          return {
            h1: document.querySelectorAll('h1').length,
            unnamedControls: [...main.querySelectorAll('input,select,textarea,button')].filter((e) => !name(e)).map((e) => e.outerHTML.slice(0, 80)),
            uncaptionedTables: [...main.querySelectorAll('table')].filter((t) => !t.querySelector('caption')?.textContent?.trim()).length,
            overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
          };
        });
        expect(r, `${v} @ ${width}`).toEqual({ h1: 1, unnamedControls: [], uncaptionedTables: 0, overflow: false });
      }
    }
    // keyboard: the examination tabs follow the WAI-ARIA tabs pattern
    await page.setViewportSize({ width: 1440, height: 900 });
    await go(page, `#/${views[0]}`);
    await page.getByRole('tab', { name: 'Scope and lifecycle' }).focus();
    await page.keyboard.press('ArrowRight');
    await expect(page.getByRole('tab', { name: /^Runs/ })).toHaveAttribute('aria-selected', 'true');
    expect(problems).toEqual([]);
  });

  test('screenshots of the MEC05 views (opt-in)', async ({ page, request, problems }) => {
    test.skip(!process.env.CAPTURE_SCREENSHOTS, 'set CAPTURE_SCREENSHOTS=<dir> to capture');
    const dir = process.env.CAPTURE_SCREENSHOTS!;
    fs.mkdirSync(dir, { recursive: true });
    const fx = await richFixture(request);
    const shots: Array<[string, string, string, number]> = [
      ['custodian', 'evidence-vault?view=examinations', 'f0301-01-examinations-desktop', 1440],
      ['custodian', `evidence-vault/${fx.examinationId}?view=examinations`, 'f0301-02-examination-detail-desktop', 1440],
      ['custodian', `evidence-vault/${fx.examinationId}?view=examinations&tab=findings`, 'f0301-03-findings-assertions-desktop', 1440],
      ['custodian', `evidence-provenance/${fx.evidenceId}`, 'f0301-04-engine-g-graph-desktop', 1440],
      ['custodian', `chain-of-custody/${fx.evidenceId}`, 'f0301-05-custody-timeline-desktop', 1440],
      ['custodian', 'chain-of-custody', 'f0301-06-custody-open-actions-desktop', 1440],
      ['auditor', 'audit', 'f0301-07-audit-server-filters-desktop', 1440],
      ['custodian', `chain-of-custody/${fx.evidenceId}`, 'f0301-08-custody-timeline-mobile', 390],
      ['custodian', `evidence-provenance/${fx.evidenceId}`, 'f0301-09-engine-g-graph-mobile', 390],
    ];
    let who = '';
    for (const [user, hash, name, width] of shots) {
      await page.setViewportSize({ width, height: width < 600 ? 844 : 900 });
      if (who !== user) { await login(page, user); who = user; }
      await go(page, `#/${hash}`);
      await page.waitForLoadState('networkidle');
      await page.waitForTimeout(400);
      await page.screenshot({ path: path.join(dir, `${name}.png`), fullPage: true });
    }
    expect(problems).toEqual([]);
  });

  test('performance of the MEC05 views (opt-in, laboratory)', async ({ page, request, problems }) => {
    test.skip(!process.env.MEASURE_PERF, 'set MEASURE_PERF=<file.json> to measure');
    const fx = await richFixture(request);
    await login(page, 'custodian');
    const samples: Record<string, number[]> = {};
    const views: Array<[string, string, () => Promise<void>]> = [
      ['examination_detail', `evidence-vault/${fx.examinationId}?view=examinations`, async () => { await expect(page.getByTestId('exam-status')).toBeVisible(); }],
      ['custody_timeline', `chain-of-custody/${fx.evidenceId}`, async () => { await expect(page.getByTestId('holders')).toBeVisible(); }],
      ['provenance_projection_graph', `evidence-provenance/${fx.evidenceId}`, async () => { await expect(page.getByTestId('engine-g-canvas').locator('canvas').first()).toBeVisible(); }],
      ['audit_custody_filter_page', 'audit', async () => { await expect(page.getByTestId('audit-chain')).toBeVisible(); }],
    ];
    for (let i = 0; i < 7; i++) {
      for (const [k, hash, ready] of views) {
        await go(page, '#/command');
        await page.waitForLoadState('networkidle');
        const t0 = Date.now();
        await page.evaluate((h) => { window.location.hash = h; }, `/${hash}`);
        await ready();
        (samples[k] ??= []).push(Date.now() - t0);
      }
    }
    const med = (a: number[]) => { const s = [...a].sort((x, y) => x - y); return s[Math.floor(s.length / 2)]!; };
    const heap = await page.evaluate(() => (performance as unknown as { memory?: { usedJSHeapSize: number } }).memory?.usedJSHeapSize ?? null);
    const out = { measured: new Date().toISOString(), note: 'Laboratory, one host, Chrome; route change to first meaningful element including API reads. Not production guarantees; no target set.', samples, median_ms: Object.fromEntries(Object.entries(samples).map(([k, v]) => [k, med(v)])), js_heap_bytes: heap };
    fs.writeFileSync(process.env.MEASURE_PERF!, JSON.stringify(out, null, 1));
    expect(problems).toEqual([]);
  });
});

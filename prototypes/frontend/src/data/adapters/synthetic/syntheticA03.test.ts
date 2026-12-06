import { describe, expect, it } from 'vitest';
import { createSyntheticAdapter } from './syntheticAdapter';
import { createUnconfiguredProductionAdapter } from '../production/unconfiguredProductionAdapter';
import type { FixtureScenario } from '../types';
import type { SimulatedScope } from '../../../domain/viewModels';
import {
  AI_AVAILABILITY, ALL_AI_JOBS, CTI_OBJECTS, CTI_SHARING, MERKLE_BATCHES, REGISTRY_COMMITMENTS, SOC_ALERTS, SOC_EVENTS,
} from './a03Fixtures';
import { coverageFor, parseCtiKey } from './syntheticA03';
import { isReservedDocumentationValue } from '../../../domain/a03';

const PRINCIPAL: Record<string, string> = {
  'ACT-SOC-MANAGER': 'PRN-SYN-SOCMGR-1', 'ACT-ANALYST': 'PRN-SYN-ANALYST-1', 'ACT-INCIDENT': 'PRN-SYN-INCIDENT-1', 'ACT-CTI': 'PRN-SYN-ANALYST-2',
  'ACT-AUDITOR': 'PRN-SYN-AUDITOR-1', 'ACT-CUSTODIAN': 'PRN-SYN-CUSTODIAN-1', 'ACT-PLATFORM': 'PRN-SYN-PLATFORM-1', 'ACT-VERIFIER': 'PRN-SYN-VERIFIER-1',
};
const scope = (actorId: string, tenantId = 'TEN-SYN-ALPHA', principalId = PRINCIPAL[actorId] ?? 'PRN-SYN-X'): SimulatedScope => ({ actorId, tenantId, principalId });
const mk = (scenario: FixtureScenario = 'nominal') => createSyntheticAdapter({ latencyMs: 0, getScenario: () => scenario });
const SOCQ = { asset: '', rule: '', stream: '', status: '', gap: '', ingestion: '', from: '', to: '', text: '' };
const CTIQ = { collection: '', type: '', state: '', quality: '', freshness: '', incident: '', sharing: '', text: '' };
const AIQ = { model: '', caseId: '', status: '', reason: '', from: '', to: '', text: '' };
const REGQ = { operation: '', tenant: '', state: '', profile: '', version: '', chain: '', from: '', to: '' };

function data<T>(r: { state: string; data?: T }): T {
  expect(r.state).toBe('ready');
  return r.data as T;
}

describe('fixture hygiene', () => {
  it('fixtures are frozen: simulated actions cannot mutate protected state', () => {
    for (const f of [SOC_ALERTS, SOC_EVENTS, CTI_OBJECTS, ALL_AI_JOBS, REGISTRY_COMMITMENTS, MERKLE_BATCHES, CTI_SHARING, AI_AVAILABILITY]) expect(Object.isFrozen(f)).toBe(true);
    expect(Object.isFrozen(SOC_ALERTS[0])).toBe(true);
    expect(() => { (SOC_ALERTS[0] as { state: unknown }).state = 'CLOSED'; }).toThrow();
  });
  // Quarantined values and values whose normalization was rejected (empty normalized value) are canaries, not indicators.
  it('every network-shaped CTI value uses reserved documentation ranges or names', () => {
    for (const c of CTI_OBJECTS) {
      if (['IPV4', 'IPV6', 'DOMAIN', 'URL', 'EMAIL'].includes(c.observableType) && c.state !== 'QUARANTINED' && c.normalizedValue !== '') expect(isReservedDocumentationValue(c.normalizedValue), `${c.id}@${c.version} ${c.normalizedValue}`).toBe(true);
    }
  });
  it('every synthetic SOC rule ID is a RULE-SYN identifier (no invented canonical rule IDs)', () => {
    for (const a of SOC_ALERTS) expect(a.ruleId).toMatch(/^RULE-SYN-/);
  });
});

describe('SOC projections (CAP-13-01, CAP-13-02, CAP-14-01, CAP-14-02)', () => {
  it('the SOC manager sees Alpha alerts only', async () => {
    const d = data(await mk().getSocObservations(scope('ACT-SOC-MANAGER'), SOCQ));
    expect(d.alerts.length).toBeGreaterThan(0);
    expect(d.alerts.every((a) => a.tenantId === 'TEN-SYN-ALPHA')).toBe(true);
    expect(d.alerts.map((a) => a.id)).not.toContain('ALR-SYN-B001');
  });
  it('the analyst sees events, alerts and gaps; Bravo records never appear in counts', async () => {
    const d = data(await mk().getSocObservations(scope('ACT-ANALYST'), SOCQ));
    expect(d.events.length).toBeGreaterThan(0);
    expect(d.gaps.length).toBeGreaterThan(0);
    expect(d.events.map((e) => e.id)).not.toContain('EVT-SYN-B001');
    expect(d.scopeTotals.events).toBe(SOC_EVENTS.filter((e) => e.tenantId === 'TEN-SYN-ALPHA').length);
  });
  it('actors with no SOC capability are denied, and hidden/missing/malformed records are indistinguishable', async () => {
    const a = mk();
    expect((await a.getSocObservations(scope('ACT-PLATFORM'), SOCQ)).state).toBe('denied');
    const results = await Promise.all(['ALR-SYN-B001', 'ALR-SYN-9999', '../etc', 'EVT-SYN-B001', 'GAP-SYN-NOPE', ''].map((id) => a.getSocRecord(scope('ACT-ANALYST'), id)));
    for (const r of results) expect(r).toEqual({ state: 'denied', provenance: expect.any(Object) });
  });
  it('coverage precedence: SOURCE_UNAVAILABLE > PARSER_LAG > COMPLETE, and a no-match is never a true negative unless complete', () => {
    expect(coverageFor(['SRC-SYN-IDP-01']).coverage).toBe('COMPLETE');
    expect(coverageFor(['SRC-SYN-IDP-01', 'SRC-SYN-FW-01']).coverage).toBe('PARSER_LAG');
    expect(coverageFor(['SRC-SYN-FW-01', 'SRC-SYN-EDGE-02']).coverage).toBe('SOURCE_UNAVAILABLE');
    expect(coverageFor(['SRC-SYN-FW-01']).note).toMatch(/not a true negative/);
  });
  it('filters narrow results without leaking scope totals from other tenants', async () => {
    const d = data(await mk().getSocObservations(scope('ACT-ANALYST'), { ...SOCQ, text: 'zzz-no-such' }));
    expect(d.alerts).toHaveLength(0);
    expect(d.events).toHaveLength(0);
    expect(d.scopeTotals.alerts).toBe(SOC_ALERTS.filter((a) => a.tenantId === 'TEN-SYN-ALPHA').length);
  });
  it('the partial scenario drops source health and gaps and says so', async () => {
    const r = await mk('partial').getSocObservations(scope('ACT-ANALYST'), SOCQ);
    expect(r.state).toBe('partial');
    if (r.state === 'partial') {
      expect(r.missingParts).toEqual(['Source health timeline', 'Gap observations']);
      expect(r.data.gaps).toEqual([]);
    }
  });
});

describe('CTI projections (CAP-16-0x, CAP-17-02)', () => {
  it('lists the latest version per indicator and preserves history by key', async () => {
    const a = mk();
    const list = data(await a.listCti(scope('ACT-CTI'), CTIQ));
    expect(list.filter((c) => c.id === 'CTI-SYN-0101')).toHaveLength(1);
    expect(list.find((c) => c.id === 'CTI-SYN-0101')!.version).toBe(2);
    const v1 = data(await a.getCti(scope('ACT-CTI'), 'CTI-SYN-0101@1'));
    expect(v1.item.version).toBe(1);
    expect(v1.versions).toEqual([1, 2]);
    expect(list.map((c) => c.id)).not.toContain('CTI-SYN-B001');
  });
  it('does not treat every indicator as malicious', async () => {
    const list = data(await mk().listCti(scope('ACT-CTI'), CTIQ));
    const dispositions = new Set(list.flatMap((c) => c.dispositionClaims.map((d) => d.claim as string)));
    expect(list.some((c) => c.dispositionClaims.length === 0)).toBe(true);
    expect(dispositions.size).toBeGreaterThan(1);
  });
  it('sharing loads separately: SOC manager has no CAP-17-02; the verifier does', async () => {
    const a = mk();
    expect((await a.getCtiSharing(scope('ACT-SOC-MANAGER'))).state).toBe('denied');
    const s = data(await a.getCtiSharing(scope('ACT-CTI')));
    expect(s.integration).toMatch(/NOT_CONFIGURED/);
  });
  it('malformed, foreign and missing keys are uniformly denied', async () => {
    const a = mk();
    for (const k of ['CTI-SYN-B001', 'CTI-SYN-0101@9', 'cti-syn-0101', 'CTI-SYN-0101@', '<script>', 'CTI-SYN-0101@1@2']) expect((await a.getCti(scope('ACT-CTI'), k)).state).toBe('denied');
    expect(parseCtiKey('CTI-SYN-0101@2')).toEqual({ id: 'CTI-SYN-0101', version: 2 });
    expect(parseCtiKey('x y')).toEqual({ id: '', version: null });
  });
});

describe('AI projections (DASH-08: ML, NLP and LLM kept separate)', () => {
  it('each kind is projected by its own capabilities', async () => {
    const a = mk();
    expect(data(await a.listAiJobs(scope('ACT-SOC-MANAGER'), 'ml', AIQ)).length).toBeGreaterThan(0);
    expect((await a.listAiJobs(scope('ACT-SOC-MANAGER'), 'nlp', AIQ)).state).toBe('denied');
    expect(data(await a.listAiJobs(scope('ACT-CTI'), 'nlp', AIQ)).every((j) => j.kind === 'nlp')).toBe(true);
    const avail = data(await a.getAiAvailability(scope('ACT-SOC-MANAGER')));
    expect(avail.items.map((i) => i.kind)).toEqual(['ml', 'llm']);
  });
  it('reports the LLM as unavailable and never as genuine inference', async () => {
    const avail = data(await mk().getAiAvailability(scope('ACT-ANALYST')));
    const llm = avail.items.find((i) => i.kind === 'llm')!;
    expect(llm.model).toBe('UNAVAILABLE');
    for (const j of ALL_AI_JOBS.filter((x) => x.kind === 'llm')) if (j.llm) expect(j.llm.generator).not.toBe('GENUINE_LLM');
  });
  it('unpublished LLM drafts stay private to the requester and CAP-20-02 approvers/reviewers', async () => {
    const a = mk();
    const draft = ALL_AI_JOBS.find((j) => j.review.state === 'DRAFT_UNPUBLISHED' && j.tenantId === 'TEN-SYN-ALPHA')!;
    expect(draft).toBeTruthy();
    expect((await a.getAiJob(scope('ACT-INCIDENT', 'TEN-SYN-ALPHA', draft.requestedBy), draft.id)).state).toBe('ready');
    expect((await a.getAiJob(scope('ACT-ANALYST', 'TEN-SYN-ALPHA', 'PRN-SYN-ANALYST-1'), draft.id)).state).toBe('denied');
    expect((await a.getAiJob(scope('ACT-SOC-MANAGER'), draft.id)).state).toBe('ready');
    expect((await a.getAiJob(scope('ACT-ANALYST'), 'JOB-SYN-LLM-B001')).state).toBe('denied');
  });
});

describe('Registry projections (CAP-12-0x)', () => {
  it('only Registry-capable roles see commitments; Bravo is never in Alpha scope', async () => {
    const a = mk();
    expect((await a.listRegistryCommitments(scope('ACT-SOC-MANAGER'), REGQ)).state).toBe('denied');
    const list = data(await a.listRegistryCommitments(scope('ACT-CUSTODIAN'), REGQ));
    expect(list.map((r) => r.id)).not.toContain('REG-SYN-B001');
    expect(list.length).toBe(REGISTRY_COMMITMENTS.filter((r) => r.tenantId === 'TEN-SYN-ALPHA').length);
  });
  it('platform observe sees coordination across tenants with every representation redacted', async () => {
    const list = data(await mk().listRegistryCommitments(scope('ACT-PLATFORM'), REGQ));
    expect(list.map((r) => r.id)).toContain('REG-SYN-B001');
    for (const r of list) for (const p of r.representations) expect(p.value).toBeNull();
  });
  it('the verifier sees only disclosed evidence versions and no batches', async () => {
    const a = mk();
    const list = data(await a.listRegistryCommitments(scope('ACT-VERIFIER'), REGQ));
    for (const r of list) expect(`${r.subject.id}@${r.subject.version}`).toBe('EV-SYN-000310@3');
    expect((await a.listMerkleBatches(scope('ACT-VERIFIER'))).state).toBe('denied');
    expect((await a.getMerkleBatch(scope('ACT-VERIFIER'), 'BAT-SYN-0001')).state).toBe('denied');
  });
  it('external Registry text, transaction and contract references are not available, never fabricated', async () => {
    const list = data(await mk().listRegistryCommitments(scope('ACT-CUSTODIAN'), REGQ));
    for (const r of list) for (const p of r.representations.filter((x) => ['REGISTRY_STORED_TEXT', 'TRANSACTION_REF', 'CONTRACT_REF'].includes(x.kind))) {
      expect(p.value).toBeNull();
      expect(p.basis).toBe('NOT_AVAILABLE');
    }
  });
  it('checksum evidence keeps the recounted P04.01 comparisons and an indeterminate contract', async () => {
    const c = data(await mk().getChecksumEvidence(scope('ACT-AUDITOR')));
    expect(c.fixtures).toBe(17);
    expect(Object.fromEntries(c.comparisons.map((x) => [x.matched, x.of]))).toMatchObject({ 2: 17, 11: 17, 16: 17 });
    expect(c.comparisons.map((x) => x.matched).sort((p, q) => p - q)).toEqual([2, 11, 16, 17, 17]);
    expect(c.contract).toBe('INDETERMINATE');
  });
});

describe('fault scenarios and the production adapter', () => {
  it.each(['error', 'unavailable', 'empty'] as const)('the %s scenario is reported, never replaced by data', async (s) => {
    const r = await mk(s).listCti(scope('ACT-CTI'), CTIQ);
    expect(r.state).toBe(s);
  });
  it('denial outranks the empty scenario (no existence leak through empty)', async () => {
    expect((await mk('empty').getSocRecord(scope('ACT-ANALYST'), 'ALR-SYN-B001')).state).toBe('denied');
  });
  it('the synthetic adapter exposes all 13 A03 methods (loaded on first use)', async () => {
    const a = mk();
    const names = ['getSocObservations', 'getSocRecord', 'listCti', 'getCti', 'getCtiSharing', 'getAiAvailability', 'listAiJobs', 'getAiJob', 'listRegistryCommitments', 'getRegistryCommitment', 'listMerkleBatches', 'getMerkleBatch', 'getChecksumEvidence'] as const;
    for (const n of names) expect(typeof a[n]).toBe('function');
    expect((await a.getCtiSharing(scope('ACT-CTI'))).state).toBe('ready');
  });
  it('the production adapter stays unconfigured: every A03 read is unavailable', async () => {
    const p = createUnconfiguredProductionAdapter();
    const s = scope('ACT-ANALYST');
    const all = await Promise.all([
      p.getSocObservations(s, SOCQ), p.getSocRecord(s, 'ALR-SYN-7001'), p.listCti(s, CTIQ), p.getCti(s, 'CTI-SYN-0101'), p.getCtiSharing(s),
      p.getAiAvailability(s), p.listAiJobs(s, 'ml', AIQ), p.getAiJob(s, 'JOB-SYN-ML-0001'), p.listRegistryCommitments(s, REGQ),
      p.getRegistryCommitment(s, 'REG-SYN-0001'), p.listMerkleBatches(s), p.getMerkleBatch(s, 'BAT-SYN-0001'), p.getChecksumEvidence(s),
    ]);
    expect(all).toHaveLength(13);
    for (const r of all) expect(r.state).toBe('unavailable');
  });
});

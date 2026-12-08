import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { createSyntheticAdapter } from './syntheticAdapter';
import { CUSTODY, EVIDENCE, GAPS, INCIDENTS, PREVIEWS, RECORDED_ORIGINAL_DIGESTS } from './forensicFixtures';
import { createUnconfiguredProductionAdapter } from '../production/unconfiguredProductionAdapter';
import { assessTimeline } from '../../../domain/custody';
import { GAP_STATE } from '../../../domain/forensics';
import type { FixtureScenario } from '../types';
import type { SimulatedScope } from '../../../domain/viewModels';
import type { EvidenceQuery } from '../../../domain/forensicViewModels';

const sha = (s: string) => createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex');
const scope = (actorId: string, tenantId = 'TEN-SYN-ALPHA', principalId = 'PRN-X'): SimulatedScope => ({ actorId, tenantId, principalId });
const make = (s: FixtureScenario = 'nominal') => createSyntheticAdapter({ latencyMs: 0, getScenario: () => s });
const eq: EvidenceQuery = { text: '', evidenceType: '', kind: '', source: '', incident: '', classification: '', retention: '', integrity: '', version: 'all', page: 1, pageSize: 100 };
const timeline = (id: string, v: number) => CUSTODY.find((t) => t.evidenceId === id && t.evidenceVersion === v)!;

describe('fixture honesty (independent oracle)', () => {
  it('recorded raw-byte digests equal node:crypto SHA-256 of the preview bytes, except the deliberate v2 mismatch', () => {
    expect(sha(PREVIEWS['EV-SYN-000310@3'])).toBe(RECORDED_ORIGINAL_DIGESTS['EV-SYN-000310@3']);
    expect(sha(PREVIEWS['EV-SYN-000511@1'])).toBe(RECORDED_ORIGINAL_DIGESTS['EV-SYN-000511@1']);
    expect(sha(PREVIEWS['EV-SYN-000901@1'])).toBe(RECORDED_ORIGINAL_DIGESTS['EV-SYN-000901@1']);
    expect(sha(PREVIEWS['EV-SYN-000310@2'])).not.toBe(RECORDED_ORIGINAL_DIGESTS['EV-SYN-000310@2']);
  });
  it('the deliberately mismatching version is the one whose fixture integrity outcome is INVALID', () => {
    const v2 = EVIDENCE.find((e) => e.id === 'EV-SYN-000310' && e.version === 2)!;
    expect(v2.checks.find((c) => c.id === 'raw-hash')!.outcome).toBe('INVALID');
    expect(v2.digests.find((d) => d.kind === 'ORIGINAL_BYTES')).toMatchObject({ value: RECORDED_ORIGINAL_DIGESTS['EV-SYN-000310@2'], recomputable: true });
  });
  it('only digests of real preview bytes are flagged recomputable; all others are labelled placeholders or absent', () => {
    for (const e of EVIDENCE) for (const d of e.digests) {
      if (d.recomputable) expect(Object.values(RECORDED_ORIGINAL_DIGESTS)).toContain(d.value);
      else expect(d.value === null || d.value.startsWith('syn-')).toBe(true);
    }
  });
  it('every fixture outcome is labelled FIXTURE_DECLARED (or NOT_RUN); nothing claims to be computed', () => {
    for (const e of EVIDENCE) for (const c of e.checks) expect(c.outcome === null ? 'NOT_RUN' : 'FIXTURE_DECLARED').toBe(c.basis);
  });
  it('no external commitment (Registry/chain) check is VALID anywhere: no fake Compellio or Anvil result', () => {
    for (const e of EVIDENCE) for (const c of e.checks.filter((x) => x.dimension === 'EXTERNAL_COMMITMENT')) expect(['UNAVAILABLE', 'MISSING']).toContain(c.outcome);
    for (const e of EVIDENCE) if (e.tarRef) expect(e.tarRef.note.toLowerCase()).toContain('placeholder');
  });
  it('signer trust is never VALID (no independent trust configuration exists)', () => {
    for (const e of EVIDENCE) expect(e.checks.find((c) => c.id === 'signer-trust')!.outcome).not.toBe('VALID');
  });
  it('gaps cover all six SM-06 states and carry no heartbeat measurements', () => {
    expect(new Set(GAPS.map((g) => g.state))).toEqual(new Set(GAP_STATE.values));
    expect(GAPS.every((g) => g.mechanism === 'A_SEQUENCE')).toBe(true);
    expect(JSON.stringify(GAPS).toLowerCase()).not.toMatch(/heartbeat_?(ms|interval|rate|count)|"heartbeat"/);
  });
  it('fixtures are deep-frozen once the adapter module is loaded', () => {
    make();
    expect(Object.isFrozen(EVIDENCE[0]!.checks[0])).toBe(true);
    expect(Object.isFrozen(INCIDENTS[0]!.findings)).toBe(true);
    expect(Object.isFrozen(CUSTODY[0]!.events[0])).toBe(true);
  });
});

describe('custody continuity presentation (SM-07)', () => {
  it('continuous as recorded when every action links to its predecessor', () => {
    expect(assessTimeline(timeline('EV-SYN-000310', 3).events, true).continuity).toBe('CONTINUOUS_AS_RECORDED');
  });
  it('broken when a referenced predecessor is missing', () => {
    const a = assessTimeline(timeline('EV-SYN-000420', 1).events, true);
    expect(a.continuity).toBe('BROKEN');
    expect(a.counts.MISSING_PREDECESSOR).toBe(1);
  });
  it('broken when an action is recorded before its predecessor', () => {
    const a = assessTimeline(timeline('EV-SYN-000903', 1).events, true);
    expect(a.counts.TIMELINE_INCONSISTENT).toBe(1);
    expect(a.continuity).toBe('BROKEN');
  });
  it('disputed when two actions claim the same predecessor; both are kept', () => {
    const t = timeline('EV-SYN-000901', 1);
    const a = assessTimeline(t.events, true);
    expect(a.continuity).toBe('DISPUTED');
    expect(a.counts.PARALLEL_CLAIM).toBe(2);
    expect(a.assessments).toHaveLength(t.events.length);
  });
  it('incomplete and empty timelines never conclude continuity', () => {
    expect(assessTimeline(timeline('EV-SYN-000905', 1).events, false).continuity).toBe('INCOMPLETE');
    expect(assessTimeline([], true).continuity).toBe('EMPTY');
  });
  it('counts MISSING, UNTRUSTED and INVALID signatures as failures and never infers receipt', () => {
    expect(assessTimeline(timeline('EV-SYN-000904', 1).events, true).signatureFailures).toBe(2);
    expect(assessTimeline(timeline('EV-SYN-000310', 2).events, true).signatureFailures).toBe(1);
    const rel = assessTimeline(timeline('EV-SYN-000310', 3).events, true).assessments.find((x) => x.event.transfer)!;
    expect(rel.receiptInferred).toBe(false);
    expect(rel.notes.join(' ')).toMatch(/not inferred/);
  });
});

describe('A02 adapter scope projection (presentation simulation)', () => {
  it('denies Vault, Provenance and Custody to the SOC manager (no CAP-08/10/11 grant) but not Incidents', async () => {
    const a = make();
    const s = scope('ACT-SOC-MANAGER');
    expect((await a.listEvidence(s, eq)).state).toBe('denied');
    expect((await a.listProjections(s)).state).toBe('denied');
    expect((await a.listCustody(s, { text: '', action: '', actor: '', state: '', recipientType: '', from: '', to: '' })).state).toBe('denied');
    expect((await a.listIncidents(s, { text: '', state: '', severity: '', owner: '', rule: '', evidence: '', from: '', to: '' })).state).toBe('ready');
  });
  it('returns only the simulated tenant’s evidence; foreign and non-existent IDs are indistinguishable', async () => {
    const a = make();
    const r = await a.listEvidence(scope('ACT-FORENSIC'), eq);
    expect(r.state).toBe('ready');
    if (r.state !== 'ready') return;
    expect(r.data.scopeTotal).toBe(EVIDENCE.filter((e) => e.tenantId === 'TEN-SYN-ALPHA').length);
    const foreign = await a.getEvidence(scope('ACT-FORENSIC'), 'EV-SYN-B00001');
    const missing = await a.getEvidence(scope('ACT-FORENSIC'), 'EV-SYN-999999');
    const malformed = await a.getEvidence(scope('ACT-FORENSIC'), '<script>');
    expect(foreign).toEqual(missing);
    expect(malformed).toEqual(missing);
    expect(foreign.state).toBe('denied');
  });
  it('resolves exact versions; a bare ID resolves to the latest version and lists all versions', async () => {
    const a = make();
    const bare = await a.getEvidence(scope('ACT-FORENSIC'), 'EV-SYN-000310');
    const v2 = await a.getEvidence(scope('ACT-FORENSIC'), 'EV-SYN-000310@2');
    expect(bare.state === 'ready' && [bare.data.item.version, bare.data.versions]).toEqual([3, [2, 3]]);
    expect(v2.state === 'ready' && v2.data.item.version).toBe(2);
    expect((await a.getEvidence(scope('ACT-FORENSIC'), 'EV-SYN-000310@9')).state).toBe('denied');
  });
  it('filters: latest-only collapses versions; integrity disposition filter; pagination is bounded to 100', async () => {
    const a = make();
    const all = await a.listEvidence(scope('ACT-FORENSIC'), eq);
    const latest = await a.listEvidence(scope('ACT-FORENSIC'), { ...eq, version: 'latest' });
    const invalid = await a.listEvidence(scope('ACT-FORENSIC'), { ...eq, integrity: 'FAILED_INVALID' });
    const huge = await a.listEvidence(scope('ACT-FORENSIC'), { ...eq, pageSize: 10_000 });
    if (all.state !== 'ready' || latest.state !== 'ready' || invalid.state !== 'ready' || huge.state !== 'ready') throw new Error('not ready');
    expect(latest.data.total).toBeLessThan(all.data.total);
    expect(invalid.data.items.map((e) => `${e.id}@${e.version}`)).toContain('EV-SYN-000310@2');
    expect(huge.data.items.length).toBeLessThanOrEqual(100);
  });
  it('the external verifier sees only the disclosed slice (released evidence and a PARTIAL graph slice)', async () => {
    const a = make();
    const v = scope('ACT-VERIFIER');
    const ev = await a.listEvidence(v, eq);
    expect(ev.state === 'ready' && ev.data.items.map((e) => `${e.id}@${e.version}`)).toEqual(['EV-SYN-000310@3']);
    const g = await a.getProjection(v, 'incident:INC-SYN-0007');
    expect(g.state).toBe('ready');
    if (g.state !== 'ready') return;
    expect(g.data.suppliedCompleteness).toBe('PARTIAL');
    expect(g.data.nodes.map((n) => n.id)).not.toContain('INC-SYN-0007');
    expect(g.data.nodes.map((n) => n.id)).not.toContain('EV-SYN-000310@2');
    expect((await a.getProjection(v, 'case:valid-derivation')).state).toBe('denied');
  });
  it('incident visibility: managers and auditors see tenant cases; others only owned or assigned cases', async () => {
    const a = make();
    const q = { text: '', state: '', severity: '', owner: '', rule: '', evidence: '', from: '', to: '' };
    const mgr = await a.listIncidents(scope('ACT-SOC-MANAGER'), q);
    const inc = await a.listIncidents(scope('ACT-INCIDENT', 'TEN-SYN-ALPHA', 'PRN-SYN-INCIDENT-1'), q);
    if (mgr.state !== 'ready' || inc.state !== 'ready') throw new Error('not ready');
    expect(mgr.data.map((i) => i.id)).not.toContain('INC-SYN-B001');
    expect(mgr.data.length).toBe(INCIDENTS.filter((i) => i.tenantId === 'TEN-SYN-ALPHA').length);
    expect(inc.data.every((i) => i.owner === 'syn.incident.01' || i.assignees.includes('syn.incident.01'))).toBe(true);
    expect(inc.data.length).toBeLessThan(mgr.data.length);
    expect((await a.getIncident(scope('ACT-INCIDENT', 'TEN-SYN-ALPHA', 'PRN-SYN-INCIDENT-1'), 'INC-SYN-0006')).state).toBe('denied');
    expect((await a.getIncident(scope('ACT-SOC-MANAGER', 'TEN-SYN-BRAVO', 'PRN-SYN-SOCMGR-B'), 'INC-SYN-0007')).state).toBe('denied');
  });
  it('separation of duties: the submitter cannot approve their own review; a different reviewer can (simulated only)', async () => {
    const a = make();
    const self = await a.simulateAction(scope('ACT-SOC-MANAGER', 'TEN-SYN-ALPHA', 'PRN-SYN-SOCMGR-1'), { capabilityId: 'CAP-15-02', operation: 'approve', targetId: 'INC-SYN-0009@v1', purpose: 'Close reviewed case', requesterId: 'PRN-SYN-SOCMGR-1' });
    expect(self.outcome).toBe('DENIED');
    const other = await a.simulateAction(scope('ACT-SOC-MANAGER', 'TEN-SYN-ALPHA', 'PRN-SYN-SOCMGR-1'), { capabilityId: 'CAP-15-02', operation: 'approve', targetId: 'INC-SYN-0008@v5', purpose: 'Close reviewed case', requesterId: 'PRN-SYN-INCIDENT-1' });
    expect(other.outcome).toBe('SIMULATED_REQUEST_RECORDED');
    const after = await a.getIncident(scope('ACT-SOC-MANAGER'), 'INC-SYN-0008');
    expect(after.state === 'ready' && after.data.state).toBe('REVIEW');
  });
  it('custodian cannot approve the transfer they proposed (SM-07, SoD)', async () => {
    const r = await make().simulateAction(scope('ACT-CUSTODIAN', 'TEN-SYN-ALPHA', 'PRN-SYN-CUSTODIAN-1'), { capabilityId: 'CAP-11-01', operation: 'approve', targetId: 'CUS-SYN-0906-1-03', purpose: 'Approve transfer', requesterId: 'PRN-SYN-CUSTODIAN-1' });
    expect(r.outcome).toBe('DENIED');
  });
  it('partial scenario marks missing parts as NOT_LOADED rather than inventing values', async () => {
    const r = await make('partial').listEvidence(scope('ACT-FORENSIC'), eq);
    expect(r.state).toBe('partial');
    if (r.state !== 'partial') return;
    expect(r.missingParts).toEqual(['Custody continuity']);
    for (const e of r.data.items) for (const c of e.checks.filter((x) => x.dimension === 'CUSTODY')) expect([c.outcome, c.basis]).toEqual([null, 'NOT_LOADED']);
    const t = await make('partial').getCustodyTimeline(scope('ACT-CUSTODIAN'), 'EV-SYN-000310@3');
    expect(t.state === 'partial' && t.data.complete).toBe(false);
  });
  it('error, unavailable and empty scenarios apply to every A02 read', async () => {
    for (const s of ['error', 'unavailable', 'empty'] as const) {
      const a = make(s);
      expect((await a.listEvidence(scope('ACT-FORENSIC'), eq)).state).toBe(s);
      expect((await a.getProjection(scope('ACT-FORENSIC'), 'case:valid-derivation')).state).toBe(s);
      expect((await a.getIncident(scope('ACT-SOC-MANAGER'), 'INC-SYN-0007')).state).toBe(s);
    }
  });
  it('returned data is a clone: mutating a view model cannot change fixtures', async () => {
    const a = make();
    const r = await a.getEvidence(scope('ACT-FORENSIC'), 'EV-SYN-000310@2');
    if (r.state !== 'ready') throw new Error('not ready');
    r.data.item.checks[0]!.outcome = 'VALID';
    const again = await a.getEvidence(scope('ACT-FORENSIC'), 'EV-SYN-000310@2');
    expect(again.state === 'ready' && again.data.item.checks[0]!.outcome).toBe('INVALID');
  });
});

describe('unconfigured production adapter (A02 methods)', () => {
  it('returns unavailable for every A02 read and fabricates nothing', async () => {
    const p = createUnconfiguredProductionAdapter();
    const s = scope('ACT-FORENSIC');
    const results = await Promise.all([
      p.listEvidence(s, eq), p.getEvidence(s, 'EV-SYN-000310'), p.listProjections(s), p.getProjection(s, 'case:valid-derivation'),
      p.listCustody(s, { text: '', action: '', actor: '', state: '', recipientType: '', from: '', to: '' }), p.getCustodyTimeline(s, 'EV-SYN-000310'),
      p.listIncidents(s, { text: '', state: '', severity: '', owner: '', rule: '', evidence: '', from: '', to: '' }), p.getIncident(s, 'INC-SYN-0007'),
    ]);
    expect(results.map((r) => r.state)).toEqual(Array(8).fill('unavailable'));
  });
});

import { describe, expect, it } from 'vitest';
import { createSyntheticAdapter } from './syntheticAdapter';
import { createUnconfiguredProductionAdapter } from '../production/unconfiguredProductionAdapter';
import { RECOVERY, REPORTS, SERVICES } from './a04Fixtures';
import { parseReportKey } from './syntheticA04';
import type { FixtureScenario } from '../types';
import type { SimulatedScope } from '../../../domain/viewModels';
import type { AuditQuery, ReportQuery } from '../../../domain/a04ViewModels';

// A04 adapter tests: presentation-layer scope simulation for DASH-10/11/12/16 (no backend authorization).
const PRINCIPAL: Record<string, string> = {
  'ACT-SOC-MANAGER': 'PRN-SYN-SOCMGR-1', 'ACT-INCIDENT': 'PRN-SYN-INCIDENT-1', 'ACT-AUDITOR': 'PRN-SYN-AUDITOR-1', 'ACT-CUSTODIAN': 'PRN-SYN-CUSTODIAN-1',
  'ACT-PLATFORM': 'PRN-SYN-PLATFORM-1', 'ACT-VERIFIER': 'PRN-SYN-VERIFIER-1', 'ACT-ORG-ADMIN': 'PRN-SYN-ALPHA-ADMIN', 'ACT-FORENSIC': 'PRN-SYN-FORENSIC-1',
};
const scope = (actorId: string, tenantId = 'TEN-SYN-ALPHA'): SimulatedScope => ({ actorId, tenantId, principalId: PRINCIPAL[actorId] ?? 'PRN-SYN-X' });
const mk = (scenario: FixtureScenario = 'nominal') => createSyntheticAdapter({ latencyMs: 0, getScenario: () => scenario });
const RQ: ReportQuery = { text: '', category: '', state: '', from: '', to: '', page: 1, pageSize: 50 };
const AQ: AuditQuery = { text: '', outcome: '', segment: '', actor: '', action: '', from: '', to: '', page: 1, pageSize: 50 };
function data<T>(r: { state: string; data?: T }): T {
  expect(r.state).toBe('ready');
  return r.data as T;
}

describe('A04 fixture hygiene', () => {
  it('report, service and recovery fixtures are frozen', () => {
    for (const f of [REPORTS, SERVICES, RECOVERY]) expect(Object.isFrozen(f)).toBe(true);
  });
  it('report keys parse strictly', () => {
    expect(parseReportKey('RPT-SYN-0001@2')).toEqual({ id: 'RPT-SYN-0001', version: 2 });
    expect(parseReportKey('RPT-SYN-0001')).toEqual({ id: 'RPT-SYN-0001', version: null });
    for (const bad of ['RPT-SYN-1', 'rpt-syn-0001', 'RPT-SYN-0001@', 'RPT-SYN-0001@x', '../RPT-SYN-0001', '']) expect(parseReportKey(bad).id).toBe('');
  });
  it('no report claims a signed, certified, admissible or hackathon/competition status', () => {
    const text = JSON.stringify(REPORTS).toLowerCase();
    for (const w of ['hackathon', 'competition dossier', 'court-admissible report', 'certified report']) expect(text).not.toContain(w);
    for (const r of REPORTS) expect(r.limitations.some((l) => /not signed, not certified, not court-admissible/.test(l))).toBe(true);
  });
});

describe('DASH-10 verification catalogue', () => {
  it('discloses the sixteen packages to the verifier; production trust is not configured', async () => {
    const c = data(await mk().getVerificationCatalog(scope('ACT-VERIFIER')));
    expect(c.packages).toHaveLength(16);
    expect(c.productionTrust.status).toBe('NOT_CONFIGURED');
    expect(c.packageFormat).toBe('veritrace-a04-prototype-package/0');
  });
  it('roles without CAP-22 and foreign tenants are denied uniformly', async () => {
    const a = mk();
    expect((await a.getVerificationCatalog(scope('ACT-ANALYST'))).state).toBe('denied');
    expect((await a.getVerificationPackage(scope('ACT-ANALYST'), 'PKG-SYN-0001')).state).toBe('denied');
    expect(data(await a.getVerificationCatalog(scope('ACT-VERIFIER', 'TEN-SYN-BRAVO'))).packages).toHaveLength(0);
    for (const id of ['PKG-SYN-9999', 'pkg-syn-0001', '../PKG-SYN-0001', '']) expect((await a.getVerificationPackage(scope('ACT-VERIFIER'), id)).state).toBe('denied');
    expect((await a.getVerificationPackage(scope('ACT-VERIFIER', 'TEN-SYN-BRAVO'), 'PKG-SYN-0001')).state).toBe('denied');
  });
  it('serves the exact original package text', async () => {
    const r = data(await mk().getVerificationPackage(scope('ACT-VERIFIER'), 'PKG-SYN-0001'));
    const digest = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(r.text))).toString('hex');
    expect(digest).toBe(r.meta.fileSha256);
  });
});

describe('DASH-11 reports', () => {
  it('lists the latest permitted version per report, with counts from the permitted scope only', async () => {
    const p = data(await mk().listReports(scope('ACT-SOC-MANAGER'), RQ));
    const ids = p.items.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(p.items.find((r) => r.id === 'RPT-SYN-0001')!.version).toBe(2);
    expect(p.total).toBe(p.scopeTotal);
    expect(p.items.every((r) => r.tenantId === 'TEN-SYN-ALPHA')).toBe(true);
  });
  it('drafts are visible to participants only; readers see the same denial as a missing id', async () => {
    const a = mk();
    expect(data(await a.getReport(scope('ACT-INCIDENT'), 'RPT-SYN-0003')).item.state).toBe('DRAFT');
    expect((await a.getReport(scope('ACT-AUDITOR'), 'RPT-SYN-0003')).state).toBe('denied');
    expect((await a.getReport(scope('ACT-AUDITOR'), 'RPT-SYN-0999')).state).toBe('denied');
    const auditorList = data(await a.listReports(scope('ACT-AUDITOR'), RQ));
    expect(auditorList.items.some((r) => r.state === 'DRAFT' || r.state === 'REVIEWED')).toBe(false);
  });
  it('filters by text, category, state and date; pagination clamps', async () => {
    const a = mk();
    expect(data(await a.listReports(scope('ACT-SOC-MANAGER'), { ...RQ, state: 'WITHDRAWN' })).items.map((r) => r.id)).toEqual(['RPT-SYN-0008']);
    expect(data(await a.listReports(scope('ACT-SOC-MANAGER'), { ...RQ, text: 'PKG-SYN-0001' })).items.length).toBeGreaterThan(0);
    expect(data(await a.listReports(scope('ACT-SOC-MANAGER'), { ...RQ, category: 'SYSTEM_HEALTH' })).items.every((r) => r.category === 'SYSTEM_HEALTH')).toBe(true);
    expect(data(await a.listReports(scope('ACT-SOC-MANAGER'), { ...RQ, from: '2999-01-01' })).items).toHaveLength(0);
    const page = data(await a.listReports(scope('ACT-SOC-MANAGER'), { ...RQ, pageSize: 10, page: 999 }));
    expect(page.items.length).toBeGreaterThan(0);
  });
  it('historical versions remain readable and keep their supersession link', async () => {
    const r = data(await mk().getReport(scope('ACT-SOC-MANAGER'), 'RPT-SYN-0001@1'));
    expect(r.item.state).toBe('SUPERSEDED');
    expect(r.item.supersededBy).toBe('RPT-SYN-0001@2');
    expect(r.versions).toEqual([1, 2]);
  });
  it('a report approval by its preparer is refused (separation of duties); others are simulated only', async () => {
    const a = mk();
    const self = await a.simulateAction({ actorId: 'ACT-ORG-ADMIN', tenantId: 'TEN-SYN-ALPHA', principalId: 'PRN-SYN-ALPHA-ADMIN' }, { capabilityId: 'CAP-23-02', operation: 'approve', targetId: 'RPT-SYN-0005@2', purpose: 'Approve my own report', requesterId: 'PRN-SYN-ALPHA-ADMIN' });
    expect(self.outcome).toBe('DENIED');
    const ok = await a.simulateAction(scope('ACT-ORG-ADMIN'), { capabilityId: 'CAP-23-02', operation: 'approve', targetId: 'RPT-SYN-0005@2', purpose: 'Approve reviewed report', requesterId: 'PRN-SYN-CUSTODIAN-1' });
    expect(ok.outcome).toBe('SIMULATED_REQUEST_RECORDED');
    expect(data(await a.getReport(scope('ACT-ORG-ADMIN'), 'RPT-SYN-0005')).item.state).toBe('REVIEWED');
  });
});

describe('DASH-12 audit', () => {
  it('projection follows the canonical matrix', async () => {
    const a = mk();
    expect(data(await a.listAuditEntries(scope('ACT-AUDITOR'), AQ)).projection).toBe('FULL');
    expect(data(await a.listAuditEntries(scope('ACT-PLATFORM'), AQ)).projection).toBe('METADATA_ONLY');
    expect(data(await a.listAuditEntries(scope('ACT-VERIFIER'), AQ)).projection).toBe('CUSTODY_ONLY');
    expect((await a.listAuditEntries(scope('ACT-ANALYST'), AQ)).state).toBe('denied');
  });
  it('metadata-only projection removes actor, target, purpose and detail but keeps integrity references', async () => {
    const p = data(await mk().listAuditEntries(scope('ACT-PLATFORM'), AQ));
    for (const e of p.items) {
      expect([e.actorPrincipal, e.target, e.purpose, e.detail, e.correlationId]).toEqual([null, null, null, null, null]);
      expect(e.integrity.redacted).toBe(true);
      expect(e.integrity.recordedHead).toMatch(/^[0-9a-f]{64}$/);
    }
  });
  it('custody-only projection contains only custody/verification actions and hides segment recomputation', async () => {
    const a = mk();
    const p = data(await a.listAuditEntries(scope('ACT-VERIFIER'), AQ));
    expect(p.items.length).toBeGreaterThan(0);
    expect(p.items.every((e) => /^(custody|verification)\./.test(e.action ?? ''))).toBe(true);
    expect(p.scopeTotal).toBe(p.items.length);
    expect((await a.getAuditSegment(scope('ACT-VERIFIER'), 'AUD-SEG-ALPHA-01')).state).toBe('denied');
  });
  it('tenant isolation and uniform denial for entries and segments', async () => {
    const a = mk();
    expect((await a.getAuditSegment(scope('ACT-AUDITOR'), 'AUD-SEG-BRAVO-01')).state).toBe('denied');
    expect((await a.getAuditSegment(scope('ACT-AUDITOR'), 'AUD-SEG-NOPE-01')).state).toBe('denied');
    expect((await a.getAuditEntry(scope('ACT-AUDITOR'), 'AUD-SYN-BRAVO01-001')).state).toBe('denied');
    const p = data(await a.listAuditEntries(scope('ACT-AUDITOR'), AQ));
    expect(p.items.every((e) => e.tenant === 'TEN-SYN-ALPHA')).toBe(true);
    expect(p.segments.every((s) => s.tenant === 'TEN-SYN-ALPHA')).toBe(true);
  });
  it('filters by outcome, segment, actor role and action family', async () => {
    const a = mk();
    for (const o of ['RECORDED', 'DENIED', 'SIMULATED'] as const) expect(data(await a.listAuditEntries(scope('ACT-AUDITOR'), { ...AQ, outcome: o })).items.every((e) => e.outcomeKind === o)).toBe(true);
    expect(data(await a.listAuditEntries(scope('ACT-AUDITOR'), { ...AQ, segment: 'AUD-SEG-ALPHA-02' })).items.every((e) => e.segment === 'AUD-SEG-ALPHA-02')).toBe(true);
    expect(data(await a.listAuditEntries(scope('ACT-AUDITOR'), { ...AQ, action: 'custody' })).items.every((e) => e.action!.startsWith('custody'))).toBe(true);
  });
  it('audit records contain no secret-like material', async () => {
    const p = data(await mk().listAuditEntries(scope('ACT-AUDITOR'), AQ));
    const text = JSON.stringify(p.items);
    expect(text).not.toMatch(/-----BEGIN|password|secret=|api[_-]?key|bearer\s|private[_ ]key/i);
  });
});

describe('DASH-16 system health', () => {
  it('platform sees every listed component; the custodian sees recovery only; others are denied', async () => {
    const a = mk();
    const full = data(await a.getSystemHealth(scope('ACT-PLATFORM')));
    expect(full.projection).toBe('FULL');
    expect(full.services.map((s) => s.id)).toEqual(SERVICES.map((s) => s.id));
    const rec = data(await a.getSystemHealth(scope('ACT-CUSTODIAN')));
    expect(rec.projection).toBe('RECOVERY_ONLY');
    expect(rec.services.map((s) => s.id)).toEqual(['SVC-SYN-RECOVERY']);
    expect((await a.getSystemHealth(scope('ACT-ANALYST'))).state).toBe('denied');
  });
  it('the Registry, chain and BCBCTI integrations are not configured and carry no reported status', () => {
    for (const id of ['SVC-SYN-REGISTRY', 'SVC-SYN-CHAIN', 'SVC-SYN-BCBCTI']) {
      const s = SERVICES.find((x) => x.id === id)!;
      expect([s.configuration, s.reportedStatus, s.lastObservedAt]).toEqual(['NOT_CONFIGURED', null, null]);
    }
  });
});

describe('A04 scenarios, cloning and the unconfigured production adapter', () => {
  it('error, unavailable and empty scenarios apply to every A04 read', async () => {
    for (const s of ['error', 'unavailable', 'empty'] as const) {
      const a = mk(s);
      expect((await a.getVerificationCatalog(scope('ACT-VERIFIER'))).state).toBe(s);
      expect((await a.listReports(scope('ACT-SOC-MANAGER'), RQ)).state).toBe(s);
      expect((await a.listAuditEntries(scope('ACT-AUDITOR'), AQ)).state).toBe(s);
      expect((await a.getSystemHealth(scope('ACT-PLATFORM'))).state).toBe(s);
    }
  });
  it('returned data is a clone', async () => {
    const a = mk();
    const r = data(await a.getReport(scope('ACT-AUDITOR'), 'RPT-SYN-0004'));
    r.item.state = 'RELEASED_TAMPERED';
    r.item.claims[0]!.outcome = 'VALID';
    expect(data(await a.getReport(scope('ACT-AUDITOR'), 'RPT-SYN-0004')).item.state).toBe('RELEASED');
  });
  it('the unconfigured production adapter returns unavailable for every A04 read', async () => {
    const p = createUnconfiguredProductionAdapter();
    const s = scope('ACT-AUDITOR');
    for (const r of [
      await p.getVerificationCatalog(s), await p.getVerificationPackage(s, 'PKG-SYN-0001'), await p.listReports(s, RQ), await p.getReport(s, 'RPT-SYN-0001'),
      await p.listAuditEntries(s, AQ), await p.getAuditEntry(s, 'AUD-SYN-ALPHA01-001'), await p.getAuditSegment(s, 'AUD-SEG-ALPHA-01'), await p.getSystemHealth(s),
    ]) expect(r.state).toBe('unavailable');
  });
});

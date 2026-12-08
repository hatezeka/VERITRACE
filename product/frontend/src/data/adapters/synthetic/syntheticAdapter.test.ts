import { describe, expect, it } from 'vitest';
import { createSyntheticAdapter } from './syntheticAdapter';
import { ASSETS, ORGANIZATIONS, PRINCIPALS } from './fixtures';
import { createUnconfiguredProductionAdapter } from '../production/unconfiguredProductionAdapter';
import type { FixtureScenario } from '../types';
import type { SimulatedScope } from '../../../domain/viewModels';

const q = { text: '', assetClass: '', lifecycle: '', evidence: '', page: 1, pageSize: 25 };
const scope = (actorId: string, tenantId = 'TEN-SYN-ALPHA', principalId = 'PRN-X'): SimulatedScope => ({ actorId, tenantId, principalId });
const make = (s: FixtureScenario = 'nominal') => createSyntheticAdapter({ latencyMs: 0, getScenario: () => s });

describe('synthetic adapter scope projection', () => {
  it('returns only the simulated tenant’s assets', async () => {
    const r = await make().listAssets(scope('ACT-ORG-ADMIN'), { ...q, pageSize: 100 });
    expect(r.state).toBe('ready');
    if (r.state !== 'ready') return;
    const expected = ASSETS.filter((a) => a.owningOrgId === 'TEN-SYN-ALPHA').length;
    expect(r.data.scopeTotal).toBe(expected);
    expect(r.data.items.every((a) => a.owningOrgId === 'TEN-SYN-ALPHA')).toBe(true);
  });
  it('denies an asset from another tenant exactly like a non-existent one', async () => {
    const other = ASSETS.find((a) => a.owningOrgId === 'TEN-SYN-BRAVO')!;
    const a = make();
    expect((await a.getAsset(scope('ACT-ORG-ADMIN'), other.id)).state).toBe('denied');
    expect((await a.getAsset(scope('ACT-ORG-ADMIN'), 'AST-SYN-9999')).state).toBe('denied');
  });
  it('denies assets to a role without a CAP-04 grant', async () => {
    expect((await make().listAssets(scope('ACT-AUDITOR'), q)).state).toBe('denied');
  });
  it('filters by search text, class, lifecycle and evidence outcome', async () => {
    const a = make();
    const r = await a.listAssets(scope('ACT-ORG-ADMIN'), { ...q, text: 'AST-SYN-0001' });
    expect(r.state === 'ready' && r.data.items.map((x) => x.id)).toEqual(['AST-SYN-0001']);
    const inv = await a.listAssets(scope('ACT-ORG-ADMIN'), { ...q, evidence: 'INVALID', pageSize: 100 });
    if (inv.state !== 'ready') throw new Error('expected ready');
    expect(inv.data.total).toBeGreaterThan(0);
    expect(inv.data.items.every((x) => x.evidence.some((e) => e.integrity === 'INVALID'))).toBe(true);
    const srv = await a.listAssets(scope('ACT-ORG-ADMIN'), { ...q, assetClass: 'SERVER', lifecycle: 'ACTIVE', pageSize: 100 });
    if (srv.state !== 'ready') throw new Error('expected ready');
    expect(srv.data.items.every((x) => x.assetClass === 'SERVER' && x.lifecycle === 'ACTIVE')).toBe(true);
  });
  it('organization admin sees only own tenant; platform sees all without membership detail', async () => {
    const a = make();
    const own = await a.listOrganizations(scope('ACT-ORG-ADMIN'));
    expect(own.state === 'ready' && own.data.map((o) => o.id)).toEqual(['TEN-SYN-ALPHA']);
    const plat = await a.listOrganizations(scope('ACT-PLATFORM'));
    if (plat.state !== 'ready') throw new Error('expected ready');
    expect(plat.data).toHaveLength(ORGANIZATIONS.length);
    expect(plat.data.every((o) => o.membership === null)).toBe(true);
    expect((await a.getOrganization(scope('ACT-ORG-ADMIN'), 'TEN-SYN-BRAVO')).state).toBe('denied');
    expect((await a.listOrganizations(scope('ACT-ANALYST'))).state).toBe('denied');
  });
  it('stakeholder receives a reduced published projection of Command', async () => {
    const r = await make().getCommandOverview(scope('ACT-STAKEHOLDER'));
    if (r.state !== 'ready') throw new Error('expected ready');
    expect(r.data.assessments).toHaveLength(0);
    expect(r.data.incidents.every((i) => i.status === 'CLOSED')).toBe(true);
    expect(r.data.projectionNote).toBeTruthy();
  });
  it('principals are tenant-scoped for organization admins', async () => {
    const r = await make().listPrincipals(scope('ACT-ORG-ADMIN', 'TEN-SYN-BRAVO'), { text: '', role: '', status: '', kind: '' });
    if (r.state !== 'ready') throw new Error('expected ready');
    expect(r.data.map((p) => p.id).sort()).toEqual(PRINCIPALS.filter((p) => p.tenantId === 'TEN-SYN-BRAVO').map((p) => p.id).sort());
  });
});

describe('fixture scenarios produce distinct states', () => {
  it.each([
    ['empty', 'empty'],
    ['error', 'error'],
    ['unavailable', 'unavailable'],
    ['partial', 'partial'],
  ] as const)('%s → %s', async (scenario, state) => {
    const r = await make(scenario).getCommandOverview(scope('ACT-SOC-MANAGER'));
    expect(r.state).toBe(state);
  });
  it('partial results never report the missing parts as zero-valued data', async () => {
    const r = await make('partial').getCommandOverview(scope('ACT-SOC-MANAGER'));
    if (r.state !== 'partial') throw new Error('expected partial');
    expect(r.missingParts).toEqual(['Security event trends', 'Service availability']);
  });
  it('denial takes precedence over the empty scenario (no hidden-count leak)', async () => {
    expect((await make('empty').listAssets(scope('ACT-AUDITOR'), q)).state).toBe('denied');
  });
});

describe('simulated actions', () => {
  it('denies unauthorized actions and records nothing', async () => {
    const a = make();
    const r = await a.simulateAction(scope('ACT-ANALYST'), { capabilityId: 'CAP-04-01', operation: 'manage', targetId: 'x', purpose: 'Register a test asset' });
    expect(r.outcome).toBe('DENIED');
    expect(a.simulatedLog).toHaveLength(0);
  });
  it('denies self-approval (separation of duties)', async () => {
    const r = await make().simulateAction(scope('ACT-ORG-ADMIN', 'TEN-SYN-ALPHA', 'PRN-A'), { capabilityId: 'CAP-02-02', operation: 'approve', targetId: 'x', purpose: 'Approve own request', requesterId: 'PRN-A' });
    expect(r.outcome).toBe('DENIED');
  });
  it('validates input', async () => {
    const r = await make().simulateAction(scope('ACT-ORG-ADMIN'), { capabilityId: 'CAP-01-02', operation: 'request', targetId: 'x', purpose: 'short', expiresAt: '2020-01-01' });
    expect(r.outcome).toBe('INVALID_INPUT');
    if (r.outcome !== 'INVALID_INPUT') return;
    expect(Object.keys(r.errors).sort()).toEqual(['expiresAt', 'purpose']);
    const ctl = await make().simulateAction(scope('ACT-ORG-ADMIN'), { capabilityId: 'CAP-01-02', operation: 'request', targetId: 'x', purpose: 'valid text\u0007bell', expiresAt: '2027-01-01' });
    expect(ctl.outcome).toBe('INVALID_INPUT');
  });
  it('an allowed action only records a simulated request and leaves protected state unchanged', async () => {
    const before = JSON.stringify(PRINCIPALS);
    const a = make();
    const r = await a.simulateAction(scope('ACT-ORG-ADMIN'), { capabilityId: 'CAP-01-02', operation: 'request', targetId: 'PRN-SYN-ANALYST-7', purpose: 'Grant analyst role for exercise', expiresAt: '2027-03-01' });
    expect(r.outcome).toBe('SIMULATED_REQUEST_RECORDED');
    expect(JSON.stringify(PRINCIPALS)).toBe(before);
    expect(Object.isFrozen(PRINCIPALS[0])).toBe(true);
  });
  it('returned view models are copies; mutating them cannot alter fixtures', async () => {
    const r = await make().getAsset(scope('ACT-ORG-ADMIN'), 'AST-SYN-0001');
    if (r.state !== 'ready') throw new Error('expected ready');
    r.data.lifecycle = 'REVOKED';
    expect(ASSETS[0]!.lifecycle).not.toBe('REVOKED');
  });
});

describe('unconfigured production adapter', () => {
  it('never fabricates data: all reads unavailable, actions denied', async () => {
    const p = createUnconfiguredProductionAdapter();
    const s = scope('ACT-ORG-ADMIN');
    for (const r of [await p.getCommandOverview(s), await p.listAssets(s, q), await p.listOrganizations(s), await p.listPrincipals(s, { text: '', role: '', status: '', kind: '' })]) {
      expect(r.state).toBe('unavailable');
    }
    expect((await p.simulateAction(s, { capabilityId: 'CAP-01-02', operation: 'request', targetId: 'x', purpose: 'xxxxxxxxxx' })).outcome).toBe('DENIED');
  });
});

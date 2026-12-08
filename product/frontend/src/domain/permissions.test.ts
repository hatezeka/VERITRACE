import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ACTORS, GRANTS, canSeeDashboard, findGrant, projectAction } from './permissions';

// Independent oracle: re-read the canonical CSV directly from the repository.
const csv = readFileSync(resolve(__dirname, '../../../../docs/product/ROLE_CAPABILITY_MATRIX.csv'), 'utf8');
const oracle = csv
  .trim()
  .split(/\r?\n/)
  .slice(1)
  .map((l) => l.match(/"([^"]*)"/g)!.map((x) => x.slice(1, -1)));

describe('canonical role-capability matrix projection', () => {
  it('contains exactly the 350 canonical grants and 14 actors', () => {
    expect(GRANTS).toHaveLength(350);
    expect(oracle).toHaveLength(350);
    expect(ACTORS).toHaveLength(14);
  });
  it('matches every CSV row (actor, capability, operation)', () => {
    for (const [actor, cap, op] of oracle) {
      expect(findGrant(actor!, cap!, op as never), `${actor} ${cap} ${op}`).not.toBeNull();
    }
  });
  it('denies operations absent from the matrix', () => {
    expect(findGrant('ACT-ANALYST', 'CAP-01-02', 'approve')).toBeNull();
    expect(findGrant('ACT-STAKEHOLDER', 'CAP-04-01', 'manage')).toBeNull();
    expect(findGrant('ACT-ORG-ADMIN', 'CAP-02-01', 'approve')).toBeNull();
    expect(findGrant('NOT-AN-ACTOR', 'CAP-01-01', 'request')).toBeNull();
  });
  it('projects known grants from the matrix', () => {
    expect(projectAction('ACT-ORG-ADMIN', 'CAP-04-01', 'manage').allowed).toBe(true);
    expect(projectAction('ACT-PLATFORM', 'CAP-02-01', 'approve').allowed).toBe(true);
    expect(projectAction('ACT-ANALYST', 'CAP-04-01', 'manage').allowed).toBe(false);
  });
  it('enforces separation of duties in the projection', () => {
    const r = projectAction('ACT-ORG-ADMIN', 'CAP-02-02', 'approve', { principalId: 'P1', requesterId: 'P1' });
    expect(r.allowed).toBe(false);
    expect(r.reason).toMatch(/Separation of duties/);
    expect(projectAction('ACT-ORG-ADMIN', 'CAP-02-02', 'approve', { principalId: 'P1', requesterId: 'P2' }).allowed).toBe(true);
  });
  it('dashboard visibility follows CAP-23-04 (collector and integration have none)', () => {
    expect(canSeeDashboard('ACT-ANALYST')).toBe(true);
    expect(canSeeDashboard('ACT-PLATFORM')).toBe(true);
    expect(canSeeDashboard('ACT-COLLECTOR')).toBe(false);
    expect(canSeeDashboard('ACT-INTEGRATION')).toBe(false);
  });
});

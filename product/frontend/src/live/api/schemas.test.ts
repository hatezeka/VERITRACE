import { ok } from 'node:assert/strict';
import { describe, expect, it } from 'vitest';
import { decode } from './decode';
import * as S from './schemas';
import samples from './__contract__/mec0402-samples.json';

const s = samples.samples as Record<string, unknown>;
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x));

describe('MEC04.02 response contracts (captured from the isolated laboratory, TEST DOUBLE)', () => {
  const cases: Array<[string, unknown, unknown]> = [
    ['login', S.LoginResponse, s.login], ['me', S.Principal, s.me], ['evidence list', S.EvidenceList, s.evidence_list],
    ['evidence detail', S.EvidenceDetail, s.evidence_detail], ['intent list', S.IntentList, s.intent_list],
    ['intent detail (requalified)', S.IntentDetail, s.intent_detail_requalified], ['intent detail (verified)', S.IntentDetail, s.intent_detail_verified],
    ['intent detail (manual review)', S.IntentDetail, s.intent_detail_manual_review], ['batches', S.BatchList, s.batches],
    ['package list', S.PackageList, s.package_list], ['package detail', S.PackageDetail, s.package_detail], ['verify run', S.VerificationRun, s.verify_run],
    ['audit', S.AuditList, s.audit], ['users', S.UserList, s.users], ['system health', S.SystemHealth, s.health], ['error 401', S.ErrorBody, s.error_401],
  ];
  for (const [name, d, v] of cases) {
    it(`decodes ${name}`, () => {
      expect(() => decode(d as Parameters<typeof decode>[0], v)).not.toThrow();
    });
  }

  it('drops the server filesystem path from verification reports', () => {
    const raw = s.verify_run as { report: { package: { path?: string } } };
    expect(typeof raw.report.package.path).toBe('string');
    const run = decode(S.VerificationRun, raw);
    expect(JSON.stringify(run)).not.toContain('PATH');
    expect(Object.keys(run.report!.package)).toEqual(['sha256']);
  });

  it('keeps the failed run state when the verifier has no structured report', () => {
    const sample = s.verify_run as Record<string, unknown>;
    const run = decode(S.VerificationRun, {
      ...sample,
      state: 'FAILED',
      disposition: null,
      exit_code: 3,
      report: { error: 'verifier produced no structured report', checks: [] },
    });
    expect(run).toMatchObject({ state: 'FAILED', disposition: null, exit_code: 3, report: null });
  });

  it('rejects malformed responses instead of partially accepting them', () => {
    const ev = clone(s.evidence_list) as { items: Array<Record<string, unknown>> };
    const [item] = ev.items;
    ok(item, 'The evidence list sample must contain an item');
    item.raw_sha256 = 'zz';
    expect(() => decode(S.EvidenceList, ev)).toThrow(/items\[0\]\.raw_sha256/);
    const it2 = clone(s.intent_detail_verified) as Record<string, unknown>;
    delete it2.genuine_anchor;
    expect(() => decode(S.IntentDetail, it2)).toThrow(/genuine_anchor/);
    const st = clone(s.intent_detail_verified) as Record<string, unknown>;
    st.state = '<img src=x onerror=alert(1)>';
    expect(() => decode(S.IntentDetail, st)).toThrow(/state: expected status code token/);
    expect(() => decode(S.EvidenceList, { items: 'x' })).toThrow();
    expect(() => decode(S.EvidenceList, null)).toThrow();
  });

  it('the sample token is redacted (no credential material in the repository)', () => {
    expect((s.login as { token: string }).token).toBe('REDACTED-NOT-A-TOKEN');
  });
});

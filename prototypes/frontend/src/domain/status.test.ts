import { describe, expect, it } from 'vitest';
import { parseOutcome, summarizeChecks, parseConfidence, parseRisk, parseLifecycle, type CheckInput } from './status';

const det = (status: unknown, required = true): CheckInput => ({ id: String(Math.random()), kind: 'DETERMINISTIC', status, required });

describe('parseOutcome', () => {
  it('accepts exact canonical tokens only', () => {
    expect(parseOutcome('VERIFIED')).toEqual({ outcome: 'VERIFIED', unrecognized: false, raw: 'VERIFIED' });
    expect(parseOutcome('INVALID').outcome).toBe('INVALID');
  });
  it.each([['verified'], ['Verified'], ['VERIFIED '], [' VERIFIED'], ['OK'], ['true'], [true], [1], [null], [undefined], [{}], ['<script>alert(1)</script>'], ['VERIFIED​']])(
    'coerces %j to INDETERMINATE and flags it',
    (v) => {
      const r = parseOutcome(v);
      expect(r.outcome).toBe('INDETERMINATE');
      expect(r.unrecognized).toBe(true);
    },
  );
  it('bounds diagnostic raw text length', () => {
    expect(parseOutcome('x'.repeat(1000)).raw.length).toBe(64);
  });
});

describe('summarizeChecks (noncompensating)', () => {
  it('returns VERIFIED only when every required check is VERIFIED', () => {
    expect(summarizeChecks([det('VERIFIED'), det('VERIFIED')]).outcome).toBe('VERIFIED');
  });
  it('an empty check set is INDETERMINATE, not success', () => {
    expect(summarizeChecks([]).outcome).toBe('INDETERMINATE');
    expect(summarizeChecks([det('VERIFIED', false)]).outcome).toBe('INDETERMINATE');
  });
  it('a deterministic INVALID dominates all other outcomes', () => {
    expect(summarizeChecks([det('VERIFIED'), det('INVALID'), det('PENDING')]).outcome).toBe('INVALID');
  });
  it('MISSING and UNAVAILABLE are never summarized as VERIFIED and stay distinct', () => {
    expect(summarizeChecks([det('VERIFIED'), det('MISSING')]).outcome).toBe('MISSING');
    expect(summarizeChecks([det('VERIFIED'), det('UNAVAILABLE')]).outcome).toBe('UNAVAILABLE');
    expect(summarizeChecks([det('MISSING'), det('UNAVAILABLE')]).outcome).toBe('MISSING');
  });
  it('a model-assisted VERIFIED cannot override a deterministic INVALID', () => {
    const r = summarizeChecks([det('INVALID'), { id: 'ml', kind: 'MODEL_ASSISTED', status: 'VERIFIED', required: true }]);
    expect(r.outcome).toBe('INVALID');
  });
  it('an optional failing check does not affect the summary but a required unknown does', () => {
    expect(summarizeChecks([det('VERIFIED'), det('INVALID', false)]).outcome).toBe('VERIFIED');
    expect(summarizeChecks([det('VERIFIED'), det('bogus')]).outcome).toBe('INDETERMINATE');
  });
  it('NOT_APPLICABLE on a required check is not treated as passing', () => {
    expect(summarizeChecks([det('VERIFIED'), det('NOT_APPLICABLE')]).outcome).toBe('INDETERMINATE');
  });
  it('counts blocking checks', () => {
    expect(summarizeChecks([det('VERIFIED'), det('PENDING'), det('STALE')]).blockingCount).toBe(2);
  });
});

describe('other parsers', () => {
  it('confidence accepts only finite numbers in [0,1]', () => {
    expect(parseConfidence(0.5)).toBe(0.5);
    for (const v of [-0.1, 1.01, NaN, Infinity, '0.9', null]) expect(parseConfidence(v)).toBeNull();
  });
  it('risk and lifecycle fall back to explicit unknown states', () => {
    expect(parseRisk('HIGH')).toBe('HIGH');
    expect(parseRisk('high')).toBe('UNASSESSED');
    expect(parseLifecycle('ACTIVE')).toBe('ACTIVE');
    expect(parseLifecycle('"><svg onload=alert(1)>')).toBe('UNKNOWN');
  });
});

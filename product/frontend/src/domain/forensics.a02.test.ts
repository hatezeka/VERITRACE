import { describe, expect, it } from 'vitest';
import {
  CHECK_OUTCOME, GAP_STATE, INCIDENT_STATE, INCIDENT_TRANSITIONS, CUSTODY_STATE, composeDisposition, parseToken, transitionsFrom, type EvidenceCheck,
} from './forensics';
import { findGrant } from './permissions';

const chk = (outcome: unknown, required = true, id = String(Math.random())): EvidenceCheck => ({ id, dimension: 'INTEGRITY', label: id, outcome, basis: 'FIXTURE_DECLARED', required });

describe('A02 vocabularies (canonical tokens only)', () => {
  it('uses the canonical verifier outcome set exactly', () => {
    expect(CHECK_OUTCOME.values).toEqual(['VALID', 'INVALID', 'UNTRUSTED', 'MISSING', 'UNAVAILABLE', 'INDETERMINATE', 'NOT_APPLICABLE']);
  });
  it('uses the SM-06, SM-07 and SM-09 state sets exactly', () => {
    expect(GAP_STATE.values).toEqual(['PENDING', 'DELAYED_RESOLVED', 'UNKNOWN', 'CONFIRMED_OBSERVABLE', 'REOPENED', 'CLOSED_SCOPE']);
    expect(CUSTODY_STATE.values).toEqual(['PROPOSED', 'AUTHORIZED', 'RECORDED', 'REJECTED', 'DISPUTED']);
    expect(INCIDENT_STATE.values).toEqual(['OPEN', 'TRIAGE', 'INVESTIGATING', 'REVIEW', 'HOLD', 'CLOSED', 'REOPENED']);
  });
  it('rejects near-miss tokens instead of coercing them', () => {
    for (const bad of ['valid', 'VALID ', ' VALID', 'Valid', 'VERIFIED', 1, null, undefined, {}, ['VALID']]) {
      const p = parseToken(CHECK_OUTCOME, bad);
      expect(p.value).toBeNull();
      expect(p.unrecognized).toBe(true);
    }
    expect(parseToken(CHECK_OUTCOME, 'VALID').value).toBe('VALID');
  });
});

describe('composeDisposition (INDEPENDENT_VERIFIER_SPECIFICATION disposition rule)', () => {
  it('fails on any required INVALID, even when everything else is VALID', () => {
    expect(composeDisposition([chk('VALID'), chk('INVALID'), chk('VALID')]).disposition).toBe('FAILED_INVALID');
  });
  it('INVALID dominates UNTRUSTED; UNTRUSTED dominates unresolved outcomes', () => {
    expect(composeDisposition([chk('UNTRUSTED'), chk('INVALID')]).disposition).toBe('FAILED_INVALID');
    expect(composeDisposition([chk('MISSING'), chk('UNTRUSTED')]).disposition).toBe('FAILED_UNTRUSTED');
  });
  it('reports unresolved required checks as a distinct non-success with a dominant reason', () => {
    expect(composeDisposition([chk('VALID'), chk('UNAVAILABLE'), chk('MISSING')])).toMatchObject({ disposition: 'UNRESOLVED', dominant: 'MISSING' });
    expect(composeDisposition([chk('VALID'), chk('INDETERMINATE')])).toMatchObject({ disposition: 'UNRESOLVED', dominant: 'INDETERMINATE' });
    expect(composeDisposition([chk('VALID'), chk(null)])).toMatchObject({ disposition: 'UNRESOLVED', dominant: 'NOT_RUN' });
  });
  it('never treats an unrecognised token as success', () => {
    expect(composeDisposition([chk('valid')])).toMatchObject({ disposition: 'UNRESOLVED', dominant: 'UNRECOGNISED' });
    expect(composeDisposition([chk('VERIFIED'), chk('VALID')]).disposition).toBe('UNRESOLVED');
  });
  it('succeeds only for the declared scope when all required applicable checks are VALID', () => {
    expect(composeDisposition([chk('VALID'), chk('NOT_APPLICABLE'), chk('INVALID', false)]).disposition).toBe('VALID_FOR_DECLARED_SCOPE');
  });
  it('is indeterminate when every required check is inapplicable or none are required', () => {
    expect(composeDisposition([chk('NOT_APPLICABLE'), chk('NOT_APPLICABLE')]).disposition).toBe('NO_REQUIRED_CHECKS');
    expect(composeDisposition([chk('VALID', false)]).disposition).toBe('NO_REQUIRED_CHECKS');
    expect(composeDisposition([]).disposition).toBe('NO_REQUIRED_CHECKS');
  });
  it('reports NOT_RUN when no required check has run', () => {
    expect(composeDisposition([chk(null), chk(undefined)]).disposition).toBe('NOT_RUN');
  });
});

describe('SM-09 transitions', () => {
  it('offers exactly the SM-09 allowed transitions and nothing else', () => {
    const pairs = INCIDENT_TRANSITIONS.map((t) => `${t.from}->${t.to}`).sort();
    expect(pairs).toEqual([
      'CLOSED->REOPENED', 'HOLD->INVESTIGATING', 'HOLD->REVIEW', 'INVESTIGATING->HOLD', 'INVESTIGATING->REVIEW', 'OPEN->TRIAGE',
      'REOPENED->INVESTIGATING', 'REVIEW->CLOSED', 'REVIEW->HOLD', 'REVIEW->INVESTIGATING', 'TRIAGE->INVESTIGATING',
    ]);
    expect(transitionsFrom('OPEN').map((t) => t.to)).toEqual(['TRIAGE']);
    expect(transitionsFrom('CLOSED').map((t) => t.to)).toEqual(['REOPENED']);
  });
  it('offers no transition from an unrecognised state', () => {
    expect(transitionsFrom('investigating')).toEqual([]);
    expect(transitionsFrom('CONTAINED')).toEqual([]);
    expect(transitionsFrom(undefined)).toEqual([]);
  });
  it('requires separation of duties on every review decision', () => {
    for (const t of INCIDENT_TRANSITIONS.filter((x) => x.from === 'REVIEW')) expect(t.separationOfDuties).toBe(true);
  });
  it('maps every transition to an operation that exists in the canonical matrix (grants nothing new)', () => {
    for (const t of INCIDENT_TRANSITIONS) {
      const someone = ['ACT-SOC-MANAGER', 'ACT-INCIDENT', 'ACT-FORENSIC', 'ACT-ANALYST', 'ACT-CUSTODIAN', 'ACT-AUDITOR'].some((a) => findGrant(a, t.capabilityId, t.operation));
      expect(someone, `${t.capabilityId} ${t.operation}`).toBe(true);
    }
  });
});

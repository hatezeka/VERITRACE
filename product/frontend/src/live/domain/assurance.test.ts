import { describe, expect, it } from 'vitest';
import { intentHeadline, mandatoryIntegrityFailed, registryStatusHeadline, requalificationHeadline, verificationHeadline } from './assurance';
import * as V from './vocabulary';

const base = { state: 'VERIFIED', reason: null, upstream_kind: 'TEST_DOUBLE', evidence_profile: 'MEC04_V1', genuine_anchor: false };

describe('intent assurance never collapses simulated, legacy or contradictory results into genuine verification', () => {
  it('TEST DOUBLE VERIFIED is simulated', () => {
    const h = intentHeadline(base);
    expect(h.cls).toBe('SIMULATED_VERIFIED');
    expect(h.tone).not.toBe('verified');
    expect(h.label).toMatch(/TEST DOUBLE/);
  });
  it('genuine only when state, upstream, profile and server flag all agree', () => {
    expect(intentHeadline({ ...base, upstream_kind: 'GENUINE_LAB', genuine_anchor: true }).cls).toBe('GENUINE_VERIFIED');
    expect(intentHeadline({ ...base, upstream_kind: 'GENUINE_LAB', genuine_anchor: false }).cls).toBe('LEGACY_SCOPE');
  });
  it('genuine flag contradicted by other fields is INCONCLUSIVE', () => {
    for (const v of [{ upstream_kind: 'TEST_DOUBLE' }, { evidence_profile: 'MEC03_V0', upstream_kind: 'GENUINE_LAB' }, { state: 'INVALID', upstream_kind: 'GENUINE_LAB' }]) {
      const h = intentHeadline({ ...base, genuine_anchor: true, ...v });
      expect(h.cls).toBe('INCONCLUSIVE');
      expect(h.inconsistency).toMatch(/genuine_anchor=true/);
    }
  });
  it('legacy and undeclared upstreams are not confirmed', () => {
    expect(intentHeadline({ ...base, upstream_kind: 'GENUINE_LAB', evidence_profile: 'MEC03_V0' }).cls).toBe('LEGACY_SCOPE');
    expect(intentHeadline({ ...base, upstream_kind: null }).cls).toBe('INCONCLUSIVE');
  });
  it('invalid, manual review and unknown states', () => {
    expect(intentHeadline({ ...base, state: 'INVALID', reason: 'REGISTRY_MISMATCH' }).cls).toBe('INVALID');
    expect(intentHeadline({ ...base, state: 'MANUAL_REVIEW' }).cls).toBe('MISSING_MANDATORY_EVIDENCE');
    expect(intentHeadline({ ...base, state: 'QUEUED' }).cls).toBe('PENDING');
    const u = intentHeadline({ ...base, state: 'SOMETHING_NEW' });
    expect(u.cls).toBe('INCONCLUSIVE');
    expect(u.tone).toBe('uncertain');
  });
  it('requalification keeps the original INVALID and is simulated unless bound against the genuine lab', () => {
    const inv = { ...base, state: 'INVALID', reason: 'REGISTRY_MISMATCH' };
    const sim = intentHeadline(inv, { intent_state: 'INVALID', intent_reason: 'REGISTRY_MISMATCH', latest_requalification: 'REQUALIFIED_SIMULATED', product_disposition: 'REQUALIFIED_SIMULATED_ORIGINAL_INVALID_RETAINED', genuine: false });
    expect(sim.cls).toBe('SIMULATED_VERIFIED');
    expect(sim.label).toMatch(/original INVALID retained/);
    const bound = intentHeadline({ ...inv, upstream_kind: 'GENUINE_LAB' }, { intent_state: 'INVALID', intent_reason: 'REGISTRY_MISMATCH', latest_requalification: 'REQUALIFIED_BOUND', product_disposition: 'REQUALIFIED_BOUND_ORIGINAL_INVALID_RETAINED', genuine: true });
    expect(bound.cls).toBe('GENUINE_VERIFIED');
    const contra = intentHeadline(inv, { intent_state: 'INVALID', intent_reason: null, latest_requalification: 'REQUALIFIED_SIMULATED', product_disposition: 'REQUALIFIED_SIMULATED_ORIGINAL_INVALID_RETAINED', genuine: true });
    expect(contra.cls).toBe('INCONCLUSIVE');
    const boundOnDouble = intentHeadline(inv, { intent_state: 'INVALID', intent_reason: null, latest_requalification: 'REQUALIFIED_BOUND', product_disposition: 'REQUALIFIED_BOUND_ORIGINAL_INVALID_RETAINED', genuine: true });
    expect(boundOnDouble.cls).not.toBe('GENUINE_VERIFIED');
  });
});

describe('verifier dispositions', () => {
  it('maps each disposition to its class', () => {
    expect(verificationHeadline({ state: 'COMPLETED', disposition: 'VERIFIED', exit_code: 0 }).cls).toBe('GENUINE_VERIFIED');
    expect(verificationHeadline({ state: 'COMPLETED', disposition: 'VERIFIED_SIMULATED', exit_code: 4 }).cls).toBe('SIMULATED_VERIFIED');
    expect(verificationHeadline({ state: 'COMPLETED', disposition: 'FAILED', exit_code: 1 }).cls).toBe('INVALID');
    expect(verificationHeadline({ state: 'COMPLETED', disposition: 'INCONCLUSIVE', exit_code: 2 }).cls).toBe('INCONCLUSIVE');
    expect(verificationHeadline({ state: 'COMPLETED', disposition: 'VERIFIED_LEGACY_SCOPE', exit_code: null }).cls).toBe('LEGACY_SCOPE');
    expect(verificationHeadline({ state: 'COMPLETED', disposition: 'LEGACY_PACKAGE_MISSING_MANDATORY_EVIDENCE', exit_code: null }).cls).toBe('MISSING_MANDATORY_EVIDENCE');
  });
  it('a completed run without disposition is not success', () => {
    expect(verificationHeadline({ state: 'COMPLETED', disposition: null, exit_code: null }).cls).toBe('PENDING');
  });
  it('contradictory exit code or genuine flag is INCONCLUSIVE', () => {
    expect(verificationHeadline({ state: 'COMPLETED', disposition: 'VERIFIED', exit_code: 4 }).cls).toBe('INCONCLUSIVE');
    const r = { schema: 's', verifier: { name: 'v', version: '1', source_sha256: null, independent_of_producer: true }, package: { sha256: 'a'.repeat(64) }, trust_configuration_sha256: null, profile: 'anchored', offline: false, checks: [], disposition: 'VERIFIED', genuine_anchoring: false };
    expect(verificationHeadline({ state: 'COMPLETED', disposition: 'VERIFIED', exit_code: 0, report: r }).cls).toBe('INCONCLUSIVE');
  });
  it('requalification outcomes', () => {
    const r = { requalification_id: 'x', status: 'COMPLETED', classification: null, reason: 'r', requested_by: null, original_state: 'INVALID', original_reason: null, ref_tx_hash: null, dispatches_before: 1, dispatches_after: 1, started_at: 't', completed_at: null };
    expect(requalificationHeadline({ ...r, outcome: 'REQUALIFIED_SIMULATED' }).cls).toBe('SIMULATED_VERIFIED');
    expect(requalificationHeadline({ ...r, outcome: 'REQUALIFIED_BOUND' }).cls).toBe('GENUINE_VERIFIED');
    expect(requalificationHeadline({ ...r, outcome: null }).cls).toBe('PENDING');
  });
});

describe('vocabulary invariants', () => {
  const all = Object.entries(V).filter(([, v]) => typeof v === 'object' && v && !Array.isArray(v)) as Array<[string, Record<string, V.Meaning | string>]>;
  it('no simulated or legacy meaning ever uses the verified tone', () => {
    for (const [, vocab] of all) for (const [code, mm] of Object.entries(vocab)) {
      if (typeof mm === 'string') continue;
      if (mm.basis === 'SIMULATED' || mm.basis === 'LEGACY') expect(`${code}:${mm.tone}`).not.toBe(`${code}:verified`);
    }
  });
  it('unknown codes are never success', () => {
    const mm = V.meaning(V.REGISTRY_STATUS, 'CONFIRMED_COMMITMENT ');
    expect(mm.recognised).toBe(false);
    expect(mm.tone).toBe('uncertain');
    expect(V.meaning(V.CHECK_OUTCOME, '__proto__').recognised).toBe(false);
  });
  it('registry status classes follow PUB-01', () => {
    expect(registryStatusHeadline('SIMULATED_COMMITMENT_TEST_DOUBLE').cls).toBe('SIMULATED_VERIFIED');
    expect(registryStatusHeadline('CONFIRMED_COMMITMENT').cls).toBe('GENUINE_VERIFIED');
    expect(registryStatusHeadline('LEGACY_UNBOUND_NOT_CONFIRMED').cls).toBe('LEGACY_SCOPE');
    expect(registryStatusHeadline('RECONCILIATION_REQUIRED').cls).toBe('MISSING_MANDATORY_EVIDENCE');
    expect(registryStatusHeadline('LOCAL_ONLY').cls).toBe('LOCAL_ONLY');
    expect(registryStatusHeadline('NEW_CODE').cls).toBe('INCONCLUSIVE');
  });
  it('flags failed mandatory integrity dimensions', () => {
    expect(mandatoryIntegrityFailed([{ dimension: 'signature_validity', status: 'INVALID', detail: null }])).toBe(true);
    expect(mandatoryIntegrityFailed([{ dimension: 'registry_receipt', status: 'INVALID', detail: null }])).toBe(false);
  });
});

import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import {
  applyDeterministicPrecedence, BATCH_STATE, COMMIT_STATE, CRYPTO_REPRESENTATIONS, CTI_STATE, defang, guardGenuineState, isReservedDocumentationValue,
  isUnsupportedClaim, JOB_STATE, LLM_OUTCOME_PRECEDENCE, LLM_OUTCOME_TO_STATE, proofGate, RECON_STATE, resolveLlmOutcome, SHARE_STATE, SM03_TRANSITIONS,
  SM08_TRANSITIONS, TRUST_DIMENSIONS, parseToken,
} from './a03';
import { bytesToHex, hexToBytes, inclusionPath, merkleTreeHash, verifyInclusion } from './merkle';
import { findGrant } from './permissions';
import { MERKLE_BATCHES } from '../data/adapters/synthetic/a03Fixtures';

// ------------------------------------------------------------------------------------------------
// Independent oracle: RFC 9162 MTH using node:crypto (not WebCrypto, not merkle.ts).
// ------------------------------------------------------------------------------------------------
const h = (...parts: Buffer[]) => createHash('sha256').update(Buffer.concat(parts)).digest();
function oracleMth(leaves: Buffer[]): Buffer {
  if (leaves.length === 0) return h();
  if (leaves.length === 1) return h(Buffer.from([0]), leaves[0]!);
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return h(Buffer.from([1]), oracleMth(leaves.slice(0, k)), oracleMth(leaves.slice(k)));
}

describe('A03 canonical vocabularies', () => {
  it('uses the SM-03, SM-04, SM-05, SM-10, SM-11 and SM-12 state sets', () => {
    expect([...BATCH_STATE.values].sort()).toEqual(['OPEN', 'HELD', 'SEALED', 'QUEUED', 'BLOCKED', 'ANCHORED', 'REJECTED'].sort());
    expect(SM03_TRANSITIONS).toMatchObject({ OPEN: ['HELD', 'SEALED'], HELD: ['OPEN'], SEALED: ['QUEUED'], QUEUED: ['BLOCKED', 'ANCHORED', 'REJECTED'], BLOCKED: ['QUEUED'] });
    expect(COMMIT_STATE.values.length).toBeGreaterThan(3);
    expect(RECON_STATE.values).toContain('INDETERMINATE');
    expect(CTI_STATE.values).toEqual(expect.arrayContaining(['ACTIVE', 'SUPERSEDED', 'REVOKED', 'QUARANTINED']));
    expect(SHARE_STATE.values.length).toBeGreaterThan(2);
    expect(JOB_STATE.values).toEqual(expect.arrayContaining(['RESULT_READY', 'ABSTAINED', 'FAILED', 'UNAVAILABLE']));
  });
  it('maps every B03 outcome to the SM-12 state recorded in contracts.py OUTCOME_TO_STATE', () => {
    const expected: Record<string, string> = {
      SUFFICIENT_EVIDENCE: 'RESULT_READY', HUMAN_REVIEW_REQUIRED: 'RESULT_READY', CONFLICTING_EVIDENCE: 'RESULT_READY', UNSUPPORTED_CLAIM: 'RESULT_READY',
      INVALID_CITATION: 'RESULT_READY', UNTRUSTED_REFERENCE: 'RESULT_READY', RESOURCE_LIMITED: 'RESULT_READY',
      INSUFFICIENT_EVIDENCE: 'ABSTAINED', UNAVAILABLE_EVIDENCE: 'ABSTAINED', INTEGRITY_FAILURE: 'ABSTAINED', POLICY_VIOLATION_WITHHELD: 'ABSTAINED',
      INVALID_MODEL_OUTPUT: 'FAILED', INVALID_REQUEST: 'FAILED', MODEL_UNAVAILABLE: 'UNAVAILABLE',
    };
    expect(Object.fromEntries(LLM_OUTCOME_PRECEDENCE.map((o) => [o, LLM_OUTCOME_TO_STATE[o]]))).toEqual(expected);
  });
  it('keeps six distinct cryptographic representations and six separate trust dimensions', () => {
    expect(CRYPTO_REPRESENTATIONS).toEqual(['ORIGINAL_BYTES', 'RFC8785_CANONICAL', 'REGISTRY_STORED_TEXT', 'MERKLE_ROOT', 'TRANSACTION_REF', 'CONTRACT_REF']);
    expect(TRUST_DIMENSIONS).toEqual(['I', 'A', 'C', 'R', 'Q', 'U']);
  });
  it('rejects near-miss state tokens', () => {
    for (const bad of ['anchored', 'ANCHORED ', 'Anchored', 1, null, {}]) expect(parseToken(BATCH_STATE, bad).value).toBeNull();
  });
});

describe('guardGenuineState (no simulated success)', () => {
  it.each(['VERIFIED', 'ANCHORED', 'RESOLVED_MATCHED_EFFECT', 'APPROVED'])('refuses %s without a genuine observation basis', (s) => {
    for (const basis of ['FIXTURE_DECLARED', 'SIMULATED', 'BROWSER_COMPUTED', 'CITED_PUBLISHED_EVIDENCE', 'NOT_AVAILABLE', undefined, 'genuine_observation']) {
      const g = guardGenuineState(s, basis);
      expect(g.shown).toBeNull();
      expect(g.refusedClaim).toBe(s);
    }
    expect(guardGenuineState(s, 'GENUINE_OBSERVATION').shown).toBe(s);
  });
  it('passes non-success states through unchanged', () => {
    expect(guardGenuineState('QUEUED', 'FIXTURE_DECLARED')).toEqual({ shown: 'QUEUED', refusedClaim: null, reason: null });
    expect(guardGenuineState('INVALID', 'FIXTURE_DECLARED').shown).toBe('INVALID');
  });
});

describe('proof gate and deterministic failure precedence (A03-26)', () => {
  it('INVALID never becomes valid, whatever else holds', () => {
    expect(proofGate([{ ref: 'a@1', outcome: 'VALID' }, { ref: 'b@1', outcome: 'INVALID' }])).toEqual({ gate: 'FAILED', failing: ['b@1'] });
    expect(proofGate([{ ref: 'a@1', outcome: 'UNTRUSTED' }]).gate).toBe('FAILED');
  });
  it('unavailable or unknown proof is unresolved, not failure and not success', () => {
    for (const o of ['UNAVAILABLE', 'MISSING', 'INDETERMINATE', 'NOT_APPLICABLE', 'valid', null, 7]) expect(proofGate([{ ref: 'a@1', outcome: o }]).gate).toBe('UNRESOLVED');
    expect(proofGate([]).gate).toBe('UNRESOLVED');
    expect(proofGate([{ ref: 'a@1', outcome: 'VALID' }]).gate).toBe('PASSED_DECLARED_SCOPE');
  });
  it('a FAILED gate suppresses the AI signal; other gates do not claim integrity', () => {
    const f = applyDeterministicPrecedence([{ ref: 'EV-SYN-000310@2', outcome: 'INVALID' }]);
    expect(f.suppressed).toBe(true);
    expect(f.message).toMatch(/No ML score, CTI quality or LLM output can override it/);
    const u = applyDeterministicPrecedence([{ ref: 'x@1', outcome: 'UNAVAILABLE' }]);
    expect(u.suppressed).toBe(false);
    expect(u.message).toMatch(/not failure evidence/);
    expect(applyDeterministicPrecedence([{ ref: 'x@1', outcome: 'VALID' }]).message).toMatch(/not integrity evidence/);
  });
});

describe('LLM outcome precedence and unsupported claims', () => {
  it('selects the highest-precedence recognised outcome and reports unknown tokens', () => {
    expect(resolveLlmOutcome(['SUFFICIENT_EVIDENCE', 'INTEGRITY_FAILURE', 'HUMAN_REVIEW_REQUIRED'])).toEqual({ outcome: 'INTEGRITY_FAILURE', unrecognised: [] });
    expect(resolveLlmOutcome(['BOGUS', 'SUFFICIENT_EVIDENCE'])).toEqual({ outcome: 'SUFFICIENT_EVIDENCE', unrecognised: ['BOGUS'] });
    expect(resolveLlmOutcome(['BOGUS'])).toEqual({ outcome: null, unrecognised: ['BOGUS'] });
    expect(resolveLlmOutcome([]).outcome).toBeNull();
  });
  it('marks claims without a VALID citation, or withheld, as unsupported', () => {
    expect(isUnsupportedClaim({ support: 'CITED', citations: [] })).toBe(true);
    expect(isUnsupportedClaim({ support: 'CITED', citations: [{ status: 'QUOTE_MISMATCH' }, { status: 'NOT_AUTHORIZED' }] })).toBe(true);
    expect(isUnsupportedClaim({ support: 'UNSUPPORTED_NO_VALID_CITATION', citations: [{ status: 'VALID' }] })).toBe(true);
    expect(isUnsupportedClaim({ support: 'WITHHELD_INTEGRITY', citations: [{ status: 'VALID' }] })).toBe(true);
    expect(isUnsupportedClaim({ support: 'CITED', citations: [{ status: 'VALID' }] })).toBe(false);
  });
});

describe('SM-08 alert transitions', () => {
  it('match STATE_MACHINE_SPECIFICATION SM-08 and require a canonical CAP-14-01 grant', () => {
    expect(SM08_TRANSITIONS.map((t) => `${t.from}>${t.to}`)).toEqual(['OPEN>TRIAGED', 'TRIAGED>ESCALATED', 'TRIAGED>CLOSED', 'ESCALATED>CLOSED', 'CLOSED>REOPENED', 'REOPENED>TRIAGED']);
    expect(findGrant('ACT-SOC-MANAGER', 'CAP-14-01', 'manage')).toBeTruthy();
    expect(findGrant('ACT-ANALYST', 'CAP-14-01', 'adjudicate')).toBeTruthy();
    for (const a of ['ACT-INCIDENT', 'ACT-AUDITOR', 'ACT-INTEGRATION', 'ACT-WORKER']) for (const op of ['manage', 'adjudicate'] as const) expect(findGrant(a, 'CAP-14-01', op)).toBeFalsy();
  });
});

describe('indicator handling (inert display)', () => {
  it('defangs URLs, domains, emails and IPs for display', () => {
    expect(defang('https://login.example.com/path')).toBe('hxxps[://]login.example[.]com/path');
    expect(defang('203.0.113.45')).toBe('203.0.113[.]45');
    expect(defang('ops@example.net')).toBe('ops[@]example[.]net');
    expect(defang('x'.repeat(2000)).length).toBeLessThanOrEqual(512);
  });
  it('recognises only reserved documentation ranges and names', () => {
    for (const v of ['192.0.2.1', '198.51.100.7', '203.0.113.45', '2001:db8::1', 'c2.example.com', 'https://a.example.org/x', 'user@example.net', 'host.test', 'bad.invalid', 'http://198.51.100.23/login.invalid/start', 'https://203.0.113.9:8443/x']) expect(isReservedDocumentationValue(v)).toBe(true);
    for (const v of ['8.8.8.8', '10.0.0.1', 'example.co', 'notexample.com', 'google.com', 'http://8.8.8.8/x.example.com', 'https://evil.com/?q=a.example']) expect(isReservedDocumentationValue(v)).toBe(false);
  });
});

describe('RFC 9162 Merkle tree hash (WebCrypto) against an independent node:crypto oracle', () => {
  it('matches known vectors for the empty tree and the empty leaf', async () => {
    expect(bytesToHex(await merkleTreeHash([]))).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(bytesToHex(await merkleTreeHash([new Uint8Array()]))).toBe('6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d');
  });
  it('matches the oracle for 1..17 leaves and verifies every inclusion path', async () => {
    for (let n = 1; n <= 17; n++) {
      const raw = Array.from({ length: n }, (_, i) => createHash('sha256').update(`leaf-${i}`).digest());
      const leaves = raw.map((b) => new Uint8Array(b));
      const root = await merkleTreeHash(leaves);
      expect(bytesToHex(root)).toBe(oracleMth(raw).toString('hex'));
      for (let m = 0; m < n; m++) {
        const path = await inclusionPath(m, leaves);
        expect(await verifyInclusion(m, n, leaves[m]!, path, root)).toBe(true);
        // A different leaf, index or root never verifies.
        expect(await verifyInclusion(m, n, new Uint8Array(32), path, root)).toBe(false);
        if (n > 1) expect(await verifyInclusion((m + 1) % n, n, leaves[m]!, path, root)).toBe(m === (m + 1) % n);
      }
    }
  });
  it('rejects malformed inclusion input', async () => {
    const leaves = [1, 2, 3].map((i) => new Uint8Array([i]));
    const root = await merkleTreeHash(leaves);
    const path = await inclusionPath(1, leaves);
    expect(await verifyInclusion(-1, 3, leaves[1]!, path, root)).toBe(false);
    expect(await verifyInclusion(3, 3, leaves[1]!, path, root)).toBe(false);
    expect(await verifyInclusion(1.5, 3, leaves[1]!, path, root)).toBe(false);
    expect(await verifyInclusion(1, 3, leaves[1]!, [...path, root], root)).toBe(false);
    expect(await verifyInclusion(1, 3, leaves[1]!, path.slice(1), root)).toBe(false);
    expect(() => hexToBytes('zz')).toThrow();
    expect(() => hexToBytes('abc')).toThrow();
  });
  it('fixture roots: sealed/queued batches recompute; the tamper canary mismatches; open batch has no root', async () => {
    const results: Record<string, string> = {};
    for (const b of MERKLE_BATCHES) {
      if (!b.declaredRoot) { results[b.id] = 'NO_DECLARED_ROOT'; continue; }
      const oracle = oracleMth(b.leaves.map((l) => Buffer.from(l.hM, 'hex'))).toString('hex');
      const browser = bytesToHex(await merkleTreeHash(b.leaves.map((l) => hexToBytes(l.hM))));
      expect(browser).toBe(oracle);
      results[b.id] = browser === b.declaredRoot ? 'MATCH' : 'MISMATCH';
    }
    expect(results).toEqual({ 'BAT-SYN-0001': 'MATCH', 'BAT-SYN-0002': 'MATCH', 'BAT-SYN-0003': 'MISMATCH', 'BAT-SYN-0004': 'NO_DECLARED_ROOT', 'BAT-SYN-0005': 'MATCH' });
  });
});

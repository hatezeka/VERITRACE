/**
 * A04 browser verifier vs the Package C (abc5b7a) Engine K reference results, produced by
 * scripts/a04/run_package_c_reference.py. Expected outcomes come from the Python reference run, not from
 * this implementation. Documented differences and non-comparable checks are listed in that file and
 * asserted here explicitly (they are not skipped).
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import fixtures from '../../data/adapters/synthetic/a04/verificationFixtures.json';
import reference from '../../test/a04/packageCReference.json';
import { composeDisposition, DIMENSIONS, dimensionOutcome, LIMITS, parsePackage, verifyPackage, ALL_CHECKS, type TrustConfiguration, type VerificationPolicy } from './verifier';
import { mk } from './outcomes';

const policies = Object.fromEntries(fixtures.policies.map((p) => [p.policyId, p as unknown as VerificationPolicy]));
const configs = Object.fromEntries(fixtures.trustConfigurations.map((c) => [c.configId, c as unknown as TrustConfiguration]));
const texts = Object.fromEntries(fixtures.packages.map((p) => [p.id, p.text]));
const known = new Map(reference.knownDifferences.map((k) => [`${k.packageId}/${k.check}`, k]));
const notComparable = new Set(reference.notComparable.map((k) => `${k.trustConfig}/${k.check}`));

describe('A04 fixtures and reference file identity', () => {
  it('reference results were produced from these exact fixture bytes by Package C abc5b7a', () => {
    expect(reference.referenceImplementation.commit).toBe('abc5b7a4b4e5594502e04742524b4d075ae79ffb');
    expect(reference.runs.length).toBe(16 * 2 * 3);
    expect(fixtures.packages.map((p) => p.scenario)).toEqual([
      'VALID', 'MODIFIED_BYTES', 'MODIFIED_MANIFEST', 'INVALID_SIGNATURE', 'INCORRECT_PUBLIC_KEY', 'UNTRUSTED_KEY', 'INVALID_CHAIN_LINK',
      'INCORRECT_MERKLE_SIBLING', 'INCORRECT_ROOT', 'INCORRECT_INDEX', 'INVALID_PROOF_LENGTH', 'MISSING_TRUSTED_COMMITMENT',
      'CONFLICTING_EXTERNAL_REFERENCES', 'MISSING_EVIDENCE', 'UNSUPPORTED_FORMAT', 'RESOURCE_LIMITED',
    ]);
    for (const p of fixtures.packages) expect(createHash('sha256').update(p.text, 'utf8').digest('hex')).toBe(p.fileSha256);
  });
  it('contains no private key material and labels test keys as synthetic', () => {
    const all = JSON.stringify(fixtures);
    expect(all).not.toMatch(/private|seed|BEGIN [A-Z ]*KEY/i);
    expect(fixtures.label).toMatch(/SYNTHETIC/);
    expect(fixtures.productionTrustConfiguration.status).toBe('NOT_CONFIGURED');
  });
});

describe('A04 browser verifier agrees with the Package C reference (96 runs)', () => {
  for (const run of reference.runs) {
    it(`${run.packageId} · ${run.policy} · ${run.trustConfig}`, async () => {
      const rep = await verifyPackage(texts[run.packageId]!, policies[run.policy]!, configs[run.trustConfig]!);
      expect(rep.runState).toBe(run.runState);
      expect(rep.computedManifestDigest).toBe(run.computedManifestDigest);
      expect(rep.checks.map((c) => c.check)).toEqual(run.checks.map((c) => c.check));
      // Expected per-check values: the reference, except documented, asserted substitutions.
      const expected = run.checks.map((want) => {
        const got = rep.checks.find((c) => c.check === want.check)!;
        if (notComparable.has(`${run.trustConfig}/${want.check}`) && JSON.parse(texts[run.packageId]!).format === fixtures.packageFormat) {
          expect([got.outcome, got.reason], `${want.check} (browser-only conflict handling)`).toEqual(['INDETERMINATE', 'CONFLICTING_EVIDENCE']);
          return { ...want, outcome: got.outcome, reason: got.reason };
        }
        const k = known.get(`${run.packageId}/${want.check}`);
        if (k && (got.outcome !== want.outcome || got.reason !== want.reason)) {
          expect([got.outcome, got.reason], `${want.check} (documented difference)`).toEqual(k.browser);
          return { ...want, outcome: got.outcome, reason: got.reason };
        }
        expect([got.outcome, got.reason], `${run.packageId}/${want.check}`).toEqual([want.outcome, want.reason]);
        return want;
      });
      // The disposition must follow from the (substituted) reference checks under the canonical rule.
      const req = policies[run.policy]!.requiredChecks;
      const recomposed = expected.some((e, i) => e !== run.checks[i])
        ? composeDisposition(expected.map((e) => mk(e.check, e.outcome as never, e.reason as never, '', 'POLICY')), req)
        : run.disposition;
      expect(rep.disposition).toBe(run.runState === 'FAILED' ? 'FAILED_INPUT' : recomposed);
    });
  }
});

describe('A04 verifier trust boundary and composition', () => {
  const local = policies['POL-SYN-LOCAL']!;
  const lab = configs['TC-SYN-LAB-A']!;
  const none = configs['TC-NONE']!;
  it('verifies the valid package in declared scope only under the independent synthetic configuration', async () => {
    expect((await verifyPackage(texts['PKG-SYN-0001']!, local, lab)).disposition).toBe('VERIFIED_IN_DECLARED_SCOPE');
    const r = await verifyPackage(texts['PKG-SYN-0001']!, local, none);
    expect(r.disposition).not.toBe('VERIFIED_IN_DECLARED_SCOPE');
    expect(r.checks.find((c) => c.check === 'signer_trust')).toMatchObject({ outcome: 'INDETERMINATE', reason: 'TRUST_NOT_CONFIGURED' });
    expect(r.checks.find((c) => c.check === 'merkle_inclusion')).toMatchObject({ outcome: 'UNTRUSTED', reason: 'UNTRUSTED_ROOT' });
    expect(r.checks.find((c) => c.check === 'hash_chain')).toMatchObject({ outcome: 'MISSING', reason: 'MISSING_REFERENCE' });
  });
  it('never trusts a package-supplied key: a self-consistent package signed by an unknown key is not verified', async () => {
    const r = await verifyPackage(texts['PKG-SYN-0006']!, local, lab);
    expect(r.checks.find((c) => c.check === 'ed25519_signature')!.outcome).toBe('VALID');
    expect(r.checks.find((c) => c.check === 'signer_trust')).toMatchObject({ outcome: 'UNTRUSTED', reason: 'UNTRUSTED_KEY' });
    expect(r.disposition).toBe('FAILED_UNTRUSTED');
  });
  it('ignores producer assertions and records them', async () => {
    const r = await verifyPackage(texts['PKG-SYN-0002']!, local, lab);
    expect(r.ignoredProducerAssertions.overall).toBe('VERIFIED');
    expect(r.disposition).toBe('FAILED_INVALID');
  });
  it('never reports external_live_read or registry_contract as VALID', async () => {
    for (const p of fixtures.packages) {
      const r = await verifyPackage(p.text, policies['POL-SYN-ANCHORED']!, lab);
      expect(r.checks.find((c) => c.check === 'external_live_read')?.outcome ?? 'INDETERMINATE').not.toBe('VALID');
      expect(r.checks.find((c) => c.check === 'registry_contract')?.outcome ?? 'INDETERMINATE').not.toBe('VALID');
      expect(r.disposition).not.toBe('VERIFIED_IN_DECLARED_SCOPE');
    }
  });
  it('composes dispositions with deterministic precedence INVALID > UNTRUSTED > unresolved > verified', () => {
    const c = (n: string, o: 'VALID' | 'INVALID' | 'UNTRUSTED' | 'MISSING' | 'NOT_APPLICABLE') =>
      mk(n, o, o === 'VALID' ? 'MATCH' : o === 'INVALID' ? 'CONTENT_MISMATCH' : o === 'UNTRUSTED' ? 'UNTRUSTED_KEY' : o === 'MISSING' ? 'MISSING_EVIDENCE' : 'POLICY_NOT_APPLICABLE', '', 'POLICY');
    const req = ['a', 'b', 'c'];
    expect(composeDisposition([c('a', 'MISSING'), c('b', 'UNTRUSTED'), c('c', 'INVALID')], req)).toBe('FAILED_INVALID');
    expect(composeDisposition([c('a', 'MISSING'), c('b', 'UNTRUSTED'), c('c', 'VALID')], req)).toBe('FAILED_UNTRUSTED');
    expect(composeDisposition([c('a', 'MISSING'), c('b', 'VALID'), c('c', 'VALID')], req)).toBe('UNRESOLVED');
    expect(composeDisposition([c('a', 'NOT_APPLICABLE'), c('b', 'NOT_APPLICABLE'), c('c', 'NOT_APPLICABLE')], req)).toBe('INDETERMINATE_NO_APPLICABLE_REQUIRED_CHECK');
    expect(composeDisposition([c('a', 'VALID'), c('b', 'VALID'), c('c', 'NOT_APPLICABLE'), c('z', 'INVALID')], req)).toBe('VERIFIED_IN_DECLARED_SCOPE');
  });
  it('reports every dimension independently, with no aggregate score', async () => {
    const r = await verifyPackage(texts['PKG-SYN-0003']!, local, lab);
    const dims = Object.fromEntries(DIMENSIONS.map((d) => [d.id, dimensionOutcome(r.checks, d.checks)]));
    expect(dims).toMatchObject({ content: 'VALID', manifest: 'INVALID', signature: 'INVALID', keytrust: 'VALID', chain: 'INVALID', merkle: 'INVALID' });
    expect(Object.keys(r)).not.toContain('score');
    expect(new Set(DIMENSIONS.flatMap((d) => d.checks))).toEqual(new Set(ALL_CHECKS.filter((c) => c !== 'package_format')));
  });
  it('is deterministic: identical inputs give identical run ids and checks', async () => {
    const a = await verifyPackage(texts['PKG-SYN-0008']!, local, lab);
    const b = await verifyPackage(texts['PKG-SYN-0008']!, local, lab);
    expect({ ...a, timings: null }).toEqual({ ...b, timings: null });
  });
});

describe('A04 safe import bounds', () => {
  const local = policies['POL-SYN-LOCAL']!;
  const lab = configs['TC-SYN-LAB-A']!;
  it('fails input that is not a package without fabricating completion', async () => {
    for (const bad of ['', 'null', '[]', '{"format":1}', '{', '{"a":1,"a":1}', `${'['.repeat(40)}${']'.repeat(40)}`]) {
      const r = await verifyPackage(bad, local, lab);
      expect(r.disposition, bad.slice(0, 20)).toBe('FAILED_INPUT');
      expect(r.runState).toBe('FAILED');
      expect(r.checks).toEqual([]);
    }
  });
  it('refuses oversize files before parsing', () => {
    const r = parsePackage('x'.repeat(LIMITS.maxPackageFileBytes + 1));
    expect(r).toMatchObject({ ok: false, kind: 'BOUND' });
  });
  it('refuses unknown members (no executable or resolvable content is accepted)', () => {
    const p = JSON.parse(texts['PKG-SYN-0001']!) as Record<string, unknown>;
    expect(parsePackage(JSON.stringify({ ...p, script: 'alert(1)' }))).toMatchObject({ ok: false, kind: 'MALFORMED' });
    expect(parsePackage(JSON.stringify({ ...p, references: { ...(p.references as object), url: 'https://example.invalid' } }))).toMatchObject({ ok: false });
  });
  it('bounds proof length, chain length, evidence size and processing time', async () => {
    const r16 = await verifyPackage(texts['PKG-SYN-0016']!, local, lab);
    expect(r16.checks.find((c) => c.check === 'merkle_inclusion')).toMatchObject({ outcome: 'INDETERMINATE', reason: 'BOUND_EXCEEDED' });
    const p = JSON.parse(texts['PKG-SYN-0001']!) as { chain: { entries: unknown[] }; evidence: { bytesBase64: string } };
    const longChain = { ...p, chain: { ...p.chain, entries: Array.from({ length: LIMITS.maxChainEntries + 1 }, () => p.chain.entries[0]) } };
    expect(parsePackage(JSON.stringify(longChain))).toMatchObject({ ok: false });
    const big = { ...p, evidence: { ...p.evidence, bytesBase64: Buffer.alloc(LIMITS.maxEvidenceBytes + 3).toString('base64') } };
    const rb = await verifyPackage(JSON.stringify(big), local, lab);
    expect(rb.checks.find((c) => c.check === 'raw_sha256')).toMatchObject({ outcome: 'INDETERMINATE', reason: 'BOUND_EXCEEDED' });
    let t = 0;
    const slow = await verifyPackage(texts['PKG-SYN-0001']!, local, lab, { now: () => (t += 1000), maxProcessingMs: 2500 });
    expect(slow.checks.some((c) => c.reason === 'BOUND_EXCEEDED')).toBe(true);
    expect(slow.disposition).not.toBe('VERIFIED_IN_DECLARED_SCOPE');
    expect(slow.checks.map((c) => c.check).sort()).toEqual([...ALL_CHECKS].sort());
  });
});

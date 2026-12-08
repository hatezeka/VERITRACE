/**
 * A04 local cryptography: every expected value here comes from a source INDEPENDENT of the code under
 * test — FIPS 180-2 / NIST SHA-256 examples, Node's OpenSSL (`node:crypto`), RFC 8785 conformance
 * vectors (cyberphone), the repository P04 JCS vectors, Wycheproof Ed25519 (incl. RFC 8032 §7.1),
 * transparency-dev RFC 9162 vectors, and fixtures produced by the Python `rfc8785` / `cryptography`
 * libraries (scripts/a04/generate_fixtures.py). Vendored third-party files keep their LICENSE and the
 * hashes recorded in PROVENANCE.json are re-checked here.
 */
import { createHash, createPrivateKey, createPublicKey, sign as nodeSign } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { base64ToBytes, bytesToHex, digestsEqual, hexToBytes, parseDigest, sha256, utf8 } from './bytes';
import { canonicalize, canonicalizeValue, JcsError, jcsSha256, parseStrict } from './jcs';
import { ed25519Supported, manifestSigningMessage, verifyEd25519, verifyManifestSignature } from './ed25519';
import { buildChain, GENESIS, verifyChain } from './hashchain';
import { consistencyProof, leafHash, verifyConsistencyCheck, verifyInclusionCheck, verifyManifestInclusion } from './merkleProofs';
import { merkleTreeHash } from '../merkle';
import fixtures from '../../data/adapters/synthetic/a04/verificationFixtures.json';

const VEC = resolve(__dirname, '../../test/vectors');
const REPO = resolve(__dirname, '../../../../..');
const read = (p: string) => readFileSync(join(VEC, p));
const json = <T>(p: string): T => JSON.parse(read(p).toString('utf8')) as T;
const nodeSha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => (statSync(join(dir, n)).isDirectory() ? walk(join(dir, n)) : [join(dir, n)])).sort();
}

describe('A04 vendored vectors', () => {
  it('match the SHA-256 hashes recorded in PROVENANCE.json (Package C abc5b7a) and keep their licences', () => {
    const prov = json<{ sources: Record<string, { files: Record<string, string>; fileCount: number }> }>('PROVENANCE.json');
    let n = 0;
    for (const [dir, src] of Object.entries(prov.sources)) {
      expect(Object.keys(src.files)).toContain('LICENSE');
      for (const [file, hash] of Object.entries(src.files)) {
        expect(nodeSha(read(join(dir, file))), `${dir}/${file}`).toBe(hash);
        n++;
      }
      expect(walk(join(VEC, dir)).length).toBe(src.fileCount);
    }
    expect(n).toBeGreaterThan(100);
  });
});

describe('A04 SHA-256 (WebCrypto)', () => {
  it('reproduces the FIPS 180-2 / NIST known-answer vectors', async () => {
    const kat = json<{ vectors: { id: string; message_hex?: string; message_ascii?: string; message_repeat?: { ascii: string; count: number }; sha256: string }[] }>('sha256_kat.json');
    expect(kat.vectors.map((v) => v.id)).toEqual(['SHA256-EMPTY', 'SHA256-ABC', 'SHA256-448BIT', 'SHA256-MILLION-A']);
    for (const v of kat.vectors) {
      let msg = v.message_ascii !== undefined ? utf8(v.message_ascii) : hexToBytes(v.message_hex ?? '');
      if (v.message_repeat) msg = utf8(v.message_repeat.ascii.repeat(v.message_repeat.count));
      expect(bytesToHex(await sha256(msg)), v.id).toBe(v.sha256);
    }
  });
  it('agrees with node:crypto (OpenSSL) on 200 deterministic pseudo-random inputs, including split parts', async () => {
    let s = 0x9e3779b9;
    for (let n = 0; n < 200; n++) {
      const len = n * 37 % 1500;
      const b = new Uint8Array(len);
      for (let i = 0; i < len; i++) b[i] = (s = (s * 1103515245 + 12345) >>> 0) >>> 24;
      const cut = Math.floor(len / 3);
      expect(bytesToHex(await sha256(b.slice(0, cut), b.slice(cut)))).toBe(nodeSha(b));
    }
  });
  it('compares digests as 32 decoded bytes and refuses malformed widths', () => {
    const d = 'ab'.repeat(32);
    expect(digestsEqual(parseDigest(d), parseDigest(d.toUpperCase()))).toBe(true);
    for (const bad of ['ab'.repeat(31), 'zz'.repeat(32), 'ab'.repeat(33), 42, null, new Uint8Array(31)]) expect(() => parseDigest(bad)).toThrow();
    expect(() => base64ToBytes('YWJj')).not.toThrow();
    expect(() => base64ToBytes('YWJ')).toThrow();
    expect(() => base64ToBytes('YW=j')).toThrow();
  });
});

describe('A04 RFC 8785 JCS', () => {
  it('reproduces all six cyberphone conformance vectors byte for byte', () => {
    const names = readdirSync(join(VEC, 'third_party/jcs-cyberphone/input')).sort();
    expect(names).toEqual(['arrays.json', 'french.json', 'structures.json', 'unicode.json', 'values.json', 'weird.json']);
    for (const n of names) {
      const out = canonicalize(new Uint8Array(read(`third_party/jcs-cyberphone/input/${n}`)));
      const want = read(`third_party/jcs-cyberphone/output/${n}`).toString('utf8').replace(/\n$/, '');
      expect(new TextDecoder().decode(out), n).toBe(want);
    }
  });
  it('reproduces the repository P04 JCS vectors (canonical text, SHA-256, and rejections)', async () => {
    const p04 = JSON.parse(readFileSync(join(REPO, 'docs/integrations/runtime/P04_JCS_VECTORS.json'), 'utf8')) as { vectors: { id: string; inputs_utf8: string[]; expected_jcs_utf8: string | null; expected_sha256: string | null }[] };
    expect(p04.vectors.length).toBe(12);
    for (const v of p04.vectors) {
      for (const text of v.inputs_utf8) {
        if (v.expected_jcs_utf8 === null) {
          expect(() => canonicalize(utf8(text)), v.id).toThrow(JcsError);
          continue;
        }
        expect(new TextDecoder().decode(canonicalize(utf8(text))), v.id).toBe(v.expected_jcs_utf8);
        if (v.expected_sha256) expect(bytesToHex(await jcsSha256(utf8(text))), v.id).toBe(v.expected_sha256);
      }
    }
  });
  it('matches the Python rfc8785 canonical form of the non-canonical synthetic manifest (UTF-16 key order, numbers, escapes)', async () => {
    const pkg = JSON.parse(fixtures.packages[0]!.text) as { manifest: { text: string } };
    const jcs = new TextDecoder().decode(canonicalize(pkg.manifest.text));
    expect(jcs).toBe(fixtures.expected.jcsManifest);
    expect(bytesToHex(await jcsSha256(pkg.manifest.text))).toBe(fixtures.expected.manifestDigest);
    // Generic sorted JSON.stringify is NOT JCS: whole-document stringify keeps insertion order.
    expect(JSON.stringify(JSON.parse(pkg.manifest.text))).not.toBe(jcs);
    expect(jcs.indexOf('"\u{1F600}"')).toBeLessThan(jcs.indexOf('"｡"'));
  });
  it('rejects duplicates, BOM, lone surrogates, invalid UTF-8, non-finite and silently rounded numbers', () => {
    const bad: [string | Uint8Array, JcsError['kind']][] = [
      ['{"a":1,"a":2}', 'DUPLICATE'],
      ['{"a":1,"\\u0061":2}', 'DUPLICATE'],
      ['﻿{}', 'MALFORMED'],
      [new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d]), 'MALFORMED'],
      [new Uint8Array([0x22, 0xc3, 0x28, 0x22]), 'MALFORMED'],
      ['"\\ud800"', 'UNSUPPORTED'],
      ['{"\\udc00":1}', 'UNSUPPORTED'],
      ['[NaN]', 'UNSUPPORTED'],
      ['1e400', 'UNSUPPORTED'],
      ['1e-400', 'UNSUPPORTED'],
      ['9007199254740993', 'UNSUPPORTED'],
      ['[1,]', 'MALFORMED'],
      ['{} x', 'MALFORMED'],
      ['"a\tb"', 'MALFORMED'],
      [' {}', 'MALFORMED'],
    ];
    for (const [input, kind] of bad) {
      let err: unknown = null;
      try {
        canonicalize(input);
      } catch (e) {
        err = e;
      }
      expect(err, String(input)).toBeInstanceOf(JcsError);
      expect((err as JcsError).kind, String(input)).toBe(kind);
    }
    expect(canonicalizeValue(parseStrict('[-0, 1.0, 1E2, 0.1]'))).toBe('[0,1,100,0.1]');
  });
  it('enforces depth, member, string and total-size bounds (BOUND)', () => {
    const lim = { maxDepth: 4, maxStringLength: 8, maxMembers: 3, maxTextLength: 64 };
    for (const input of ['[[[[[1]]]]]', '{"a":1,"b":2,"c":3,"d":4}', '[1,2,3,4]', '"123456789"', ' '.repeat(65)]) {
      expect(() => parseStrict(input, lim), input).toThrow(expect.objectContaining({ kind: 'BOUND' }));
    }
  });
  it('produces objects without prototypes, so "__proto__" is ordinary data', () => {
    const v = parseStrict('{"__proto__":{"polluted":true},"constructor":1}') as Record<string, unknown>;
    expect(Object.getPrototypeOf(v)).toBeNull();
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(canonicalizeValue(v as never)).toBe('{"__proto__":{"polluted":true},"constructor":1}');
  });
});

type Wy = { numberOfTests: number; testGroups: { publicKey: { pk: string }; tests: { tcId: number; comment: string; msg: string; sig: string; result: 'valid' | 'invalid' | 'acceptable' }[] }[] };
const WY = json<Wy>('third_party/wycheproof-ed25519/ed25519_test.json');
const CASES = WY.testGroups.flatMap((g) => g.tests.map((t) => ({ pk: g.publicKey.pk, ...t })));

describe('A04 Ed25519 (platform WebCrypto, no local curve arithmetic)', () => {
  it('is supported by this runtime', async () => {
    expect(await ed25519Supported()).toBe(true);
  });
  it('agrees with every Wycheproof valid and invalid case (incl. RFC 8032 §7.1 TEST 1, 2, 3, 1024)', async () => {
    expect(CASES.length).toBe(WY.numberOfTests);
    expect(CASES.length).toBe(210);
    const rfc = CASES.filter((c) => [80, 81, 82, 83].includes(c.tcId));
    expect(rfc.map((c) => c.comment)).toEqual(['Test 1', 'Test 2', 'Test 3', 'Test 1024'].map((t) => `draft-josefsson-eddsa-ed25519-02: ${t}`));
    let checked = 0;
    for (const c of CASES.filter((x) => x.result !== 'acceptable')) {
      const r = await verifyEd25519(hexToBytes(c.pk), hexToBytes(c.msg), hexToBytes(c.sig));
      if (c.result === 'valid') expect(r.outcome, `tc${c.tcId}`).toBe('VALID');
      else expect(r.outcome, `tc${c.tcId}`).not.toBe('VALID');
      checked++;
    }
    expect(checked).toBe(181);
  });
  it('records (not asserts as correct) the 29 policy-dependent "acceptable" cases deterministically', async () => {
    const acc = CASES.filter((c) => c.result === 'acceptable');
    expect(acc.length).toBe(29);
    const outcomes = new Map<string, number>();
    for (const c of acc) {
      const a = await verifyEd25519(hexToBytes(c.pk), hexToBytes(c.msg), hexToBytes(c.sig));
      const b = await verifyEd25519(hexToBytes(c.pk), hexToBytes(c.msg), hexToBytes(c.sig));
      expect(a).toEqual(b);
      outcomes.set(a.outcome, (outcomes.get(a.outcome) ?? 0) + 1);
    }
    expect([...outcomes.values()].reduce((x, y) => x + y)).toBe(29);
  });
  it('verifies manifest signatures produced by node:crypto (OpenSSL) over the canonical 54-byte message', async () => {
    const seed = createHash('sha256').update('A04 vitest oracle key - public, not secret').digest();
    const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
    const pub = new Uint8Array(createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(-32));
    const hm = new Uint8Array(createHash('sha256').update('manifest').digest());
    const msg = manifestSigningMessage(hm);
    expect(msg.length).toBe(54);
    expect(new TextDecoder().decode(msg.slice(0, 21))).toBe('VERITRACE/MANIFEST/v1');
    expect(msg[21]).toBe(0);
    const sig = new Uint8Array(nodeSign(null, Buffer.from(msg), priv));
    expect((await verifyManifestSignature(pub, hm, sig)).outcome).toBe('VALID');
    // Signing H_M without the domain prefix must not verify (domain separation).
    const raw = new Uint8Array(nodeSign(null, Buffer.from(hm), priv));
    expect((await verifyManifestSignature(pub, hm, raw)).reason).toBe('INVALID_SIGNATURE');
    expect((await verifyManifestSignature(pub.slice(1), hm, sig)).reason).toBe('MALFORMED_REFERENCE');
    expect((await verifyManifestSignature(pub, hm, sig.slice(1))).reason).toBe('MALFORMED_INPUT');
  });
  it('verifies the synthetic fixture signature, generated by Python cryptography', async () => {
    const p = JSON.parse(fixtures.packages[0]!.text) as { signature: { valueHex: string } };
    const r = await verifyManifestSignature(hexToBytes(fixtures.expected.labPublicKey), fixtures.expected.manifestDigest, hexToBytes(p.signature.valueHex));
    expect(r.outcome).toBe('VALID');
  });
});

describe('A04 hash chain (Engine D)', () => {
  const digests = Array.from({ length: 6 }, (_, i) => createHash('sha256').update(`d${i}`).digest('hex'));
  it('links C_i = SHA-256(C_(i-1) || H_Mi) from a zero genesis, matching node:crypto', async () => {
    const chain = await buildChain(digests);
    let prev = Buffer.alloc(32);
    for (const [i, e] of chain.entries()) {
      const h = createHash('sha256').update(prev).update(Buffer.from(digests[i]!, 'hex')).digest();
      expect(e.head).toBe(h.toString('hex'));
      prev = h;
    }
    expect(bytesToHex(GENESIS)).toBe('0'.repeat(64));
  });
  it('is never VALID without a trusted head; VALID only when the trusted head and length match', async () => {
    const chain = await buildChain(digests);
    expect((await verifyChain(chain)).overall).toMatchObject({ outcome: 'MISSING', reason: 'MISSING_REFERENCE' });
    const head = chain.at(-1)!.head;
    expect((await verifyChain(chain, { trustedHead: head, trustedLength: 6 })).overall.outcome).toBe('VALID');
    // Truncation is detected only against the trusted head.
    expect((await verifyChain(chain.slice(0, 5), { trustedHead: head, trustedLength: 6 })).overall.outcome).toBe('INVALID');
    expect((await verifyChain(chain.slice(0, 5))).overall.outcome).toBe('MISSING');
  });
  it('reports the first broken link deterministically', async () => {
    const chain = await buildChain(digests);
    const bad = chain.map((e) => ({ ...e }));
    bad[2]!.manifestDigest = digests[5]!;
    const r = await verifyChain(bad, { trustedHead: chain.at(-1)!.head });
    expect(r.firstFailurePosition).toBe(3);
    expect(r.overall).toMatchObject({ outcome: 'INVALID', reason: 'CONTENT_MISMATCH' });
    expect(r.duplicateManifestPositions).toEqual([[3, 6]]);
  });
});

describe('A04 Merkle proofs (Engine E, RFC 9162)', () => {
  const TD = 'third_party/merkle-transparency-dev';
  const files = (kind: string) => walk(join(VEC, TD, kind)).filter((f) => f.endsWith('.json'));
  const b64 = (v: string | null) => (v === null ? null : base64ToBytes(v));
  const STRICTER = new Set(['consistency/additional/sizes-are-equal-one-and-proof-is-empty.json']);
  it('reproduces the transparency-dev reference roots for sizes 0..8', async () => {
    const src = read(`${TD}/constants.go`).toString('utf8');
    const block = (name: string) => [...new RegExp(`func ${name}\\(\\)[^{]*\\{([\\s\\S]*?)\\n\\}`).exec(src)![1]!.matchAll(/hd\("([0-9a-f]*)"\)/g)].map((m) => hexToBytes(m[1]!));
    const leaves = block('LeafInputs');
    const roots = block('RootHashes');
    expect([leaves.length, roots.length]).toEqual([8, 8]);
    for (let n = 1; n <= 8; n++) expect(bytesToHex(await merkleTreeHash(leaves.slice(0, n)))).toBe(bytesToHex(roots[n - 1]!));
  });
  it('agrees with every inclusion vector', async () => {
    const all = files('inclusion');
    expect(all.length).toBeGreaterThan(20);
    for (const f of all) {
      const v = JSON.parse(readFileSync(f, 'utf8')) as { leafIdx: number; treeSize: number; root: string | null; leafHash: string | null; proof: string[] | null; wantErr: boolean; desc: string };
      const r = await verifyInclusionCheck({ leafHashValue: b64(v.leafHash) ?? new Uint8Array(0), leafIndex: v.leafIdx, treeSize: v.treeSize, proof: (v.proof ?? []).map((p) => base64ToBytes(p)), root: b64(v.root) });
      expect(r.outcome === 'VALID', `${relative(join(VEC, TD), f)} ${v.desc}`).toBe(!v.wantErr);
    }
  });
  it('agrees with every consistency vector (one documented stricter case, as in Package C)', async () => {
    const all = files('consistency');
    expect(all.length).toBeGreaterThan(40);
    for (const f of all) {
      const rel = relative(join(VEC, TD), f).split(sep).join('/');
      const v = JSON.parse(readFileSync(f, 'utf8')) as { size1: number; size2: number; root1: string; root2: string; proof: string[] | null; wantErr: boolean; desc: string };
      const r = await verifyConsistencyCheck({ firstSize: v.size1, secondSize: v.size2, firstRoot: b64(v.root1) ?? new Uint8Array(0), secondRoot: b64(v.root2) ?? new Uint8Array(0), proof: (v.proof ?? []).map((p) => base64ToBytes(p)) });
      if (STRICTER.has(rel)) {
        expect(v.wantErr).toBe(false);
        expect([r.outcome, r.reason]).toEqual(['INDETERMINATE', 'MALFORMED_REFERENCE']);
        continue;
      }
      expect(r.outcome === 'VALID', `${rel} ${v.desc}`).toBe(!v.wantErr);
    }
  });
  it('generates consistency proofs that verify for every (m, n) up to 12 and rejects modified ones', async () => {
    const leaves = Array.from({ length: 12 }, (_, i) => new Uint8Array(createHash('sha256').update(`L${i}`).digest()));
    for (let n = 2; n <= 12; n++) {
      const root = await merkleTreeHash(leaves.slice(0, n));
      for (let m = 1; m < n; m++) {
        const proof = await consistencyProof(m, leaves.slice(0, n));
        const old = await merkleTreeHash(leaves.slice(0, m));
        expect((await verifyConsistencyCheck({ firstSize: m, secondSize: n, firstRoot: old, secondRoot: root, proof })).outcome, `${m}->${n}`).toBe('VALID');
        const bad = proof.map((p, i) => (i === 0 ? p.map((x, j) => (j === 0 ? x ^ 1 : x)) : p));
        expect((await verifyConsistencyCheck({ firstSize: m, secondSize: n, firstRoot: old, secondRoot: root, proof: bad })).outcome).toBe('INVALID');
      }
    }
  });
  it('uses the VERITRACE leaf profile SHA-256(0x00 || H_M) and the fixture batch root from Python', async () => {
    const p = JSON.parse(fixtures.packages[0]!.text) as { merkle: { leafIndex: number; treeSize: number; proof: string[] } };
    expect(bytesToHex(await leafHash(hexToBytes(fixtures.expected.manifestDigest)))).toBe(createHash('sha256').update(Buffer.concat([Buffer.from([0]), Buffer.from(fixtures.expected.manifestDigest, 'hex')])).digest('hex'));
    const r = await verifyManifestInclusion({ manifestDigest: fixtures.expected.manifestDigest, leafIndex: p.merkle.leafIndex, treeSize: p.merkle.treeSize, proof: p.merkle.proof, root: fixtures.expected.merkleRoot8 });
    expect(r.outcome).toBe('VALID');
    expect((await verifyManifestInclusion({ manifestDigest: fixtures.expected.manifestDigest, leafIndex: 3, treeSize: 8, proof: p.merkle.proof, root: null })).outcome).toBe('MISSING');
    expect((await verifyManifestInclusion({ manifestDigest: fixtures.expected.manifestDigest, leafIndex: 3, treeSize: 8, proof: [...p.merkle.proof, 'ab'.repeat(32)], root: fixtures.expected.merkleRoot8 })).outcome).toBe('INVALID');
  });
});

describe('A04 unsupported operations are never successful', () => {
  it('returns INDETERMINATE / PLATFORM_UNSUPPORTED (never VALID) when WebCrypto Ed25519 is unavailable', async () => {
    vi.resetModules();
    const real = globalThis.crypto;
    vi.stubGlobal('crypto', { getRandomValues: real.getRandomValues.bind(real) });
    try {
      const mod = await import('./ed25519');
      expect(await mod.ed25519Supported()).toBe(false);
      const r = await mod.verifyEd25519(new Uint8Array(32), new Uint8Array(1), new Uint8Array(64));
      expect([r.outcome, r.reason, r.basis]).toEqual(['INDETERMINATE', 'PLATFORM_UNSUPPORTED', 'NOT_EVALUATED']);
      const b = await import('./bytes');
      await expect(b.sha256(new Uint8Array(1))).rejects.toThrow(/unavailable/);
    } finally {
      vi.unstubAllGlobals();
      vi.resetModules();
    }
  });
  it('refuses unsupported signature algorithms and unsupported package formats', async () => {
    const { verifyPackage } = await import('./verifier');
    const pol = fixtures.policies[0] as never;
    const cfg = fixtures.trustConfigurations[0] as never;
    const p = JSON.parse(fixtures.packages[0]!.text) as { signature: { algorithm: string } };
    p.signature.algorithm = 'ECDSA-P256';
    const r = await verifyPackage(JSON.stringify(p), pol, cfg);
    expect(r.checks.find((c) => c.check === 'ed25519_signature')).toMatchObject({ outcome: 'INDETERMINATE', reason: 'UNSUPPORTED_REPRESENTATION' });
    const u = await verifyPackage(fixtures.packages[14]!.text, pol, cfg);
    expect(u.checks.every((c) => c.outcome === 'INDETERMINATE' && c.reason === 'UNSUPPORTED_FORMAT')).toBe(true);
    expect(u.disposition).toBe('UNRESOLVED');
  });
});

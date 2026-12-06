/**
 * Engine K (browser port) — Independent Verification Toolkit run over a PROTOTYPE package (IN-04).
 *
 * Canonical basis: INDEPENDENT_VERIFIER_SPECIFICATION.md (deterministic sequence, outcome table and
 * composition rule), STATE_MACHINE_SPECIFICATION.md SM-02, IF-28. Behaviour mirrors Package C
 * `veritrace_c03.verifier` (commit abc5b7a) check by check, with these documented browser differences
 * (OD-A04-01..05, A04_INTEGRATION_HANDOFF.md):
 *  - the package model is `veritrace-a04-prototype-package/0` (JSON). It is NOT the P24 package format,
 *    which is unapproved (OD-K-2);
 *  - an external observation carried INSIDE a package is always PACKAGE_ASSERTED (never trusted);
 *  - no external reader is configured: `external_live_read` is never VALID;
 *  - browser resource bounds are stricter than Package C (evidence 1 MiB, manifest 64 KiB, 64 proof
 *    nodes, 1024 chain entries) and yield INDETERMINATE / BOUND_EXCEEDED;
 *  - several independent external references that disagree yield INDETERMINATE / CONFLICTING_EVIDENCE
 *    (Package C models one external reference only);
 *  - provenance lineage (Engine G), sequence completeness (Engine H) and custody attestation are not
 *    evaluated in the browser: a package carries only navigation references for them, so they are
 *    absent (MISSING when required, NOT_APPLICABLE otherwise) exactly as in Package C with no claim.
 *
 * The producer's own verdicts (`producerAssertions`) are recorded and never consulted.
 */
import { base64ToBytes, bytesToHex, digestsEqual, hexToBytes, parseDigest, sha256, utf8, type Bytes } from './bytes';
import { canonicalizeValue, JcsError, jcsSha256, parseStrict, type JsonValue, type ParseLimits } from './jcs';
import { verifyManifestSignature } from './ed25519';
import { verifyChain, type ChainEntry } from './hashchain';
import { verifyConsistencyCheck, verifyManifestInclusion } from './merkleProofs';
import { mk, type Check, type CheckOutcome } from './outcomes';

export const PACKAGE_FORMAT = 'veritrace-a04-prototype-package/0';
export const VERIFIER_VERSION = 'veritrace-a04-browser-verifier/0.1-prototype';

export const LIMITS = {
  maxPackageFileBytes: 2 * 1024 * 1024,
  maxEvidenceBytes: 1024 * 1024,
  maxManifestBytes: 64 * 1024,
  maxProofNodes: 64,
  maxChainEntries: 1024,
  maxProcessingMs: 5000,
  maxReportBytes: 2 * 1024 * 1024,
} as const;

export const PACKAGE_PARSE_LIMITS: ParseLimits = { maxDepth: 12, maxStringLength: 1_500_000, maxMembers: 2048, maxTextLength: LIMITS.maxPackageFileBytes };

export const ALL_CHECKS = [
  'package_format', 'raw_sha256', 'manifest_digest', 'ed25519_signature', 'signer_trust', 'merkle_inclusion', 'merkle_consistency',
  'hash_chain', 'chain_membership', 'provenance_lineage', 'custody_continuity', 'custody_attestation', 'sequence_completeness',
  'external_chain_identity', 'external_contract_binding', 'registry_contract', 'external_live_read',
] as const;
export type CheckName = (typeof ALL_CHECKS)[number];

// ------------------------------------------------------------------------------------ inputs

export interface PackageV0 {
  format: string;
  packageId: string;
  packageVersion: number;
  tenant: string;
  title: string;
  evidence: { ref: string; version: number; mediaType: string; bytesBase64: string | null; withheldReason: string | null };
  manifest: { text: string | null; claimedDigest: string | null };
  signature: { algorithm: string; keyRef: string | null; valueHex: string; packagePublicKeyHex: string | null } | null;
  chain: { tenant: string; stream: string; epoch: string; entries: ChainEntry[]; manifestPosition: number | null } | null;
  merkle: { batchRef: string; leafIndex: number; treeSize: number; proof: string[]; root: string } | null;
  consistency: { oldRef: string; newRef: string; oldSize: number; oldRoot: string; newSize: number; newRoot: string; proof: string[] } | null;
  external: { chainId: number; genesisHash: string; contractAddress: string; versionIndex: number; onchainChecksum: string } | null;
  expectedVersionIndex: number | null;
  references: { incidentIds: string[]; custodyKeys: string[]; provenanceProjection: string | null; registryCommitment: string | null; batch: string | null };
  producerAssertions: Record<string, string>;
}

export interface KeyBinding { keyRef: string; publicKeyHex: string; tenant: string; purposes: string[]; anchorId: string }
export interface TrustConfiguration {
  configId: string;
  label: string;
  /** Explicit statement of where this configuration came from. Never a production trust anchor. */
  basis: string;
  keys: { basis: string; bindings: KeyBinding[] } | null;
  merkleCheckpoints: { tenant: string; batchRef: string; treeSize: number; root: string; basis: string }[];
  chainCheckpoints: { tenant: string; stream: string; epoch: string; length: number; head: string; basis: string }[];
  external: { chainId: number; genesisHash: string; contractAddress: string; basis: string }[];
}

export interface VerificationPolicy {
  policyId: string;
  version: string;
  label: string;
  requiredChecks: CheckName[];
  signingPurpose: string;
  manifestRawDigestField: string | null;
  /** Always null: no Registry checksum representation is approved (OD-K-6 / P04.01). */
  approvedRegistryRepresentation: null;
}

export type RunState = 'CREATED' | 'LOCAL_CHECKED' | 'EXTERNAL_PENDING' | 'COMPLETED' | 'FAILED' | 'ABORTED';
const SM02: Record<RunState, readonly RunState[]> = {
  CREATED: ['LOCAL_CHECKED', 'FAILED', 'ABORTED'],
  LOCAL_CHECKED: ['EXTERNAL_PENDING', 'COMPLETED', 'FAILED', 'ABORTED'],
  EXTERNAL_PENDING: ['COMPLETED', 'FAILED', 'ABORTED'],
  COMPLETED: [], FAILED: [], ABORTED: [],
};

export const DISPOSITIONS = ['VERIFIED_IN_DECLARED_SCOPE', 'FAILED_INVALID', 'FAILED_UNTRUSTED', 'UNRESOLVED', 'INDETERMINATE_NO_APPLICABLE_REQUIRED_CHECK', 'FAILED_INPUT'] as const;
export type Disposition = (typeof DISPOSITIONS)[number];

export interface VerificationReport {
  runId: string;
  runState: RunState;
  runHistory: [RunState, RunState, string][];
  verifier: string;
  policy: { policyId: string; version: string; required: string[]; approvedRegistryRepresentation: null };
  trustConfig: string;
  trustAssumptions: string[];
  checks: Check[];
  disposition: Disposition;
  ignoredProducerAssertions: Record<string, string>;
  computedManifestDigest: string | null;
  packageDigest: string | null;
  packageId: string | null;
  scope: string;
  inputModel: string;
  timings: { totalMs: number };
}

export const REPORT_SCOPE =
  'Each VALID check asserts only its stated scope under the listed trust assumptions. No live Registry, RPC or blockchain read was performed. A matching hash establishes integrity relative to the chosen commitment, not content truth, completeness or authenticity.';

// ------------------------------------------------------------------------------- composition

/** Canonical composition (verifier spec). Names are Package C prototype labels (OD-K-1, open). */
export function composeDisposition(checks: readonly Check[], required: readonly string[]): Disposition {
  const req = checks.filter((c) => required.includes(c.check));
  if (req.some((c) => c.outcome === 'INVALID')) return 'FAILED_INVALID';
  if (req.some((c) => c.outcome === 'UNTRUSTED')) return 'FAILED_UNTRUSTED';
  const applicable = req.filter((c) => c.outcome !== 'NOT_APPLICABLE');
  if (applicable.length === 0) return 'INDETERMINATE_NO_APPLICABLE_REQUIRED_CHECK';
  if (applicable.some((c) => c.outcome !== 'VALID')) return 'UNRESOLVED';
  return 'VERIFIED_IN_DECLARED_SCOPE';
}

// ------------------------------------------------------------------------------ package parse

export type PackageParse = { ok: true; pkg: PackageV0; value: JsonValue } | { ok: false; kind: 'BOUND' | 'MALFORMED' | 'UNSUPPORTED'; message: string };

const ID = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,119}$/;
const HEX = /^[0-9a-f]*$/;

class SchemaError extends Error {}
type O = { [k: string]: JsonValue };
const isObj = (v: unknown): v is O => typeof v === 'object' && v !== null && !Array.isArray(v);
function obj(v: JsonValue | undefined, path: string, keys: readonly string[]): O {
  if (!isObj(v)) throw new SchemaError(`${path} must be an object`);
  for (const k of Object.keys(v)) if (!keys.includes(k)) throw new SchemaError(`${path} has unsupported member ${JSON.stringify(k.slice(0, 40))}`);
  return v;
}
function text(v: JsonValue | undefined, path: string, max = 512, nullable = false): string {
  if (v === null && nullable) return null as unknown as string;
  if (typeof v !== 'string' || v.length > max) throw new SchemaError(`${path} must be a string of at most ${max} characters`);
  return v;
}
function id(v: JsonValue | undefined, path: string, nullable = false): string {
  if (v === null && nullable) return null as unknown as string;
  if (typeof v !== 'string' || !ID.test(v)) throw new SchemaError(`${path} must be an identifier`);
  return v;
}
function int(v: JsonValue | undefined, path: string, min = 0, nullable = false): number {
  if (v === null && nullable) return null as unknown as number;
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < min) throw new SchemaError(`${path} must be an integer >= ${min}`);
  return v;
}
function hexStr(v: JsonValue | undefined, path: string, max: number, nullable = false): string {
  if (v === null && nullable) return null as unknown as string;
  if (typeof v !== 'string' || v.length > max || !HEX.test(v)) throw new SchemaError(`${path} must be lower-case hex of at most ${max} characters`);
  return v;
}
function hexList(v: JsonValue | undefined, path: string): string[] {
  if (!Array.isArray(v)) throw new SchemaError(`${path} must be an array`);
  if (v.length > LIMITS.maxProofNodes + 64) throw new SchemaError(`${path} exceeds hard array bound`);
  return v.map((x, i) => hexStr(x, `${path}[${i}]`, 128));
}

/** Strict, bounded parse of an UNTRUSTED package file. No field is executed, fetched or rendered as HTML. */
export function parsePackage(data: Bytes | string): PackageParse {
  const size = typeof data === 'string' ? utf8(data).length : data.length;
  if (size > LIMITS.maxPackageFileBytes) return { ok: false, kind: 'BOUND', message: `package file is ${size} bytes; limit ${LIMITS.maxPackageFileBytes}` };
  let value: JsonValue;
  try {
    value = parseStrict(data, PACKAGE_PARSE_LIMITS);
  } catch (e) {
    const je = e as JcsError;
    return { ok: false, kind: je.kind === 'BOUND' ? 'BOUND' : je.kind === 'UNSUPPORTED' ? 'UNSUPPORTED' : 'MALFORMED', message: je.message };
  }
  try {
    const p = obj(value, 'package', ['format', 'packageId', 'packageVersion', 'tenant', 'title', 'evidence', 'manifest', 'signature', 'chain', 'merkle', 'consistency', 'external', 'expectedVersionIndex', 'references', 'producerAssertions']);
    const format = text(p.format, 'format', 120);
    const ev = obj(p.evidence, 'evidence', ['ref', 'version', 'mediaType', 'bytesBase64', 'withheldReason']);
    const man = obj(p.manifest, 'manifest', ['text', 'claimedDigest']);
    const sig = p.signature === null ? null : obj(p.signature, 'signature', ['algorithm', 'keyRef', 'valueHex', 'packagePublicKeyHex']);
    const ch = p.chain === null ? null : obj(p.chain, 'chain', ['tenant', 'stream', 'epoch', 'entries', 'manifestPosition']);
    const mk_ = p.merkle === null ? null : obj(p.merkle, 'merkle', ['batchRef', 'leafIndex', 'treeSize', 'proof', 'root']);
    const co = p.consistency === null ? null : obj(p.consistency, 'consistency', ['oldRef', 'newRef', 'oldSize', 'oldRoot', 'newSize', 'newRoot', 'proof']);
    const ex = p.external === null ? null : obj(p.external, 'external', ['chainId', 'genesisHash', 'contractAddress', 'versionIndex', 'onchainChecksum']);
    const refs = obj(p.references, 'references', ['incidentIds', 'custodyKeys', 'provenanceProjection', 'registryCommitment', 'batch']);
    const pa = obj(p.producerAssertions, 'producerAssertions', Object.keys(isObj(p.producerAssertions) ? p.producerAssertions : {}).slice(0, 16));
    const idList = (v: JsonValue | undefined, path: string) => {
      if (!Array.isArray(v) || v.length > 32) throw new SchemaError(`${path} must be an array of at most 32 identifiers`);
      return v.map((x, i) => id(x, `${path}[${i}]`));
    };
    let entries: ChainEntry[] = [];
    if (ch) {
      if (!Array.isArray(ch.entries)) throw new SchemaError('chain.entries must be an array');
      if (ch.entries.length > LIMITS.maxChainEntries) throw new SchemaError(`chain.entries exceeds ${LIMITS.maxChainEntries}`);
      entries = ch.entries.map((e, i) => {
        const o = obj(e, `chain.entries[${i}]`, ['position', 'manifestDigest', 'previousHead', 'head']);
        return { position: int(o.position, `chain.entries[${i}].position`), manifestDigest: hexStr(o.manifestDigest, 'manifestDigest', 128), previousHead: hexStr(o.previousHead, 'previousHead', 128), head: hexStr(o.head, 'head', 128) };
      });
    }
    const pkg: PackageV0 = {
      format,
      packageId: id(p.packageId, 'packageId'),
      packageVersion: int(p.packageVersion, 'packageVersion', 1),
      tenant: id(p.tenant, 'tenant'),
      title: text(p.title, 'title', 200),
      evidence: {
        ref: id(ev.ref, 'evidence.ref'),
        version: int(ev.version, 'evidence.version', 1),
        mediaType: text(ev.mediaType, 'evidence.mediaType', 120),
        bytesBase64: ev.bytesBase64 === null ? null : text(ev.bytesBase64, 'evidence.bytesBase64', 1_500_000),
        withheldReason: ev.withheldReason === null ? null : text(ev.withheldReason, 'evidence.withheldReason', 300),
      },
      manifest: { text: man.text === null ? null : text(man.text, 'manifest.text', 200_000), claimedDigest: man.claimedDigest === null ? null : text(man.claimedDigest, 'manifest.claimedDigest', 128) },
      signature: sig && { algorithm: text(sig.algorithm, 'signature.algorithm', 40), keyRef: id(sig.keyRef, 'signature.keyRef', true), valueHex: hexStr(sig.valueHex, 'signature.valueHex', 256), packagePublicKeyHex: hexStr(sig.packagePublicKeyHex, 'signature.packagePublicKeyHex', 128, true) },
      chain: ch && { tenant: id(ch.tenant, 'chain.tenant'), stream: text(ch.stream, 'chain.stream', 120), epoch: id(ch.epoch, 'chain.epoch'), entries, manifestPosition: int(ch.manifestPosition, 'chain.manifestPosition', 0, true) },
      merkle: mk_ && { batchRef: id(mk_.batchRef, 'merkle.batchRef'), leafIndex: int(mk_.leafIndex, 'merkle.leafIndex', 0), treeSize: int(mk_.treeSize, 'merkle.treeSize'), proof: hexList(mk_.proof, 'merkle.proof'), root: hexStr(mk_.root, 'merkle.root', 128) },
      consistency: co && { oldRef: id(co.oldRef, 'consistency.oldRef'), newRef: id(co.newRef, 'consistency.newRef'), oldSize: int(co.oldSize, 'consistency.oldSize'), oldRoot: hexStr(co.oldRoot, 'consistency.oldRoot', 128), newSize: int(co.newSize, 'consistency.newSize'), newRoot: hexStr(co.newRoot, 'consistency.newRoot', 128), proof: hexList(co.proof, 'consistency.proof') },
      external: ex && { chainId: int(ex.chainId, 'external.chainId', 1), genesisHash: text(ex.genesisHash, 'external.genesisHash', 130), contractAddress: text(ex.contractAddress, 'external.contractAddress', 60), versionIndex: int(ex.versionIndex, 'external.versionIndex'), onchainChecksum: text(ex.onchainChecksum, 'external.onchainChecksum', 130) },
      expectedVersionIndex: int(p.expectedVersionIndex, 'expectedVersionIndex', 0, true),
      references: {
        incidentIds: idList(refs.incidentIds, 'references.incidentIds'),
        custodyKeys: idList(refs.custodyKeys, 'references.custodyKeys'),
        provenanceProjection: id(refs.provenanceProjection, 'references.provenanceProjection', true),
        registryCommitment: id(refs.registryCommitment, 'references.registryCommitment', true),
        batch: id(refs.batch, 'references.batch', true),
      },
      producerAssertions: Object.fromEntries(Object.entries(pa).map(([k, v]) => [k.slice(0, 60), text(v, `producerAssertions.${k}`, 200)])),
    };
    return { ok: true, pkg, value };
  } catch (e) {
    return { ok: false, kind: 'MALFORMED', message: e instanceof SchemaError ? e.message : 'package does not match the prototype schema' };
  }
}

// --------------------------------------------------------------------------------- the run

interface Ctx {
  pkg: PackageV0;
  policy: VerificationPolicy;
  cfg: TrustConfiguration;
  hM: Bytes | null;
  manifest: JsonValue | undefined;
  checks: Check[];
  deadline: number;
  now: () => number;
}

function absent(x: Ctx, name: CheckName, what: string): Check {
  return x.policy.requiredChecks.includes(name)
    ? mk(name, 'MISSING', 'MISSING_EVIDENCE', `${what} not supplied`, 'POLICY')
    : mk(name, 'NOT_APPLICABLE', 'POLICY_NOT_APPLICABLE', `${what} not supplied; not required`, 'POLICY');
}

function lookup<T extends object>(items: readonly T[], pred: (t: T) => boolean): { status: 'FOUND'; value: T } | { status: 'ABSENT' } | { status: 'CONFLICTING' } {
  const found = items.filter(pred);
  if (!found.length) return { status: 'ABSENT' };
  const distinct = new Set(found.map((f) => JSON.stringify(Object.entries(f).filter(([k]) => k !== 'basis'))));
  return distinct.size > 1 ? { status: 'CONFLICTING' } : { status: 'FOUND', value: found[0]! };
}

async function checkManifest(x: Ctx) {
  const m = x.pkg.manifest;
  if (m.text === null) return void x.checks.push(absent(x, 'manifest_digest', 'manifest'));
  const bytes = utf8(m.text);
  if (bytes.length > LIMITS.maxManifestBytes) return void x.checks.push(mk('manifest_digest', 'INDETERMINATE', 'BOUND_EXCEEDED', `manifest exceeds ${LIMITS.maxManifestBytes} bytes`, 'POLICY'));
  try {
    x.manifest = parseStrict(bytes);
    x.hM = await jcsSha256(bytes);
  } catch (e) {
    const je = e as JcsError;
    return void x.checks.push(mk('manifest_digest', 'INDETERMINATE', je.kind === 'MALFORMED' ? 'MALFORMED_INPUT' : 'UNSUPPORTED_REPRESENTATION', je.message, 'BROWSER_COMPUTED'));
  }
  const actual = bytesToHex(x.hM);
  if (m.claimedDigest === null) return void x.checks.push(mk('manifest_digest', 'MISSING', 'MISSING_REFERENCE', 'no expected digest supplied', 'BROWSER_COMPUTED', { actualSha256: actual }));
  let exp: Bytes;
  try {
    exp = parseDigest(m.claimedDigest);
  } catch (e) {
    return void x.checks.push(mk('manifest_digest', 'INDETERMINATE', 'MALFORMED_REFERENCE', (e as Error).message, 'BROWSER_COMPUTED', { actualSha256: actual }));
  }
  x.checks.push(
    digestsEqual(x.hM, exp)
      ? mk('manifest_digest', 'VALID', 'MATCH', 'canonical manifest digest matches', 'BROWSER_COMPUTED', { sha256: actual })
      : mk('manifest_digest', 'INVALID', 'CONTENT_MISMATCH', 'canonical manifest digest differs', 'BROWSER_COMPUTED', { actualSha256: actual, expectedSha256: bytesToHex(exp) }),
  );
}

async function checkRaw(x: Ctx) {
  const ev = x.pkg.evidence;
  if (ev.bytesBase64 === null) return void x.checks.push(absent(x, 'raw_sha256', 'original evidence bytes (withheld or absent)'));
  let bytes: Bytes;
  try {
    bytes = base64ToBytes(ev.bytesBase64);
  } catch {
    return void x.checks.push(mk('raw_sha256', 'INDETERMINATE', 'MALFORMED_INPUT', 'evidence bytes are not strict base64', 'POLICY'));
  }
  if (bytes.length > LIMITS.maxEvidenceBytes) return void x.checks.push(mk('raw_sha256', 'INDETERMINATE', 'BOUND_EXCEEDED', `evidence exceeds ${LIMITS.maxEvidenceBytes} bytes`, 'POLICY'));
  const field = x.policy.manifestRawDigestField;
  if (field === null) return void x.checks.push(mk('raw_sha256', 'INDETERMINATE', 'CONTRACT_UNRESOLVED', 'policy names no manifest field binding the raw digest (manifest schema is P16-owned)', 'POLICY'));
  if (!isObj(x.manifest)) return void x.checks.push(mk('raw_sha256', 'INDETERMINATE', 'MISSING_REFERENCE', 'no parseable manifest to supply the expected raw digest', 'POLICY'));
  if (!(field in x.manifest)) return void x.checks.push(mk('raw_sha256', 'INDETERMINATE', 'MALFORMED_REFERENCE', `manifest has no '${field}' member`, 'POLICY'));
  x.checks.push(await verifyRawBytes(bytes, x.manifest[field]));
}

/** raw_sha256 over exact bytes against an expected digest (Package C `raw.verify_bytes`). */
export async function verifyRawBytes(bytes: Bytes, expected: unknown): Promise<Check> {
  const actual = await sha256(bytes);
  const a = bytesToHex(actual);
  if (expected === null || expected === undefined) return mk('raw_sha256', 'MISSING', 'MISSING_REFERENCE', 'no expected digest supplied; never reported VALID without a reference', 'BROWSER_COMPUTED', { actualSha256: a, size: bytes.length });
  let exp: Bytes;
  try {
    exp = parseDigest(expected);
  } catch (e) {
    return mk('raw_sha256', 'INDETERMINATE', 'MALFORMED_REFERENCE', (e as Error).message, 'BROWSER_COMPUTED', { actualSha256: a, size: bytes.length });
  }
  return digestsEqual(actual, exp)
    ? mk('raw_sha256', 'VALID', 'MATCH', 'raw SHA-256 matches', 'BROWSER_COMPUTED', { sha256: a, size: bytes.length })
    : mk('raw_sha256', 'INVALID', 'CONTENT_MISMATCH', 'raw SHA-256 differs', 'BROWSER_COMPUTED', { actualSha256: a, expectedSha256: bytesToHex(exp), size: bytes.length });
}

function resolveKey(x: Ctx): { outcome: CheckOutcome; reason: Check['reason']; detail: string; boundKey: string | null; anchors: string[] } | null {
  const store = x.cfg.keys;
  if (!store) return null;
  const keyRef = x.pkg.signature?.keyRef ?? null;
  if (keyRef === null) return { outcome: 'INDETERMINATE', reason: 'MISSING_REFERENCE', detail: 'no key reference supplied', boundKey: null, anchors: [] };
  const found = store.bindings.filter((b) => b.keyRef === keyRef);
  if (!found.length) return { outcome: 'UNTRUSTED', reason: 'UNTRUSTED_KEY', detail: 'no independently configured binding for this key reference', boundKey: null, anchors: [] };
  const anchors = [...new Set(found.map((b) => b.anchorId))].sort();
  if (new Set(found.map((b) => b.publicKeyHex)).size > 1) return { outcome: 'INDETERMINATE', reason: 'CONFLICTING_EVIDENCE', detail: 'trust statements bind different public keys to one reference', boundKey: null, anchors };
  const verdicts = found.map((b) =>
    b.tenant !== x.pkg.tenant
      ? (['UNTRUSTED', 'KEY_OUT_OF_SCOPE', 'key bound to a different tenant'] as const)
      : !b.purposes.includes(x.policy.signingPurpose)
        ? (['UNTRUSTED', 'KEY_OUT_OF_SCOPE', `key not bound for purpose '${x.policy.signingPurpose}'`] as const)
        : (['VALID', 'MATCH', 'unconstrained binding for tenant and purpose'] as const),
  );
  const outcomes = new Set(verdicts.map((v) => v[0]));
  if (outcomes.size > 1) return { outcome: 'INDETERMINATE', reason: 'CONFLICTING_EVIDENCE', detail: 'independent trust statements disagree for this use', boundKey: found[0]!.publicKeyHex, anchors };
  const [o, r, d] = [...verdicts].sort((a, b) => (a[1] + a[2]).localeCompare(b[1] + b[2]))[0]!;
  return { outcome: o, reason: r, detail: d, boundKey: found[0]!.publicKeyHex, anchors };
}

async function checkSignature(x: Ctx) {
  const sig = x.pkg.signature;
  const res = resolveKey(x);
  if (sig === null) x.checks.push(absent(x, 'ed25519_signature', 'detached signature'));
  else if (sig.algorithm !== 'Ed25519') x.checks.push(mk('ed25519_signature', 'INDETERMINATE', 'UNSUPPORTED_REPRESENTATION', `unsupported signature algorithm '${sig.algorithm.slice(0, 40)}'`, 'POLICY'));
  else if (x.hM === null) x.checks.push(mk('ed25519_signature', 'INDETERMINATE', 'MISSING_REFERENCE', 'no canonical manifest digest to verify against', 'POLICY'));
  else {
    const keyHex = res?.boundKey ?? sig.packagePublicKeyHex;
    if (keyHex === null) x.checks.push(mk('ed25519_signature', 'INDETERMINATE', 'MISSING_REFERENCE', 'no public key available', 'POLICY'));
    else {
      const c = await verifyManifestSignature(hexToBytes(keyHex), x.hM, hexToBytes(sig.valueHex));
      const keySource = res?.boundKey ? 'independently configured binding' : 'package-supplied key (inspected only; not trusted)';
      const pkgDiffers = sig.packagePublicKeyHex !== null && keyHex !== sig.packagePublicKeyHex;
      x.checks.push({ ...c, detail: `${c.detail}; key source: ${keySource}`, observed: { ...c.observed, keySource, packageKeyDiffersFromBinding: pkgDiffers } });
    }
  }
  if (res === null) x.checks.push(mk('signer_trust', 'INDETERMINATE', 'TRUST_NOT_CONFIGURED', 'no independently configured key trust store (PD-04 policy unresolved)', 'TRUSTED_CONFIG_COMPARISON'));
  else if (res.outcome === 'VALID') x.checks.push(mk('signer_trust', 'VALID', 'MATCH', res.detail, 'TRUSTED_CONFIG_COMPARISON', { anchors: res.anchors.join(','), basis: x.cfg.keys!.basis }));
  else x.checks.push(mk('signer_trust', res.outcome, res.reason, res.detail, 'TRUSTED_CONFIG_COMPARISON', { anchors: res.anchors.join(',') }));
}

async function checkMerkle(x: Ctx) {
  const m = x.pkg.merkle;
  if (m === null) return void x.checks.push(absent(x, 'merkle_inclusion', 'Merkle inclusion proof'));
  if (m.proof.length > LIMITS.maxProofNodes) return void x.checks.push(mk('merkle_inclusion', 'INDETERMINATE', 'BOUND_EXCEEDED', `proof has ${m.proof.length} nodes; browser bound ${LIMITS.maxProofNodes}`, 'POLICY'));
  if (x.hM === null) return void x.checks.push(mk('merkle_inclusion', 'INDETERMINATE', 'MISSING_REFERENCE', 'no manifest digest for the leaf', 'POLICY'));
  const look = lookup(x.cfg.merkleCheckpoints, (c) => c.tenant === x.pkg.tenant && c.batchRef === m.batchRef);
  if (look.status === 'CONFLICTING') return void x.checks.push(mk('merkle_inclusion', 'INDETERMINATE', 'CONFLICTING_EVIDENCE', 'trusted checkpoints disagree for this batch', 'TRUSTED_CONFIG_COMPARISON'));
  if (look.status === 'FOUND') {
    const cp = look.value;
    if (m.treeSize !== cp.treeSize) return void x.checks.push(mk('merkle_inclusion', 'INVALID', 'TREE_SIZE_MISMATCH', `claimed size ${m.treeSize} != trusted size ${cp.treeSize}`, 'TRUSTED_CONFIG_COMPARISON'));
    let claimed: Bytes | null = null;
    try {
      claimed = parseDigest(m.root);
    } catch {
      claimed = null;
    }
    if (!claimed || !digestsEqual(claimed, parseDigest(cp.root))) return void x.checks.push(mk('merkle_inclusion', 'INVALID', 'ROOT_MISMATCH', 'claimed root differs from the trusted checkpoint root', 'TRUSTED_CONFIG_COMPARISON'));
    const r = await verifyManifestInclusion({ manifestDigest: x.hM, leafIndex: m.leafIndex, treeSize: cp.treeSize, proof: m.proof, root: cp.root });
    return void x.checks.push({ ...r, observed: { ...r.observed, basis: cp.basis } });
  }
  const r = await verifyManifestInclusion({ manifestDigest: x.hM, leafIndex: m.leafIndex, treeSize: m.treeSize, proof: m.proof, root: m.root });
  x.checks.push(r.outcome === 'VALID' ? mk('merkle_inclusion', 'UNTRUSTED', 'UNTRUSTED_ROOT', 'proof verifies only against a package-supplied root and size; no trusted checkpoint', 'BROWSER_COMPUTED') : r);
}

async function checkConsistency(x: Ctx) {
  const c = x.pkg.consistency;
  if (c === null) return void x.checks.push(absent(x, 'merkle_consistency', 'Merkle consistency proof'));
  if (c.proof.length > LIMITS.maxProofNodes) return void x.checks.push(mk('merkle_consistency', 'INDETERMINATE', 'BOUND_EXCEEDED', `proof has ${c.proof.length} nodes; browser bound ${LIMITS.maxProofNodes}`, 'POLICY'));
  const old = lookup(x.cfg.merkleCheckpoints, (k) => k.tenant === x.pkg.tenant && k.batchRef === c.oldRef);
  const neu = lookup(x.cfg.merkleCheckpoints, (k) => k.tenant === x.pkg.tenant && k.batchRef === c.newRef);
  if (old.status === 'CONFLICTING' || neu.status === 'CONFLICTING') return void x.checks.push(mk('merkle_consistency', 'INDETERMINATE', 'CONFLICTING_EVIDENCE', 'trusted checkpoints disagree', 'TRUSTED_CONFIG_COMPARISON'));
  const trusted = old.status === 'FOUND' && neu.status === 'FOUND';
  const [oSize, oRoot] = old.status === 'FOUND' ? [old.value.treeSize, old.value.root] : [c.oldSize, c.oldRoot];
  const [nSize, nRoot] = neu.status === 'FOUND' ? [neu.value.treeSize, neu.value.root] : [c.newSize, c.newRoot];
  const r = await verifyConsistencyCheck({ firstSize: oSize, secondSize: nSize, firstRoot: oRoot, secondRoot: nRoot, proof: c.proof });
  x.checks.push(r.outcome === 'VALID' && !trusted ? mk('merkle_consistency', 'UNTRUSTED', 'UNTRUSTED_ROOT', 'consistency verifies only against package-supplied sizes/roots', 'BROWSER_COMPUTED') : r);
}

async function checkChain(x: Ctx) {
  const ch = x.pkg.chain;
  if (ch === null) {
    x.checks.push(absent(x, 'hash_chain', 'hash-chain segment'));
    x.checks.push(absent(x, 'chain_membership', 'hash-chain position'));
    return;
  }
  if (ch.tenant !== x.pkg.tenant) x.checks.push(mk('hash_chain', 'INVALID', 'WRONG_CHAIN_IDENTITY', 'chain segment belongs to another tenant', 'BROWSER_COMPUTED'));
  else {
    const look = lookup(x.cfg.chainCheckpoints, (c) => c.tenant === ch.tenant && c.stream === ch.stream && c.epoch === ch.epoch);
    if (look.status === 'CONFLICTING') x.checks.push(mk('hash_chain', 'INDETERMINATE', 'CONFLICTING_EVIDENCE', 'trusted chain heads disagree', 'TRUSTED_CONFIG_COMPARISON'));
    else {
      const cp = look.status === 'FOUND' ? look.value : null;
      const rep = await verifyChain(ch.entries, { trustedHead: cp?.head ?? null, trustedLength: cp?.length ?? null });
      x.checks.push({ ...rep.overall, observed: { ...rep.overall.observed, scope: `${ch.tenant}/${ch.stream}/${ch.epoch}`, firstFailure: rep.firstFailurePosition, basis: cp?.basis ?? null } });
    }
  }
  const pos = ch.manifestPosition;
  if (pos === null) x.checks.push(absent(x, 'chain_membership', 'manifest position in the chain'));
  else if (x.hM === null) x.checks.push(mk('chain_membership', 'INDETERMINATE', 'MISSING_REFERENCE', 'no manifest digest', 'POLICY'));
  else if (pos < 1 || pos > ch.entries.length) x.checks.push(mk('chain_membership', 'INVALID', 'INVALID_REFERENCE', 'position outside the segment', 'BROWSER_COMPUTED'));
  else {
    let at: Bytes | null = null;
    try {
      at = parseDigest(ch.entries[pos - 1]!.manifestDigest);
    } catch {
      at = null;
    }
    x.checks.push(at && digestsEqual(at, x.hM)
      ? mk('chain_membership', 'VALID', 'MATCH', '', 'BROWSER_COMPUTED', { position: pos })
      : mk('chain_membership', 'INVALID', 'CONTENT_MISMATCH', 'chain entry at the claimed position does not carry this manifest digest', 'BROWSER_COMPUTED'));
  }
}

function checkNotPorted(x: Ctx) {
  // Engines G and H are not ported to the browser; the package carries navigation references only.
  x.checks.push(absent(x, 'provenance_lineage', 'provenance graph'));
  x.checks.push(absent(x, 'custody_continuity', 'custody statements'));
  x.checks.push(
    x.policy.requiredChecks.includes('custody_attestation')
      ? mk('custody_attestation', 'INDETERMINATE', 'CONTRACT_UNRESOLVED', 'custody attestation encoding and signing are not canonically defined', 'POLICY')
      : mk('custody_attestation', 'NOT_APPLICABLE', 'POLICY_NOT_APPLICABLE', 'not required', 'POLICY'),
  );
  x.checks.push(absent(x, 'sequence_completeness', 'sequence observations'));
}

function checkExternal(x: Ctx) {
  const ext = x.pkg.external;
  const names = ['external_chain_identity', 'external_contract_binding', 'registry_contract'] as const;
  if (ext === null) {
    for (const n of names) x.checks.push(absent(x, n, 'external commitment observation'));
    return;
  }
  const refs = x.cfg.external;
  const distinct = new Set(refs.map((r) => JSON.stringify([r.chainId, r.genesisHash, r.contractAddress])));
  const T = 'TRUSTED_CONFIG_COMPARISON' as const;
  if (distinct.size > 1) {
    x.checks.push(mk('external_chain_identity', 'INDETERMINATE', 'CONFLICTING_EVIDENCE', 'independent external references disagree; none is selected', T));
    x.checks.push(mk('external_contract_binding', 'INDETERMINATE', 'CONFLICTING_EVIDENCE', 'independent external references disagree; none is selected', T));
  } else {
    const ref = refs[0] ?? null;
    if (ref === null) x.checks.push(mk('external_chain_identity', 'MISSING', 'MISSING_REFERENCE', 'no trusted chain reference', T));
    else {
      let genesis: Bytes | null = null;
      try {
        genesis = parseDigest(ext.genesisHash.startsWith('0x') ? ext.genesisHash.slice(2) : ext.genesisHash);
      } catch {
        genesis = null;
      }
      if (ext.chainId !== ref.chainId || !genesis || !digestsEqual(genesis, parseDigest(ref.genesisHash)))
        x.checks.push(mk('external_chain_identity', 'INVALID', 'WRONG_CHAIN', 'observed chain ID or genesis hash differs from the trusted reference', T, { observedChainId: ext.chainId }));
      else x.checks.push(mk('external_chain_identity', 'UNTRUSTED', 'UNTRUSTED_OBSERVATION', 'chain identity matches but was asserted by the package (no independent read)', T));
    }
    if (ref === null) x.checks.push(mk('external_contract_binding', 'MISSING', 'MISSING_REFERENCE', 'no trusted contract reference', T));
    else if (x.pkg.expectedVersionIndex === null) x.checks.push(mk('external_contract_binding', 'MISSING', 'MISSING_EVIDENCE', 'contract address, observed version index or expected version index absent', T));
    else if (ext.contractAddress.toLowerCase() !== ref.contractAddress) x.checks.push(mk('external_contract_binding', 'INVALID', 'WRONG_CHAIN', 'contract address differs', T));
    else if (ext.versionIndex !== x.pkg.expectedVersionIndex) x.checks.push(mk('external_contract_binding', 'INVALID', 'WRONG_VERSION', `observed index ${ext.versionIndex} != expected ${x.pkg.expectedVersionIndex}`, T));
    else x.checks.push(mk('external_contract_binding', 'UNTRUSTED', 'UNTRUSTED_OBSERVATION', 'binding asserted by the package', T));
  }
  // No Registry checksum representation is approved (OD-K-6; P04.01: RFC 8785 matched 2/17).
  x.checks.push(mk('registry_contract', 'INDETERMINATE', 'CONTRACT_UNRESOLVED', 'Registry checksum contract unresolved: no representation is approved (P04.01 conflicting evidence preserved)', 'POLICY'));
}

function checkLive(x: Ctx) {
  x.checks.push(
    x.policy.requiredChecks.includes('external_live_read')
      ? mk('external_live_read', 'UNAVAILABLE', 'LIVE_READ_NOT_PERFORMED', 'no external Registry, RPC or blockchain reader is configured in this prototype', 'NOT_EVALUATED')
      : mk('external_live_read', 'NOT_APPLICABLE', 'POLICY_NOT_APPLICABLE', 'live retrieval not required by this policy', 'POLICY'),
  );
}

const isObj2 = isObj;
export { isObj2 as isJsonObject };

/** Deterministic snapshot identity: SHA-256 over JCS of a JSON projection (prototype identity). */
export async function snapshotDigest(v: JsonValue): Promise<string> {
  return bytesToHex(await sha256(utf8(canonicalizeValue(v))));
}

export function trustAssumptions(cfg: TrustConfiguration): string[] {
  const out = [`config ${cfg.configId}: ${cfg.basis}`];
  if (cfg.keys) out.push(`keys: ${cfg.keys.basis}`);
  out.push(...cfg.merkleCheckpoints.map((c) => `merkle ${c.tenant}/${c.batchRef}: ${c.basis}`));
  out.push(...cfg.chainCheckpoints.map((c) => `chain ${c.tenant}/${c.stream}/${c.epoch}: ${c.basis}`));
  out.push(...cfg.external.map((e) => `external chain ${e.chainId}: ${e.basis}`));
  return out;
}

/**
 * Run SM-02 over one package text. All cryptographic checks are computed in this runtime; trust
 * comparisons use only `cfg`, which is selected independently of the package.
 */
export async function verifyPackage(input: Bytes | string, policy: VerificationPolicy, cfg: TrustConfiguration, opts: { now?: () => number; maxProcessingMs?: number } = {}): Promise<VerificationReport> {
  const now = opts.now ?? (() => performance.now());
  const t0 = now();
  const history: [RunState, RunState, string][] = [];
  let state: RunState = 'CREATED';
  const advance = (to: RunState, why: string) => {
    if (!SM02[state].includes(to)) throw new Error(`${state} -> ${to} is not an SM-02 transition`);
    history.push([state, to, why]);
    state = to;
  };
  const pol = { policyId: policy.policyId, version: policy.version, required: [...policy.requiredChecks].sort(), approvedRegistryRepresentation: null };
  const base = { verifier: VERIFIER_VERSION, policy: pol, trustConfig: cfg.configId, trustAssumptions: trustAssumptions(cfg), scope: REPORT_SCOPE, inputModel: `${PACKAGE_FORMAT} (PROTOTYPE, not the P24 format)` };

  const parsed = parsePackage(input);
  if (!parsed.ok) {
    const runId = await snapshotDigest({ unreadable: parsed.kind, policy: pol.policyId, config: cfg.configId });
    advance('FAILED', `unreadable input (${parsed.kind}): ${parsed.message}`);
    return { ...base, runId, runState: state, runHistory: history, checks: [], disposition: 'FAILED_INPUT', ignoredProducerAssertions: {}, computedManifestDigest: null, packageDigest: null, packageId: null, timings: { totalMs: now() - t0 } };
  }
  const { pkg } = parsed;
  const packageDigest = await snapshotDigest(parsed.value);
  const runId = await snapshotDigest({ package: packageDigest, policy: pol, config: cfg.configId });
  const x: Ctx = { pkg, policy, cfg, hM: null, manifest: undefined, checks: [], deadline: t0 + (opts.maxProcessingMs ?? LIMITS.maxProcessingMs), now };

  const steps: (() => Promise<void> | void)[] = [checkManifest, checkRaw, checkSignature, checkMerkle, checkConsistency, checkChain, checkNotPorted].map((f) => () => f(x));
  if (pkg.format !== PACKAGE_FORMAT) {
    x.checks.push(mk('package_format', 'INDETERMINATE', 'UNSUPPORTED_FORMAT', `unsupported package format '${pkg.format.slice(0, 80)}'`, 'POLICY'));
    for (const n of ALL_CHECKS.slice(1)) x.checks.push(mk(n, 'INDETERMINATE', 'UNSUPPORTED_FORMAT', 'package format not supported', 'POLICY'));
    advance('LOCAL_CHECKED', 'format refused before extraction');
    advance('COMPLETED', 'unsupported format recorded');
  } else {
    x.checks.push(mk('package_format', 'VALID', 'MATCH', '', 'POLICY', { format: pkg.format }));
    let timedOut = false;
    for (const step of steps) {
      if (now() > x.deadline) {
        timedOut = true;
        break;
      }
      await step();
    }
    if (timedOut) {
      const done = new Set(x.checks.map((c) => c.check));
      for (const n of ALL_CHECKS) if (!done.has(n)) x.checks.push(mk(n, 'INDETERMINATE', 'BOUND_EXCEEDED', `processing time budget of ${opts.maxProcessingMs ?? LIMITS.maxProcessingMs} ms exceeded before this check ran`, 'POLICY'));
      advance('LOCAL_CHECKED', 'processing budget exceeded; remaining checks recorded as not evaluated');
      advance('COMPLETED', 'partial results recorded; completion is never fabricated');
    } else {
      advance('LOCAL_CHECKED', 'local checks recorded');
      advance('EXTERNAL_PENDING', 'external comparison against package-asserted observations and trusted references');
      checkExternal(x);
      checkLive(x);
      advance('COMPLETED', 'all checks recorded');
    }
  }
  return {
    ...base, runId, runState: state, runHistory: history, checks: x.checks,
    disposition: composeDisposition(x.checks, policy.requiredChecks),
    ignoredProducerAssertions: pkg.producerAssertions,
    computedManifestDigest: x.hM ? bytesToHex(x.hM) : null,
    packageDigest, packageId: pkg.packageId,
    timings: { totalMs: now() - t0 },
  };
}

// --------------------------------------------------------------------- presentation dimensions

export const DIMENSIONS = [
  { id: 'content', label: 'Content integrity', checks: ['raw_sha256'], note: 'SHA-256 over the exact original bytes, compared with the digest the manifest binds.' },
  { id: 'manifest', label: 'Manifest integrity', checks: ['manifest_digest'], note: 'RFC 8785 canonical manifest digest H_M compared with the claimed digest.' },
  { id: 'signature', label: 'Signature verification', checks: ['ed25519_signature'], note: 'Ed25519 over "VERITRACE/MANIFEST/v1" ‖ 0x00 ‖ H_M. Valid only under the key used.' },
  { id: 'keytrust', label: 'Key trust', checks: ['signer_trust'], note: 'Whether the selected independent trust configuration binds the key reference for this tenant and purpose.' },
  { id: 'chain', label: 'Hash-chain continuity', checks: ['hash_chain', 'chain_membership'], note: 'C_i = SHA-256(C_(i−1) ‖ H_Mi); VALID only against an independently trusted head.' },
  { id: 'merkle', label: 'Merkle proof validity', checks: ['merkle_inclusion', 'merkle_consistency'], note: 'RFC 9162 inclusion and consistency against trusted (size, root) checkpoints.' },
  { id: 'external', label: 'External commitment', checks: ['external_chain_identity', 'external_contract_binding', 'registry_contract', 'external_live_read'], note: 'No live Registry or chain read exists here. Package-asserted observations are never trusted.' },
  { id: 'provenance', label: 'Provenance', checks: ['provenance_lineage'], note: 'Engine G is not evaluated in the browser; references link to DASH-03 for inspection only.' },
  { id: 'custody', label: 'Custody', checks: ['custody_continuity', 'custody_attestation'], note: 'Custody statements are not evaluated here; attestation encoding is undefined.' },
  { id: 'completeness', label: 'Completeness', checks: ['sequence_completeness'], note: 'Engine H is not evaluated in the browser. A matching hash never proves completeness.' },
] as const;

const PRECEDENCE: CheckOutcome[] = ['INVALID', 'UNTRUSTED', 'INDETERMINATE', 'UNAVAILABLE', 'MISSING', 'VALID', 'NOT_APPLICABLE'];
/** Display summary for a dimension (most severe first). Not a score and not the disposition. */
export function dimensionOutcome(checks: readonly Check[], names: readonly string[]): CheckOutcome {
  const os = checks.filter((c) => names.includes(c.check)).map((c) => c.outcome);
  if (!os.length) return 'NOT_APPLICABLE';
  return PRECEDENCE.find((p) => os.includes(p)) ?? 'INDETERMINATE';
}

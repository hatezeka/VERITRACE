/**
 * SYNTHETIC FORENSIC FIXTURES — fixture set A02-FIX-v1 (extends A01-FIX-v1).
 *
 * Every record is invented. No record is real evidence, a real signature, a real Registry/TAR
 * commitment or a blockchain transaction. `syn-` values are placeholders, not hashes. The only
 * genuine digests are SHA-256 values of the short synthetic preview texts below, so the browser
 * can recompute them; they say nothing about any real artifact.
 *
 * Evidence versions are derived from the A01 asset evidence references so that Assets → Evidence
 * Vault navigation stays consistent; curated records add the scenarios the A02 views must show.
 */
import { ASSETS, FIXTURE_NOW } from './fixtures';
import type { CheckOutcome, EvidenceCheck } from '../../../domain/forensics';
import type {
  CustodyEventVM, CustodyTimelineVM, EvidenceVM, GapVM, GraphConflictVM, GraphEdgeVM, GraphNodeVM, GraphProjectionVM, IncidentVM,
} from '../../../domain/forensicViewModels';

export const FORENSIC_FIXTURE_SET = 'A02-FIX-v1';

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const pick = <T,>(rnd: () => number, arr: readonly T[]): T => arr[Math.floor(rnd() * arr.length)]!;
const iso = (hoursAgo: number) => new Date(Date.parse(FIXTURE_NOW) - hoursAgo * 3600_000).toISOString().replace('.000', '');
function synHex(rnd: () => number, n = 40): string {
  let s = 'syn-';
  for (let i = 0; i < n; i++) s += '0123456789abcdef'[Math.floor(rnd() * 16)];
  return s;
}

// ------------------------------------------------------------------------------------------
// Synthetic preview bytes (UTF-8). Digests below are SHA-256 of exactly these strings and are
// independently re-derived by the test suite with node:crypto.
// ------------------------------------------------------------------------------------------
export const PREVIEWS = {
  'EV-SYN-000310@2':
    'SYNTHETIC ENDPOINT LOG EXPORT (fixture A02-FIX-v1)\nhost=app-031.syn.invalid collector=SVC-SYN-COLLECTOR-01 epoch=E7 seq=1170-1181\n2026-12-05T21:14:03Z auth.failure user=syn.user.17 src=192.0.2.44\n2026-12-05T21:14:09Z auth.failure user=syn.user.17 src=192.0.2.44\n2026-12-05T21:15:40Z process.start image=syn-tool.exe parent=syn-shell\n',
  'EV-SYN-000310@3':
    'SYNTHETIC ENDPOINT LOG EXPORT (fixture A02-FIX-v1, re-acquisition)\nhost=app-031.syn.invalid collector=SVC-SYN-COLLECTOR-01 epoch=E7 seq=1170-1181\n2026-12-05T21:14:03Z auth.failure user=syn.user.17 src=192.0.2.44\n2026-12-05T21:14:09Z auth.failure user=syn.user.17 src=192.0.2.44\n2026-12-05T21:15:40Z process.start image=syn-tool.exe parent=syn-shell\n',
  'EV-SYN-000511@1':
    'SYNTHETIC COLLECTOR RECEIPT (fixture A02-FIX-v1)\ncollector=SVC-SYN-COLLECTOR-02 stream=edge-02/auth epoch=E3 accepted_seq=1170-1181 receipt=RCPT-SYN-0511\n',
  'EV-SYN-000901@1':
    'SYNTHETIC EMAIL CAPTURE (fixture A02-FIX-v1)\nFrom: syn.sender@example.invalid\nSubject: <img src=x onerror="window.__xss=1"> Quarterly synthetic report\n\n<script>window.__xss=1</script>This body is untrusted synthetic text and must render as text.\n',
} as const;

/** Recorded H_E per version. 000310 v2's recorded digest deliberately differs from its current bytes. */
export const RECORDED_ORIGINAL_DIGESTS: Record<keyof typeof PREVIEWS, string> = {
  'EV-SYN-000310@2': '7a495e61b2c0beca93b57668404c6b766ab5e64c608f98e4eeba7284eda9cf43',
  'EV-SYN-000310@3': '477e6fe7d13103f95c5a521b631aefe5d8e14938f1b43624f5c3c7a50b19e218',
  'EV-SYN-000511@1': '3b3e538287804ba24dd552af70e3acb6bacfb0b67362154e5afa144aa1994893',
  'EV-SYN-000901@1': '7200ae7071474e2fe903fd7457106b333a9bc5542bf2b158d803b88e621ec618',
};

// ------------------------------------------------------------------------------------------
// Evidence Vault
// ------------------------------------------------------------------------------------------
const A01_TO_CHECK: Record<string, CheckOutcome | null> = {
  VERIFIED: 'VALID', INVALID: 'INVALID', MISSING: 'MISSING', UNAVAILABLE: 'UNAVAILABLE', INDETERMINATE: 'INDETERMINATE', PENDING: null,
};

const LIMITATIONS_COMMON = [
  'Synthetic fixture: no real bytes, keys, signatures or commitments exist for this record.',
  'Integrity, authenticity and external commitment are separate claims; none establishes factual correctness of the content.',
];

interface CheckSpec {
  rawHash: unknown;
  manifest?: unknown;
  signature?: unknown;
  signerTrust?: unknown;
  chain?: unknown;
  merkle?: unknown;
  registry?: unknown;
  chainRead?: unknown;
  custody?: unknown;
  lineage?: unknown;
  rawBasis?: EvidenceCheck['basis'];
}

export function buildChecks(s: CheckSpec, derived: boolean): EvidenceCheck[] {
  const basisOf = (v: unknown): EvidenceCheck['basis'] => (v === null || v === undefined ? 'NOT_RUN' : 'FIXTURE_DECLARED');
  const mk = (id: string, dimension: EvidenceCheck['dimension'], label: string, outcome: unknown, reason?: string, required = true, basis?: EvidenceCheck['basis']): EvidenceCheck =>
    ({ id, dimension, label, outcome: outcome ?? null, basis: basis ?? basisOf(outcome), required, reason });
  const manifest = s.manifest === undefined ? s.rawHash : s.manifest;
  return [
    mk('raw-hash', 'INTEGRITY', 'Raw-byte SHA-256 (H_E) matches recorded digest', s.rawHash, undefined, true, s.rawBasis),
    mk('manifest-digest', 'INTEGRITY', 'Canonical manifest digest H_M = SHA-256(JCS(M))', manifest),
    mk('manifest-signature', 'AUTHENTICITY', 'Ed25519 manifest signature over VERITRACE/MANIFEST/v1 ‖ 0x00 ‖ H_M', s.signature === undefined ? (s.rawHash === 'MISSING' ? 'MISSING' : 'VALID') : s.signature),
    mk('signer-trust', 'AUTHENTICITY', 'Independent signer trust (key distribution PD-04)', s.signerTrust === undefined ? 'UNTRUSTED' : s.signerTrust, 'Synthetic key: no independent trust configuration exists (signer trust is external).'),
    mk('chain-link', 'MEMBERSHIP', 'Hash-chain link C_i = SHA-256(C_(i−1) ‖ H_M)', s.chain === undefined ? 'INDETERMINATE' : s.chain, 'Signed checkpoint encoding unresolved (C01-07).'),
    mk('merkle-inclusion', 'MEMBERSHIP', 'RFC 9162 Merkle inclusion proof', s.merkle === undefined ? 'INDETERMINATE' : s.merkle, 'Tree size is not authenticated by the proof (OD-MERKLE-1).'),
    mk('registry-commitment', 'EXTERNAL_COMMITMENT', 'Registry TAR version and checksum', s.registry === undefined ? 'UNAVAILABLE' : s.registry, 'No genuine Registry integration in the A02 prototype; nothing is inferred.'),
    mk('chain-readback', 'EXTERNAL_COMMITMENT', 'On-chain checksum read-back', s.chainRead === undefined ? 'UNAVAILABLE' : s.chainRead, 'No chain reader configured.'),
    mk('custody-continuity', 'CUSTODY', 'Custody actions link to recorded predecessors', s.custody ?? null),
    mk('lineage', 'PROVENANCE', derived ? 'Derivation input recorded and visible' : 'Derivation input (originals have none)', s.lineage === undefined ? (derived ? 'VALID' : 'NOT_APPLICABLE') : s.lineage, undefined, derived),
  ];
}

const TYPE_BY_CLASS: Record<string, string[]> = {
  ENDPOINT: ['EDR_TELEMETRY', 'LOG_EXPORT', 'MEMORY_IMAGE'],
  SERVER: ['LOG_EXPORT', 'DISK_IMAGE'],
  NETWORK_DEVICE: ['PCAP', 'LOG_EXPORT'],
  CLOUD_WORKLOAD: ['CLOUD_AUDIT', 'LOG_EXPORT'],
  IDENTITY_SERVICE: ['CLOUD_AUDIT', 'LOG_EXPORT'],
  APPLICATION: ['LOG_EXPORT', 'DOCUMENT'],
};
export const EVIDENCE_TYPES = ['LOG_EXPORT', 'EDR_TELEMETRY', 'MEMORY_IMAGE', 'DISK_IMAGE', 'PCAP', 'CLOUD_AUDIT', 'DOCUMENT', 'EMAIL', 'NORMALIZED_EVENTS', 'IOC_EXTRACTION', 'COLLECTOR_RECEIPT'] as const;

const INCIDENT_POOL = ['INC-SYN-0005', 'INC-SYN-0006', 'INC-SYN-0008', 'INC-SYN-0010'];

function fromAssets(): EvidenceVM[] {
  const rnd = mulberry32(0xa02);
  const out: EvidenceVM[] = [];
  for (const a of ASSETS) {
    const originals = a.evidence.filter((e) => e.kind !== 'DERIVED_NORMALIZED');
    for (const ref of a.evidence) {
      const derived = ref.kind === 'DERIVED_NORMALIZED';
      const outcome = typeof ref.integrity === 'string' && ref.integrity in A01_TO_CHECK ? A01_TO_CHECK[ref.integrity]! : ref.integrity; // malformed tokens stay malformed
      const evidenceType = ref.kind === 'COLLECTOR_RECEIPT' ? 'COLLECTOR_RECEIPT' : derived ? 'NORMALIZED_EVENTS' : pick(rnd, TYPE_BY_CLASS[a.assetClass] ?? ['LOG_EXPORT']);
      const parent = derived ? originals[0] : undefined;
      const hours = ref.observedAt ? (Date.parse(FIXTURE_NOW) - Date.parse(ref.observedAt)) / 3600_000 : 30 + Math.floor(rnd() * 200);
      const coll = a.collectors[0];
      const inc = rnd() < 0.18 ? [pick(rnd, INCIDENT_POOL)] : [];
      const missing = outcome === 'MISSING';
      const unavailable = outcome === 'UNAVAILABLE';
      out.push({
        id: ref.id,
        version: ref.version,
        kind: derived ? 'DERIVED' : 'ORIGINAL',
        refKind: ref.kind,
        tenantId: a.owningOrgId,
        evidenceType,
        classification: pick(rnd, ['RESTRICTED', 'CONFIDENTIAL', 'INTERNAL'] as const),
        title: `${evidenceType.replace(/_/g, ' ').toLowerCase()} · ${a.name}`,
        source: a.sources[0] ? { id: a.sources[0], name: `${a.name} ${coll?.kind ?? 'manual import'}` } : null,
        collector: coll ? { id: coll.id } : null,
        stream: coll ? { id: `${coll.id.replace('SVC-SYN-COLLECTOR-', 'edge-')}/${a.name}`, epoch: `E${1 + (a.id.charCodeAt(9) % 7)}`, sequence: 1000 + Math.floor(rnd() * 900) } : null,
        acquiredAt: iso(hours + 0.4),
        acquiredUncertainty: coll ? '±2 s (collector clock, unqualified)' : 'Unknown (manual import; no clock authority)',
        ingestedAt: unavailable ? null : iso(hours),
        ingestionState: missing ? 'QUARANTINED' : outcome === null ? 'DURABLE' : 'PUBLISHED',
        sizeBytes: missing ? null : 2048 + Math.floor(rnd() * 5_000_000),
        availability: unavailable ? 'UNAVAILABLE' : 'AVAILABLE',
        digests: [
          { kind: derived ? 'DERIVED_ARTIFACT' : 'ORIGINAL_BYTES', value: ref.digest, recomputable: false },
          { kind: 'CANONICAL_MANIFEST', value: missing ? null : synHex(rnd), recomputable: false },
          { kind: 'CHAIN_HEAD', value: missing ? null : synHex(rnd), recomputable: false },
          { kind: 'MERKLE_ROOT', value: missing ? null : synHex(rnd), recomputable: false },
          { kind: 'REGISTRY_COMMITMENT', value: null, recomputable: false, note: 'No genuine Registry commitment exists for synthetic evidence.' },
        ],
        signatureRef: missing ? null : { envelope: `SIG-SYN-${ref.id.slice(7)}-v${ref.version}`, keyRef: 'KEY-SYN-PLATFORM-01 (synthetic)' },
        chainRef: coll && !missing ? { stream: coll.id, epoch: 'E3', position: 100 + Math.floor(rnd() * 5000) } : null,
        merkleRef: missing ? null : { batchId: `MB-SYN-${Math.floor(rnd() * 900 + 100)}`, leafIndex: Math.floor(rnd() * 512), treeSize: 512 },
        tarRef: null,
        retention: { state: rnd() < 0.08 ? 'HOLD' : 'RETAINED', policy: 'RET-SYN-STANDARD-400D', holdRef: null },
        derivedFrom: parent ? { id: parent.id, version: parent.version, transformation: 'normalize-events v2 (synthetic)' } : null,
        assetIds: [a.id],
        incidentIds: inc,
        checks: buildChecks({ rawHash: outcome, lineage: derived ? (parent ? 'VALID' : 'MISSING') : undefined }, derived),
        runs: outcome === null ? [{ id: `VR-SYN-${ref.id.slice(7)}-1`, state: 'CREATED', at: iso(1), policy: 'POL-VERIFY-SYN-v1', scope: 'local checks', note: 'Run created; no checks recorded yet.' }]
          : [{ id: `VR-SYN-${ref.id.slice(7)}-1`, state: 'COMPLETED', at: iso(Math.max(1, hours - 1)), policy: 'POL-VERIFY-SYN-v1', scope: 'local checks only (external unavailable)', note: 'Synthetic run record; outcomes are fixture-declared.' }],
        limitations: [...LIMITATIONS_COMMON, ...(derived && !parent ? ['The derivation input is not recorded in the vault scope; lineage is missing.'] : [])],
        humanReview: outcome === 'INVALID' ? { required: true, reason: 'A deterministic integrity check failed; custodian review before any use.' } : { required: false, reason: 'No review trigger in fixture.' },
        preview: null,
        identityConflict: null,
        provenanceProjectionId: null,
      });
    }
  }
  return out;
}

function curated(): EvidenceVM[] {
  const base = (id: string, version: number, over: Partial<EvidenceVM>): EvidenceVM => ({
    id, version, kind: 'ORIGINAL', refKind: 'ORIGINAL_CAPTURE', tenantId: 'TEN-SYN-ALPHA', evidenceType: 'LOG_EXPORT', classification: 'RESTRICTED',
    title: id, source: null, collector: null, stream: null, acquiredAt: iso(20), acquiredUncertainty: '±2 s (collector clock, unqualified)', ingestedAt: iso(19.9),
    ingestionState: 'PUBLISHED', sizeBytes: 4096, availability: 'AVAILABLE', digests: [], signatureRef: { envelope: `SIG-SYN-${id.slice(7)}-v${version}`, keyRef: 'KEY-SYN-PLATFORM-01 (synthetic)' },
    chainRef: null, merkleRef: null, tarRef: null, retention: { state: 'RETAINED', policy: 'RET-SYN-STANDARD-400D', holdRef: null }, derivedFrom: null, assetIds: [], incidentIds: [],
    checks: buildChecks({ rawHash: 'VALID' }, false), runs: [], limitations: [...LIMITATIONS_COMMON], humanReview: { required: false, reason: 'No review trigger in fixture.' },
    preview: null, identityConflict: null, provenanceProjectionId: null, ...over,
  });
  const run = (id: string, state: string, at: string, note: string, scope = 'local checks only (external unavailable)') => ({ id, state, at, policy: 'POL-VERIFY-SYN-v1', scope, note });
  const src31 = { id: 'SRC-SYN-0031', name: 'app-031 endpoint-agent' };
  return [
    base('EV-SYN-000310', 2, {
      title: 'Endpoint log export · app-031 (original capture)', source: src31, collector: { id: 'SVC-SYN-COLLECTOR-01' },
      stream: { id: 'edge-01/app-031', epoch: 'E7', sequence: 1181 }, acquiredAt: iso(11.8), ingestedAt: iso(11.7), ingestionState: 'QUARANTINED', sizeBytes: 389,
      digests: [
        { kind: 'ORIGINAL_BYTES', value: RECORDED_ORIGINAL_DIGESTS['EV-SYN-000310@2'], recomputable: true, note: 'Recorded at intake. Current preview bytes do not match (re-read mismatch).' },
        { kind: 'CANONICAL_MANIFEST', value: 'syn-4c1a0e5b2d7f99e0c3a8b1d6e2f4a7c9b0d3e5f1', recomputable: false },
        { kind: 'CHAIN_HEAD', value: 'syn-9e2b7a1c4d8f0e3b6a5c2d9f1e7b4a0c8d6e3f2a', recomputable: false },
        { kind: 'MERKLE_ROOT', value: 'syn-1f8e3d6c9b2a5f0e7d4c1b8a6f3e0d9c2b5a8f7e', recomputable: false },
        { kind: 'REGISTRY_COMMITMENT', value: null, recomputable: false, note: 'Commitment never requested: publication held by quarantine (SM-01).' },
      ],
      chainRef: { stream: 'SVC-SYN-COLLECTOR-01/edge-01', epoch: 'E7', position: 4431 }, merkleRef: { batchId: 'MB-SYN-0731', leafIndex: 17, treeSize: 256 },
      retention: { state: 'HOLD', policy: 'RET-SYN-STANDARD-400D', holdRef: 'HOLD-SYN-0007' },
      assetIds: ['AST-SYN-0031'], incidentIds: ['INC-SYN-0007'],
      checks: buildChecks({ rawHash: 'INVALID', manifest: 'VALID', signature: 'VALID', registry: 'MISSING', custody: 'VALID', rawBasis: 'FIXTURE_DECLARED' }, false),
      runs: [run('VR-SYN-0310-2-01', 'COMPLETED', iso(11.5), 'Intake checks recorded.'), run('VR-SYN-0310-2-02', 'COMPLETED', iso(1), 'Re-read: raw digest mismatch (INVALID). Earlier run preserved, not overwritten.')],
      limitations: [...LIMITATIONS_COMMON, 'A valid manifest signature does not repair a raw-byte mismatch; the deterministic failure dominates.', 'Re-acquired as version 3; version 2 remains quarantined and preserved.'],
      humanReview: { required: true, reason: 'Raw-digest mismatch (SM-01 quarantine). Custodian and investigator review required.' },
      preview: { mediaType: 'text/plain', content: PREVIEWS['EV-SYN-000310@2'] }, provenanceProjectionId: 'incident:INC-SYN-0007',
    }),
    base('EV-SYN-000310', 3, {
      title: 'Endpoint log export · app-031 (authorized re-acquisition)', source: src31, collector: { id: 'SVC-SYN-COLLECTOR-01' },
      stream: { id: 'edge-01/app-031', epoch: 'E7', sequence: 1181 }, acquiredAt: iso(9.5), ingestedAt: iso(9.4), sizeBytes: 403,
      digests: [
        { kind: 'ORIGINAL_BYTES', value: RECORDED_ORIGINAL_DIGESTS['EV-SYN-000310@3'], recomputable: true },
        { kind: 'CANONICAL_MANIFEST', value: 'syn-ef50dc7a0ee68806e6e5a094ab498ec01944519d', recomputable: false },
        { kind: 'CHAIN_HEAD', value: 'syn-0d4e8f2a6c1b9e3d7f5a0c8b2e6d4f1a9c3b7e5d', recomputable: false },
        { kind: 'MERKLE_ROOT', value: 'syn-7b3c9e1d5f2a8c6e0b4d9f3a7e1c5b8d2f6a0e4c', recomputable: false },
        { kind: 'REGISTRY_COMMITMENT', value: null, recomputable: false, note: 'External commitment pending a genuine integration (EXTERNAL_PENDING).' },
      ],
      chainRef: { stream: 'SVC-SYN-COLLECTOR-01/edge-01', epoch: 'E7', position: 4502 }, merkleRef: { batchId: 'MB-SYN-0740', leafIndex: 3, treeSize: 128 },
      tarRef: { id: 'TAR-SYN-PLACEHOLDER-0310', logicalVersion: 1, note: 'Synthetic placeholder identifier. Not a real TAR; no commitment exists.' },
      assetIds: ['AST-SYN-0031'], incidentIds: ['INC-SYN-0007'],
      checks: buildChecks({ rawHash: 'VALID', custody: 'VALID', rawBasis: 'FIXTURE_DECLARED' }, false),
      runs: [run('VR-SYN-0310-3-01', 'EXTERNAL_PENDING', iso(9), 'Local checks recorded; external reads cannot run (no integration).', 'local + external')],
      limitations: [...LIMITATIONS_COMMON, 'Re-acquisition establishes a new version with explicit lineage to the incident; it does not rehabilitate version 2.'],
      humanReview: { required: true, reason: 'Linked to an incident in TRIAGE; investigator confirmation of re-acquisition scope.' },
      preview: { mediaType: 'text/plain', content: PREVIEWS['EV-SYN-000310@3'] }, provenanceProjectionId: 'incident:INC-SYN-0007',
    }),
    base('EV-SYN-000420', 1, {
      kind: 'DERIVED', refKind: 'DERIVED_NORMALIZED', evidenceType: 'NORMALIZED_EVENTS', title: 'Normalized events derived from app-031 export', classification: 'CONFIDENTIAL',
      digests: [
        { kind: 'DERIVED_ARTIFACT', value: 'syn-3a7f1c9e5b2d8a4f0c6e2b9d7a1f5c3e8b0d4a6f', recomputable: false },
        { kind: 'CANONICAL_MANIFEST', value: 'syn-c2e8a4f6b0d1e9c3a7f5b2d8e6a0c4f1b9d3e7a5', recomputable: false },
        { kind: 'REGISTRY_COMMITMENT', value: null, recomputable: false },
      ],
      derivedFrom: { id: 'EV-SYN-000310', version: 3, transformation: 'normalize-events v2 (synthetic)' },
      assetIds: ['AST-SYN-0042'], incidentIds: ['INC-SYN-0007'],
      checks: buildChecks({ rawHash: 'VALID', lineage: 'INDETERMINATE', custody: 'INVALID' }, true),
      identityConflict: 'The A01 asset record lists EV-SYN-000420 version 2 as an original capture, while this version 1 is a derived artifact. Both records are retained; neither is silently preferred.',
      runs: [run('VR-SYN-0420-1-01', 'COMPLETED', iso(8), 'Local checks recorded.')],
      limitations: [...LIMITATIONS_COMMON, 'A competing derivation claim (from version 2) is preserved as a conflict in the provenance projection.'],
      humanReview: { required: true, reason: 'Conflicting derivation claims and identity conflict.' }, provenanceProjectionId: 'incident:INC-SYN-0007',
    }),
    base('EV-SYN-000511', 1, {
      refKind: 'COLLECTOR_RECEIPT', evidenceType: 'COLLECTOR_RECEIPT', title: 'Collector receipt · edge-02 auth stream', classification: 'INTERNAL',
      collector: { id: 'SVC-SYN-COLLECTOR-02' }, stream: { id: 'edge-02/auth', epoch: 'E3', sequence: null }, sizeBytes: 152,
      digests: [
        { kind: 'ORIGINAL_BYTES', value: RECORDED_ORIGINAL_DIGESTS['EV-SYN-000511@1'], recomputable: true },
        { kind: 'CANONICAL_MANIFEST', value: 'syn-6e0a4c8f2b5d9e1a7c3f0b6d2e8a4c1f5b9d3e7a', recomputable: false },
        { kind: 'REGISTRY_COMMITMENT', value: null, recomputable: false },
      ],
      incidentIds: ['INC-SYN-0006'],
      checks: buildChecks({ rawHash: 'VALID', custody: 'VALID' }, false),
      runs: [run('VR-SYN-0511-1-01', 'COMPLETED', iso(3), 'Local checks recorded.')],
      preview: { mediaType: 'text/plain', content: PREVIEWS['EV-SYN-000511@1'] },
    }),
    base('EV-SYN-000901', 1, {
      evidenceType: 'EMAIL', title: 'Email capture with untrusted markup in subject (synthetic)', classification: 'CONFIDENTIAL',
      digests: [
        { kind: 'ORIGINAL_BYTES', value: RECORDED_ORIGINAL_DIGESTS['EV-SYN-000901@1'], recomputable: true },
        { kind: 'CANONICAL_MANIFEST', value: 'syn-8d2f6b0e4a9c3e7f1b5d8a2c6e0f4b9d3a7e1c5f', recomputable: false },
        { kind: 'REGISTRY_COMMITMENT', value: null, recomputable: false },
      ],
      incidentIds: ['INC-SYN-0005'], checks: buildChecks({ rawHash: 'VALID', custody: 'INDETERMINATE' }, false),
      runs: [run('VR-SYN-0901-1-01', 'COMPLETED', iso(30), 'Local checks recorded.')],
      preview: { mediaType: 'text/plain', content: PREVIEWS['EV-SYN-000901@1'] }, provenanceProjectionId: 'case:multiple-paths',
    }),
    base('EV-SYN-000902', 1, {
      kind: 'DERIVED', refKind: 'DERIVED_NORMALIZED', evidenceType: 'IOC_EXTRACTION', title: 'IOC extraction from email capture', classification: 'CONFIDENTIAL',
      derivedFrom: { id: 'EV-SYN-000901', version: 1, transformation: 'extract-iocs v1 (synthetic)' }, incidentIds: ['INC-SYN-0005'],
      digests: [{ kind: 'DERIVED_ARTIFACT', value: 'syn-2b6e0a4d8f1c5e9b3a7d0f4c8e2a6b1d5f9c3e7a', recomputable: false }, { kind: 'REGISTRY_COMMITMENT', value: null, recomputable: false }],
      checks: buildChecks({ rawHash: 'VALID' }, true), provenanceProjectionId: 'case:multiple-paths',
    }),
    base('EV-SYN-000903', 1, {
      kind: 'DERIVED', refKind: 'DERIVED_NORMALIZED', evidenceType: 'NORMALIZED_EVENTS', title: 'Derived artifact whose input is not in scope',
      derivedFrom: { id: 'EV-SYN-000899', version: 1, transformation: 'normalize-events v2 (synthetic)' },
      digests: [{ kind: 'DERIVED_ARTIFACT', value: 'syn-5c9f3b7e1a4d8c2f6b0e9a3d7c1f5b8e2a6d0c4f', recomputable: false }, { kind: 'REGISTRY_COMMITMENT', value: null, recomputable: false }],
      checks: buildChecks({ rawHash: 'VALID', lineage: 'MISSING', custody: 'INVALID' }, true),
      limitations: [...LIMITATIONS_COMMON, 'Declared input EV-SYN-000899 v1 is not visible in this scope. Missing and not-visible are deliberately indistinguishable.'],
      humanReview: { required: true, reason: 'Lineage input missing.' }, provenanceProjectionId: 'case:missing-parent',
    }),
    base('EV-SYN-000904', 1, {
      evidenceType: 'PCAP', title: 'Packet capture with invalid manifest signature', classification: 'RESTRICTED',
      digests: [{ kind: 'ORIGINAL_BYTES', value: 'syn-0e4a8c2f6b9d3e7a1c5f0b4d8e2a6c9f3b7d1e5a', recomputable: false }, { kind: 'CANONICAL_MANIFEST', value: 'syn-9b3d7f1e5a0c4e8b2f6d9a3c7e1b5f0d4a8c2e6b', recomputable: false }, { kind: 'REGISTRY_COMMITMENT', value: null, recomputable: false }],
      checks: buildChecks({ rawHash: 'VALID', signature: 'INVALID', custody: 'INVALID' }, false),
      humanReview: { required: true, reason: 'Invalid signature: authenticity failed although byte integrity holds.' },
    }),
    base('EV-SYN-000905', 1, {
      evidenceType: 'MEMORY_IMAGE', title: 'Memory image — vault read unavailable', availability: 'UNAVAILABLE', ingestionState: 'DURABLE', sizeBytes: null,
      digests: [{ kind: 'ORIGINAL_BYTES', value: 'syn-7d1b5f9e3a6c0e4b8d2f7a1c5e9b3d6f0a4c8e2b', recomputable: false }, { kind: 'REGISTRY_COMMITMENT', value: null, recomputable: false }],
      checks: buildChecks({ rawHash: 'UNAVAILABLE', manifest: 'UNAVAILABLE', signature: 'UNAVAILABLE', custody: 'INDETERMINATE' }, false),
      limitations: [...LIMITATIONS_COMMON, 'Vault read unavailable: no conclusion about integrity is drawn. Recorded metadata remains visible.'],
    }),
    base('EV-SYN-000906', 1, {
      evidenceType: 'DISK_IMAGE', title: 'Disk image under legal hold with pending transfer', retention: { state: 'HOLD', policy: 'RET-SYN-LITIGATION', holdRef: 'HOLD-SYN-0011' },
      digests: [{ kind: 'ORIGINAL_BYTES', value: 'syn-3f7b1d5a9e2c6f0b4e8a2d6c0f4b8e2a6d0c4f8b', recomputable: false }, { kind: 'REGISTRY_COMMITMENT', value: null, recomputable: false }],
      checks: buildChecks({ rawHash: 'VALID', custody: 'VALID' }, false), incidentIds: ['INC-SYN-0008'],
    }),
    base('EV-SYN-000907', 1, {
      evidenceType: 'DOCUMENT', title: 'Record with malformed status tokens (canary)', ingestionState: 'published ', availability: 'available',
      retention: { state: 'retained', policy: 'RET-SYN-STANDARD-400D', holdRef: null },
      digests: [{ kind: 'ORIGINAL_BYTES', value: 'syn-canary-907', recomputable: false }],
      checks: buildChecks({ rawHash: 'valid', manifest: 'VERIFIED', signature: 42 }, false),
    }),
    base('EV-SYN-B00001', 1, { tenantId: 'TEN-SYN-BRAVO', title: 'Bravo tenant evidence (cross-scope canary)', incidentIds: ['INC-SYN-B001'] }),
  ];
}

function buildVault(): EvidenceVM[] {
  const cur = curated();
  const curatedKeys = new Set(cur.map((e) => `${e.id}@${e.version}`));
  const fromA = fromAssets().filter((e) => !curatedKeys.has(`${e.id}@${e.version}`));
  // A01 asset AST-SYN-0042 lists EV-SYN-000420 v2 as an original capture: keep it and flag the conflict.
  for (const e of fromA) if (e.id === 'EV-SYN-000420') e.identityConflict = 'Version 1 of this identifier is recorded as a derived artifact (normalized events). Both records are retained; neither is silently preferred.';
  return [...cur, ...fromA];
}

export const EVIDENCE: EvidenceVM[] = buildVault();

// ------------------------------------------------------------------------------------------
// Chain of Custody (SM-07)
// ------------------------------------------------------------------------------------------
const sig = (outcome: unknown, keyRef: string | null = 'KEY-SYN-CUSTODY-01 (synthetic)'): CustodyEventVM['signature'] => ({ outcome, basis: outcome === null ? 'NOT_RUN' : 'FIXTURE_DECLARED', keyRef });
function ev(id: string, evidenceId: string, evidenceVersion: number, over: Partial<CustodyEventVM>): CustodyEventVM {
  return {
    id, evidenceId, evidenceVersion, action: 'ACQUIRED', state: 'RECORDED', actor: { principalId: 'SVC-SYN-COLLECTOR-01', actorProfile: 'ACT-COLLECTOR' }, at: iso(10),
    predecessorId: null, checkpointRef: null, approval: null, requestedBy: null, transfer: null, reason: 'Synthetic fixture action', signature: sig('VALID'), verification: 'VALID', disputeRef: null, correctsId: null, ...over,
  };
}

function curatedCustody(): CustodyTimelineVM[] {
  return [
    {
      evidenceId: 'EV-SYN-000310', evidenceVersion: 3, evidenceTitle: 'Endpoint log export · app-031 (authorized re-acquisition)', complete: true,
      events: [
        ev('CUS-SYN-0310-3-01', 'EV-SYN-000310', 3, { action: 'ACQUIRED', at: iso(9.5), actor: { principalId: 'PRN-SYN-FORENSIC-1', actorProfile: 'ACT-FORENSIC' }, reason: 'Authorized re-acquisition after re-read mismatch on version 2', checkpointRef: 'CKPT-SYN-E7-4502' }),
        ev('CUS-SYN-0310-3-02', 'EV-SYN-000310', 3, { action: 'SEALED', at: iso(9.3), predecessorId: 'CUS-SYN-0310-3-01', actor: { principalId: 'SVC-SYN-WORKER-1', actorProfile: 'ACT-WORKER' }, reason: 'Manifest sealed (SM-01 DURABLE → SEALED)' }),
        ev('CUS-SYN-0310-3-03', 'EV-SYN-000310', 3, { action: 'ACCESS_FOR_ANALYSIS', at: iso(6), predecessorId: 'CUS-SYN-0310-3-02', actor: { principalId: 'PRN-SYN-INCIDENT-1', actorProfile: 'ACT-INCIDENT' }, reason: 'Read for INC-SYN-0007 triage (purpose recorded)' }),
        ev('CUS-SYN-0310-3-04', 'EV-SYN-000310', 3, {
          action: 'TRANSFER_RELEASE', at: iso(2), predecessorId: 'CUS-SYN-0310-3-03', actor: { principalId: 'PRN-SYN-CUSTODIAN-1', actorProfile: 'ACT-CUSTODIAN' }, requestedBy: 'PRN-SYN-INCIDENT-1',
          approval: { approverId: 'PRN-SYN-CUSTODIAN-1', at: iso(2.5) }, reason: 'Scoped package release to independent verifier',
          transfer: { from: 'TEN-SYN-ALPHA vault', to: 'syn.verifier.external', recipientType: 'EXTERNAL_VERIFIER', receipt: 'UNKNOWN', receiptRef: null },
        }),
      ],
    },
    {
      evidenceId: 'EV-SYN-000310', evidenceVersion: 2, evidenceTitle: 'Endpoint log export · app-031 (original capture)', complete: true,
      events: [
        ev('CUS-SYN-0310-2-01', 'EV-SYN-000310', 2, { action: 'ACQUIRED', at: iso(11.8), reason: 'Collector capture (edge-01, epoch E7)', checkpointRef: 'CKPT-SYN-E7-4431' }),
        ev('CUS-SYN-0310-2-02', 'EV-SYN-000310', 2, { action: 'SEALED', at: iso(11.6), predecessorId: 'CUS-SYN-0310-2-01', actor: { principalId: 'SVC-SYN-WORKER-1', actorProfile: 'ACT-WORKER' }, signature: sig('INVALID'), verification: 'INVALID', reason: 'Seal record — custody signature does not verify against the recorded envelope' }),
        ev('CUS-SYN-0310-2-03', 'EV-SYN-000310', 2, { action: 'HOLD_APPLIED', at: iso(1), predecessorId: 'CUS-SYN-0310-2-02', actor: { principalId: 'PRN-SYN-CUSTODIAN-1', actorProfile: 'ACT-CUSTODIAN' }, reason: 'Quarantined version preserved under HOLD-SYN-0007' }),
      ],
    },
    {
      evidenceId: 'EV-SYN-000420', evidenceVersion: 1, evidenceTitle: 'Normalized events derived from app-031 export', complete: true,
      events: [
        ev('CUS-SYN-0420-1-01', 'EV-SYN-000420', 1, { action: 'ACQUIRED', at: iso(8.6), actor: { principalId: 'SVC-SYN-WORKER-1', actorProfile: 'ACT-WORKER' }, reason: 'Derived artifact created by normalize-events v2' }),
        ev('CUS-SYN-0420-1-03', 'EV-SYN-000420', 1, { action: 'ACCESS_FOR_ANALYSIS', at: iso(5), predecessorId: 'CUS-SYN-0420-1-02', actor: { principalId: 'PRN-SYN-ANALYST-1', actorProfile: 'ACT-ANALYST' }, reason: 'Analyst read; predecessor CUS-SYN-0420-1-02 is not in the recorded timeline' }),
      ],
    },
    {
      evidenceId: 'EV-SYN-000901', evidenceVersion: 1, evidenceTitle: 'Email capture with untrusted markup in subject (synthetic)', complete: true,
      events: [
        ev('CUS-SYN-0901-1-01', 'EV-SYN-000901', 1, { action: 'ACQUIRED', at: iso(32), actor: { principalId: 'PRN-SYN-FORENSIC-1', actorProfile: 'ACT-FORENSIC' }, reason: 'Mailbox capture <b>untrusted</b> reason text' }),
        ev('CUS-SYN-0901-1-02', 'EV-SYN-000901', 1, {
          action: 'TRANSFER_RELEASE', at: iso(28), predecessorId: 'CUS-SYN-0901-1-01', actor: { principalId: 'PRN-SYN-CUSTODIAN-1', actorProfile: 'ACT-CUSTODIAN' }, requestedBy: 'PRN-SYN-INCIDENT-1', approval: { approverId: 'PRN-SYN-CUSTODIAN-1', at: iso(28.2) },
          transfer: { from: 'TEN-SYN-ALPHA vault', to: 'Internal custodian B', recipientType: 'INTERNAL_CUSTODIAN', receipt: 'OBSERVED', receiptRef: 'RCPT-SYN-0901-A' }, reason: 'Transfer to internal custodian B',
        }),
        ev('CUS-SYN-0901-1-03', 'EV-SYN-000901', 1, {
          action: 'TRANSFER_RELEASE', at: iso(27.5), predecessorId: 'CUS-SYN-0901-1-01', state: 'DISPUTED', actor: { principalId: 'PRN-SYN-FORENSIC-1', actorProfile: 'ACT-FORENSIC' }, disputeRef: 'DSP-SYN-0901',
          transfer: { from: 'TEN-SYN-ALPHA vault', to: 'Partner tenant (synthetic)', recipientType: 'PARTNER_TENANT', receipt: 'NOT_OBSERVED', receiptRef: null }, reason: 'Competing release claim on the same predecessor',
        }),
      ],
    },
    {
      evidenceId: 'EV-SYN-000903', evidenceVersion: 1, evidenceTitle: 'Derived artifact whose input is not in scope', complete: true,
      events: [
        ev('CUS-SYN-0903-1-01', 'EV-SYN-000903', 1, { action: 'ACQUIRED', at: iso(15), actor: { principalId: 'SVC-SYN-WORKER-1', actorProfile: 'ACT-WORKER' } }),
        ev('CUS-SYN-0903-1-02', 'EV-SYN-000903', 1, { action: 'ACCESS_FOR_ANALYSIS', at: iso(16), predecessorId: 'CUS-SYN-0903-1-01', actor: { principalId: 'PRN-SYN-ANALYST-2', actorProfile: 'ACT-ANALYST' }, reason: 'Recorded time precedes its predecessor (clock disagreement)' }),
      ],
    },
    {
      evidenceId: 'EV-SYN-000904', evidenceVersion: 1, evidenceTitle: 'Packet capture with invalid manifest signature', complete: true,
      events: [
        ev('CUS-SYN-0904-1-01', 'EV-SYN-000904', 1, { action: 'ACQUIRED', at: iso(40), signature: sig('MISSING', null), verification: 'MISSING', reason: 'No custody signature was recorded for this action' }),
        ev('CUS-SYN-0904-1-02', 'EV-SYN-000904', 1, { action: 'ACCESS_FOR_ANALYSIS', at: iso(38), predecessorId: 'CUS-SYN-0904-1-01', actor: { principalId: 'PRN-SYN-FORENSIC-1', actorProfile: 'ACT-FORENSIC' }, signature: sig('UNTRUSTED'), verification: 'UNTRUSTED', reason: 'Signed with a key whose authority is not established' }),
      ],
    },
    {
      evidenceId: 'EV-SYN-000905', evidenceVersion: 1, evidenceTitle: 'Memory image — vault read unavailable', complete: false,
      events: [ev('CUS-SYN-0905-1-01', 'EV-SYN-000905', 1, { action: 'ACQUIRED', at: iso(50), actor: { principalId: 'PRN-SYN-FORENSIC-1', actorProfile: 'ACT-FORENSIC' } })],
    },
    {
      evidenceId: 'EV-SYN-000906', evidenceVersion: 1, evidenceTitle: 'Disk image under legal hold with pending transfer', complete: true,
      events: [
        ev('CUS-SYN-0906-1-01', 'EV-SYN-000906', 1, { action: 'ACQUIRED', at: iso(70), actor: { principalId: 'PRN-SYN-FORENSIC-1', actorProfile: 'ACT-FORENSIC' } }),
        ev('CUS-SYN-0906-1-02', 'EV-SYN-000906', 1, { action: 'HOLD_APPLIED', at: iso(60), predecessorId: 'CUS-SYN-0906-1-01', actor: { principalId: 'PRN-SYN-CUSTODIAN-1', actorProfile: 'ACT-CUSTODIAN' }, reason: 'Litigation hold HOLD-SYN-0011' }),
        ev('CUS-SYN-0906-1-03', 'EV-SYN-000906', 1, {
          action: 'TRANSFER_RELEASE', state: 'PROPOSED', at: iso(4), predecessorId: 'CUS-SYN-0906-1-02', actor: { principalId: 'PRN-SYN-CUSTODIAN-1', actorProfile: 'ACT-CUSTODIAN' }, requestedBy: 'PRN-SYN-CUSTODIAN-1',
          transfer: { from: 'TEN-SYN-ALPHA vault', to: 'Law enforcement liaison (synthetic)', recipientType: 'LAW_ENFORCEMENT', receipt: 'NOT_OBSERVED', receiptRef: null }, signature: sig(null, null), verification: null,
          reason: 'Proposed transfer awaiting a separate approver (SM-07 PROPOSED)',
        }),
      ],
    },
    { evidenceId: 'EV-SYN-B00001', evidenceVersion: 1, evidenceTitle: 'Bravo tenant evidence (cross-scope canary)', complete: true, events: [ev('CUS-SYN-B001-01', 'EV-SYN-B00001', 1, { at: iso(5) })] },
  ];
}

function generatedCustody(): CustodyTimelineVM[] {
  const rnd = mulberry32(0xc0d);
  const curatedIds = new Set(curatedCustody().map((t) => `${t.evidenceId}@${t.evidenceVersion}`));
  return EVIDENCE.filter((e) => !curatedIds.has(`${e.id}@${e.version}`) && e.ingestedAt && e.tenantId === 'TEN-SYN-ALPHA')
    .slice(0, 80)
    .map((e) => {
      const t0 = (Date.parse(FIXTURE_NOW) - Date.parse(e.ingestedAt!)) / 3600_000;
      const coll = e.collector?.id ?? 'PRN-SYN-FORENSIC-1';
      const events = [
        ev(`CUS-SYN-${e.id.slice(7)}-${e.version}-01`, e.id, e.version, { action: 'ACQUIRED', at: iso(t0 + 0.2), actor: { principalId: coll, actorProfile: coll.startsWith('SVC') ? 'ACT-COLLECTOR' : 'ACT-FORENSIC' } }),
        ev(`CUS-SYN-${e.id.slice(7)}-${e.version}-02`, e.id, e.version, { action: 'SEALED', at: iso(t0), predecessorId: `CUS-SYN-${e.id.slice(7)}-${e.version}-01`, actor: { principalId: 'SVC-SYN-WORKER-1', actorProfile: 'ACT-WORKER' } }),
      ];
      if (rnd() < 0.4) events.push(ev(`CUS-SYN-${e.id.slice(7)}-${e.version}-03`, e.id, e.version, { action: 'ACCESS_FOR_ANALYSIS', at: iso(Math.max(0.5, t0 - 2)), predecessorId: events[1]!.id, actor: { principalId: pick(rnd, ['PRN-SYN-ANALYST-1', 'PRN-SYN-INCIDENT-1']), actorProfile: 'ACT-ANALYST' } }));
      return { evidenceId: e.id, evidenceVersion: e.version, evidenceTitle: e.title, complete: true, events };
    });
}

export const CUSTODY: CustodyTimelineVM[] = [...curatedCustody(), ...generatedCustody()];

// ------------------------------------------------------------------------------------------
// Missing evidence (SM-06, Engine H vocabulary) — mechanism A (sequence) only; no heartbeats
// ------------------------------------------------------------------------------------------
const GAP_LIMITS = [
  'A gap is an unobserved expected sequence index under an authenticated epoch; it does not prove deletion or intent.',
  'Events an uninstrumented source never generated cannot be counted.',
  'Grace-window policy is an open product decision (PD-08); values here are fixture inputs.',
];
const gapScope = { tenantId: 'TEN-SYN-ALPHA', source: 'SRC-SYN-EDGE-02', stream: 'edge-02/auth', epoch: 'E3' };
export const GAPS: GapVM[] = [
  { id: 'GAP-SYN-0012', scope: gapScope, interval: { fromSeq: 1182, toSeq: 1190 }, state: 'CONFIRMED_OBSERVABLE', mechanism: 'A_SEQUENCE', tSeen: iso(6), basis: 'Index 1191 received under authenticated epoch E3; grace window passed; clock and collector health substantiated by fixture.', history: [{ from: null, to: 'PENDING', at: iso(6), reason: 'Opened by arrival of 1191' }, { from: 'PENDING', to: 'CONFIRMED_OBSERVABLE', at: iso(4), reason: 'Grace passed (fixture policy)' }], limitations: GAP_LIMITS, relatedEvidence: ['EV-SYN-000511'] },
  { id: 'GAP-SYN-0102', scope: gapScope, interval: { fromSeq: 1240, toSeq: 1244 }, state: 'PENDING', mechanism: 'A_SEQUENCE', tSeen: iso(0.4), basis: 'Index 1245 received; within grace window.', history: [{ from: null, to: 'PENDING', at: iso(0.4), reason: 'Opened by arrival of 1245' }], limitations: GAP_LIMITS, relatedEvidence: [] },
  { id: 'GAP-SYN-0103', scope: gapScope, interval: { fromSeq: 1201, toSeq: 1203 }, state: 'DELAYED_RESOLVED', mechanism: 'A_SEQUENCE', tSeen: iso(5), basis: 'Matching late records 1201–1203 arrived in the same scope.', history: [{ from: null, to: 'PENDING', at: iso(5), reason: 'Opened' }, { from: 'PENDING', to: 'DELAYED_RESOLVED', at: iso(4.6), reason: 'Qualified late arrival (receipt RCPT-SYN-1203)' }], limitations: GAP_LIMITS, relatedEvidence: [] },
  { id: 'GAP-SYN-0104', scope: { ...gapScope, epoch: 'E4?' }, interval: { fromSeq: 1, toSeq: 12 }, state: 'UNKNOWN', mechanism: 'A_SEQUENCE', tSeen: iso(2), basis: 'Sequence restarted without authenticated restart evidence; epoch unknown.', history: [{ from: null, to: 'PENDING', at: iso(2.2), reason: 'Opened' }, { from: 'PENDING', to: 'UNKNOWN', at: iso(2), reason: 'Unauthenticated epoch change (UNKNOWN_EPOCH)' }], limitations: GAP_LIMITS, relatedEvidence: [] },
  { id: 'GAP-SYN-0105', scope: gapScope, interval: { fromSeq: 1150, toSeq: 1151 }, state: 'REOPENED', mechanism: 'A_SEQUENCE', tSeen: iso(30), basis: 'Confirmed gap later received index 1150; earlier confirmation was premature and is preserved.', history: [{ from: null, to: 'PENDING', at: iso(30), reason: 'Opened' }, { from: 'PENDING', to: 'CONFIRMED_OBSERVABLE', at: iso(28), reason: 'Grace passed' }, { from: 'CONFIRMED_OBSERVABLE', to: 'REOPENED', at: iso(7), reason: 'Late arrival of 1150 (premature-confirmation metric)' }], limitations: GAP_LIMITS, relatedEvidence: [] },
  { id: 'GAP-SYN-0106', scope: { ...gapScope, stream: 'edge-02/legacy' }, interval: { fromSeq: 300, toSeq: 420 }, state: 'CLOSED_SCOPE', mechanism: 'A_SEQUENCE', tSeen: iso(200), basis: 'Legacy stream decommissioned; scope closed by authorized actor with reason.', history: [{ from: null, to: 'PENDING', at: iso(200), reason: 'Opened' }, { from: 'PENDING', to: 'UNKNOWN', at: iso(190), reason: 'Collector health unavailable' }, { from: 'UNKNOWN', to: 'CLOSED_SCOPE', at: iso(150), reason: 'Unobservable scope closed by PRN-SYN-CUSTODIAN-1' }], limitations: GAP_LIMITS, relatedEvidence: [] },
];

// ------------------------------------------------------------------------------------------
// Incidents (SM-09, SM-08)
// ------------------------------------------------------------------------------------------
function inc(id: string, over: Partial<IncidentVM>): IncidentVM {
  return {
    id, title: id, tenantId: 'TEN-SYN-ALPHA', state: 'OPEN', severity: 'MEDIUM', risk: 'MEDIUM', rule: 'RULE-SYN-GENERIC', owner: 'syn.analyst.01', assignees: [], openedAt: iso(48), updatedAt: iso(4),
    caseVersion: 1, submittedBy: null, alerts: [], assetIds: [], evidence: [], findings: [], cti: [], gaps: [], externalCommitments: [], timeline: [],
    review: { required: false, reason: 'No review requirement in fixture.', reviewerProfile: 'ACT-SOC-MANAGER' }, uncertainty: { level: null, basis: 'Not assessed' }, provenanceProjectionId: null, staleVersion: false, ...over,
  };
}
const unavailableCommitments: IncidentVM['externalCommitments'] = [
  { target: 'Registry TAR for linked evidence', state: 'UNAVAILABLE', note: 'No genuine Registry integration; nothing is inferred.' },
  { target: 'BCBCTI sharing of related indicators', state: 'PENDING_INTEGRATION', note: 'Genuine BCBCTI integration required; no exchange occurred.' },
];

export const INCIDENTS: IncidentVM[] = [
  inc('INC-SYN-0007', {
    title: 'Synthetic: digest mismatch on captured endpoint log', state: 'TRIAGE', severity: 'HIGH', risk: 'HIGH', rule: 'RULE-SYN-INTEGRITY-REREAD', owner: 'syn.incident.01', assignees: ['syn.incident.01', 'syn.forensic.01'],
    openedAt: iso(11), updatedAt: iso(1), caseVersion: 3,
    alerts: [{ id: 'ALR-SYN-7001', state: 'ESCALATED', rule: 'RULE-SYN-INTEGRITY-REREAD', at: iso(11) }, { id: 'ALR-SYN-7002', state: 'TRIAGED', rule: 'RULE-SYN-AUTH-BURST', at: iso(12) }],
    assetIds: ['AST-SYN-0031', 'AST-SYN-0042'],
    evidence: [{ id: 'EV-SYN-000310', version: 2, role: 'Original capture (quarantined)' }, { id: 'EV-SYN-000310', version: 3, role: 'Authorized re-acquisition' }, { id: 'EV-SYN-000420', version: 1, role: 'Derived normalized events' }],
    findings: [
      { id: 'FND-SYN-7001', statement: 'Raw-byte digest of EV-SYN-000310 v2 does not match its intake digest on re-read.', evidenceRefs: [{ id: 'EV-SYN-000310', version: 2 }], support: 'EVIDENCE_SUPPORTED', assertedBy: 'PRN-SYN-FORENSIC-1', reviewState: 'SUBMITTED', model: null },
      { id: 'FND-SYN-7002', statement: 'Authentication burst from 192.0.2.44 is anomalous (model-assisted).', evidenceRefs: [{ id: 'EV-SYN-000420', version: 1 }], support: 'DECLARED', assertedBy: 'SVC-SYN-ML-1', reviewState: 'DRAFT', model: { label: 'ML anomaly classifier (synthetic)', confidence: 0.97 } },
    ],
    cti: [{ id: 'IND-SYN-0042', kind: 'Indicator (STIX-like, synthetic)', label: 'ipv4 192.0.2.44', version: 3, sharing: 'Not shared — BCBCTI integration pending' }],
    gaps: [GAPS[0]!],
    externalCommitments: unavailableCommitments,
    timeline: [
      { at: iso(12), kind: 'ALERT', text: 'ALR-SYN-7002 triaged (auth burst)', actor: 'syn.analyst.01' },
      { at: iso(11), kind: 'OPEN', text: 'Case opened from ALR-SYN-7001', actor: 'syn.incident.01' },
      { at: iso(9.5), kind: 'EVIDENCE', text: 'EV-SYN-000310 v3 re-acquired', actor: 'syn.forensic.01' },
      { at: iso(1), kind: 'CHECK', text: 'Re-read of v2: raw digest INVALID (fixture)', actor: 'SVC-SYN-WORKER-1' },
    ],
    review: { required: true, reason: 'Deterministic integrity failure on linked evidence; findings require review before closure.', reviewerProfile: 'ACT-SOC-MANAGER' },
    uncertainty: { level: 'HIGH', basis: 'Competing derivation claims and a confirmed sequence gap on a related stream' },
    provenanceProjectionId: 'incident:INC-SYN-0007',
  }),
  inc('INC-SYN-0006', {
    title: 'Synthetic: collector sequence gap on edge-02', state: 'OPEN', severity: 'MEDIUM', risk: 'MEDIUM', rule: 'RULE-SYN-SEQ-GAP', owner: 'syn.analyst.01', openedAt: iso(6), updatedAt: iso(4),
    alerts: [{ id: 'ALR-SYN-6001', state: 'OPEN', rule: 'RULE-SYN-SEQ-GAP', at: iso(6) }], assetIds: ['AST-SYN-0017'], evidence: [{ id: 'EV-SYN-000511', version: 1, role: 'Collector receipt' }],
    gaps: GAPS, externalCommitments: unavailableCommitments,
    timeline: [{ at: iso(6), kind: 'OPEN', text: 'Opened from sequence gap observation', actor: 'syn.analyst.01' }],
    uncertainty: { level: 'MODERATE', basis: 'One confirmed gap; other intervals pending, unknown or reopened' },
  }),
  inc('INC-SYN-0005', {
    title: 'Synthetic: suspicious authentication burst (exercise)', state: 'INVESTIGATING', severity: 'MEDIUM', risk: 'LOW', rule: 'RULE-SYN-AUTH-BURST', owner: 'syn.analyst.02', assignees: ['syn.analyst.02', 'syn.incident.01'], openedAt: iso(40), updatedAt: iso(18), caseVersion: 2,
    evidence: [{ id: 'EV-SYN-000901', version: 1, role: 'Email capture' }, { id: 'EV-SYN-000902', version: 1, role: 'IOC extraction' }],
    findings: [{ id: 'FND-SYN-5001', statement: 'Phishing lure contains <b>markup</b> that must render as text.', evidenceRefs: [{ id: 'EV-SYN-000901', version: 1 }], support: 'EVIDENCE_SUPPORTED', assertedBy: 'PRN-SYN-ANALYST-2', reviewState: 'DRAFT', model: null }],
    timeline: [{ at: iso(40), kind: 'OPEN', text: 'Opened', actor: 'syn.analyst.02' }, { at: iso(18), kind: 'NOTE', text: 'Investigation note <img src=x onerror="window.__xss=1">', actor: 'syn.analyst.02' }],
    provenanceProjectionId: 'case:multiple-paths',
  }),
  inc('INC-SYN-0004', { title: 'Synthetic: policy drift drill', state: 'CLOSED', severity: 'LOW', risk: 'LOW', rule: 'RULE-SYN-POLICY-DRIFT', owner: 'syn.socmanager.01', openedAt: iso(160), updatedAt: iso(70), caseVersion: 4, submittedBy: 'PRN-SYN-INCIDENT-1', review: { required: false, reason: 'Closed after review (case version 4).', reviewerProfile: 'ACT-SOC-MANAGER' }, timeline: [{ at: iso(70), kind: 'CLOSE', text: 'Closed after review', actor: 'syn.socmanager.01' }] }),
  inc('INC-SYN-0008', {
    title: 'Synthetic: disk image transfer for legal review', state: 'REVIEW', severity: 'HIGH', risk: 'MEDIUM', rule: 'RULE-SYN-LEGAL-HOLD', owner: 'syn.incident.01', submittedBy: 'PRN-SYN-INCIDENT-1', openedAt: iso(90), updatedAt: iso(3), caseVersion: 5,
    evidence: [{ id: 'EV-SYN-000906', version: 1, role: 'Disk image under hold' }],
    findings: [{ id: 'FND-SYN-8001', statement: 'Disk image preserved under litigation hold; transfer proposed.', evidenceRefs: [{ id: 'EV-SYN-000906', version: 1 }], support: 'EVIDENCE_SUPPORTED', assertedBy: 'PRN-SYN-INCIDENT-1', reviewState: 'SUBMITTED', model: null }],
    review: { required: true, reason: 'Submitted for review by syn.incident.01; a different reviewer must decide.', reviewerProfile: 'ACT-SOC-MANAGER' },
  }),
  inc('INC-SYN-0009', {
    title: 'Synthetic: self-submitted review (separation-of-duties canary)', state: 'REVIEW', severity: 'LOW', risk: 'LOW', rule: 'RULE-SYN-GENERIC', owner: 'syn.socmanager.01', submittedBy: 'PRN-SYN-SOCMGR-1', openedAt: iso(30), updatedAt: iso(2),
    review: { required: true, reason: 'Submitted by syn.socmanager.01; that principal cannot also approve.', reviewerProfile: 'ACT-SOC-MANAGER' },
  }),
  inc('INC-SYN-0010', { title: 'Synthetic: awaiting custodian approval', state: 'HOLD', severity: 'MEDIUM', risk: 'MEDIUM', rule: 'RULE-SYN-GENERIC', owner: 'syn.incident.01', openedAt: iso(80), updatedAt: iso(10), review: { required: true, reason: 'Held for missing approval (SM-09 HOLD).', reviewerProfile: 'ACT-SOC-MANAGER' } }),
  inc('INC-SYN-0011', { title: 'Synthetic: reopened after new evidence', state: 'REOPENED', severity: 'HIGH', risk: 'HIGH', rule: 'RULE-SYN-AUTH-BURST', owner: 'syn.incident.01', openedAt: iso(300), updatedAt: iso(5), caseVersion: 6, staleVersion: true, timeline: [{ at: iso(120), kind: 'CLOSE', text: 'Closed (case version 5) — preserved in history', actor: 'syn.socmanager.01' }, { at: iso(5), kind: 'REOPEN', text: 'Reopened: new qualifying evidence', actor: 'syn.incident.01' }] }),
  inc('INC-SYN-0012', { title: '<img src=x onerror="window.__xss=1">Synthetic untrusted title canary', state: 'investigating', severity: 'severe', risk: 'nope', rule: 'RULE-SYN-GENERIC', owner: 'syn.analyst.01' }),
  inc('INC-SYN-B001', { title: 'Synthetic Bravo incident (cross-scope canary)', tenantId: 'TEN-SYN-BRAVO', owner: 'syn.analyst.bravo' }),
];

// ------------------------------------------------------------------------------------------
// Provenance projections (Engine G vocabulary; edge endpoint types per OD-G-1)
// ------------------------------------------------------------------------------------------
type NodeSpec = Partial<GraphNodeVM> & { id: string; type: string };
const N = (s: NodeSpec): GraphNodeVM => ({ label: s.id, tenantId: 'TEN-SYN-ALPHA', version: null, availability: 'AVAILABLE', integrity: null, digest: null, ref: null, ...s });
let edgeSeq = 0;
const E = (source: string, type: string, target: string, over: Partial<GraphEdgeVM> = {}): GraphEdgeVM => ({
  id: over.id ?? `EDG-SYN-${String(++edgeSeq).padStart(5, '0')}`, type, source, target, support: 'EVIDENCE_SUPPORTED', assertedBy: 'SVC-SYN-WORKER-1',
  interval: { from: null, to: null }, receivedAt: iso(9), evidenceRef: null, disputed: false, conflictId: null, ...over,
});
const evRef = (id: string) => ({ section: 'evidence-vault' as const, id });

function incident7(): GraphProjectionVM {
  edgeSeq = 0;
  const nodes: GraphNodeVM[] = [
    N({ id: 'INC-SYN-0007', type: 'INCIDENT', label: 'INC-SYN-0007 digest mismatch', ref: { section: 'incident-management', id: 'INC-SYN-0007' } }),
    N({ id: 'EV-SYN-000310@2', type: 'EVIDENCE', label: 'EV-SYN-000310 v2 (quarantined)', version: 2, integrity: 'INVALID', digest: RECORDED_ORIGINAL_DIGESTS['EV-SYN-000310@2'], ref: evRef('EV-SYN-000310@2') }),
    N({ id: 'EV-SYN-000310@3', type: 'EVIDENCE', label: 'EV-SYN-000310 v3 (re-acquired)', version: 3, integrity: 'VALID', digest: RECORDED_ORIGINAL_DIGESTS['EV-SYN-000310@3'], ref: evRef('EV-SYN-000310@3') }),
    N({ id: 'EV-SYN-000420@1', type: 'DERIVED', label: 'EV-SYN-000420 v1 normalized', version: 1, integrity: 'VALID', digest: 'syn-3a7f1c9e5b2d8a4f0c6e2b9d7a1f5c3e8b0d4a6f', ref: evRef('EV-SYN-000420@1') }),
    N({ id: 'ACT-SYN-ACQ-0310-2', type: 'ACTIVITY', label: 'Acquisition (collector, E7)' }),
    N({ id: 'ACT-SYN-ACQ-0310-3', type: 'ACTIVITY', label: 'Re-acquisition (forensic)' }),
    N({ id: 'ACT-SYN-NORM-0420', type: 'ACTIVITY', label: 'normalize-events v2' }),
    N({ id: 'SVC-SYN-COLLECTOR-01', type: 'AGENT', label: 'svc.collector.edge-01' }),
    N({ id: 'PRN-SYN-FORENSIC-1', type: 'AGENT', label: 'syn.forensic.01' }),
    N({ id: 'SVC-SYN-WORKER-1', type: 'AGENT', label: 'svc.worker (synthetic)' }),
    N({ id: 'AST-SYN-0031', type: 'ASSET', label: 'app-031', ref: { section: 'assets', id: 'AST-SYN-0031' } }),
    N({ id: 'SRC-SYN-0031', type: 'SOURCE', label: 'app-031 endpoint-agent' }),
    N({ id: 'EVT-SYN-7001', type: 'EVENT', label: 'Integrity re-read failure event' }),
    N({ id: 'VR-SYN-0310-2-02', type: 'VERIFICATION_RESULT', label: 'Run VR-SYN-0310-2-02: raw digest INVALID', integrity: 'INVALID' }),
    N({ id: 'EXT-SYN-TAR-0310', type: 'EXTERNAL_COMMITMENT', label: 'Registry commitment (placeholder)', availability: 'UNAVAILABLE' }),
    N({ id: 'CUS-SYN-0310-3-01', type: 'CUSTODY_ACTION', label: 'Acquired (v3)', ref: { section: 'chain-of-custody', id: 'EV-SYN-000310@3' } }),
    N({ id: 'CUS-SYN-0310-3-02', type: 'CUSTODY_ACTION', label: 'Sealed (v3)', ref: { section: 'chain-of-custody', id: 'EV-SYN-000310@3' } }),
    N({ id: 'CUS-SYN-0310-3-03', type: 'CUSTODY_ACTION', label: 'Access for analysis', ref: { section: 'chain-of-custody', id: 'EV-SYN-000310@3' } }),
    N({ id: 'CUS-SYN-0310-3-04', type: 'CUSTODY_ACTION', label: 'Release to verifier (receipt unknown)', ref: { section: 'chain-of-custody', id: 'EV-SYN-000310@3' } }),
  ];
  const conflicts: GraphConflictVM[] = [{ id: 'CNF-SYN-0420', kind: 'LINEAGE_DIGEST_MISMATCH', subjects: ['EDG-SYN-00002', 'EDG-SYN-00001'], detail: 'A second assertion claims EV-SYN-000420 v1 was derived from v2; its recorded input digest does not match v2. Both claims are preserved.' }];
  const edges: GraphEdgeVM[] = [
    E('EV-SYN-000420@1', 'derived_from', 'EV-SYN-000310@3', { assertedBy: 'SVC-SYN-WORKER-1', evidenceRef: 'EV-SYN-000420@1' }),
    E('EV-SYN-000420@1', 'derived_from', 'EV-SYN-000310@2', { assertedBy: 'SVC-SYN-ML-1', support: 'CONFLICTED', disputed: true, conflictId: 'CNF-SYN-0420' }),
    E('EV-SYN-000310@2', 'generated_by', 'ACT-SYN-ACQ-0310-2', { interval: { from: iso(11.9), to: iso(11.8) } }),
    E('ACT-SYN-ACQ-0310-2', 'performed_by', 'SVC-SYN-COLLECTOR-01'),
    E('EV-SYN-000310@3', 'generated_by', 'ACT-SYN-ACQ-0310-3', { interval: { from: iso(9.6), to: iso(9.5) } }),
    E('ACT-SYN-ACQ-0310-3', 'performed_by', 'PRN-SYN-FORENSIC-1', { support: 'DECLARED', assertedBy: 'PRN-SYN-FORENSIC-1' }),
    E('EV-SYN-000420@1', 'generated_by', 'ACT-SYN-NORM-0420'),
    E('ACT-SYN-NORM-0420', 'performed_by', 'SVC-SYN-WORKER-1'),
    E('INC-SYN-0007', 'reports', 'EV-SYN-000310@2', { assertedBy: 'PRN-SYN-INCIDENT-1', support: 'DECLARED' }),
    E('INC-SYN-0007', 'reports', 'EV-SYN-000310@3', { assertedBy: 'PRN-SYN-INCIDENT-1', support: 'DECLARED' }),
    E('INC-SYN-0007', 'reports', 'EV-SYN-000420@1', { assertedBy: 'PRN-SYN-INCIDENT-1', support: 'DECLARED' }),
    E('EVT-SYN-7001', 'reports', 'INC-SYN-0007'),
    E('EVT-SYN-7001', 'correlates_with', 'EV-SYN-000310@2', { support: 'DECLARED' }),
    E('EV-SYN-000310@2', 'verified_by', 'VR-SYN-0310-2-02', { support: 'EVIDENCE_SUPPORTED' }),
    E('EV-SYN-000310@3', 'anchored_to', 'EXT-SYN-TAR-0310', { support: 'EXTERNAL_PENDING' }),
    E('EV-SYN-000310@2', 'reports', 'AST-SYN-0031', { support: 'DECLARED' }),
    E('EV-SYN-000310@3', 'reports', 'AST-SYN-0031', { support: 'DECLARED' }),
    E('ACT-SYN-ACQ-0310-2', 'correlates_with', 'SRC-SYN-0031', { support: 'DECLARED' }),
    E('EV-SYN-000310@3', 'correlates_with', 'CUS-SYN-0310-3-01', { support: 'EVIDENCE_SUPPORTED' }),
    E('CUS-SYN-0310-3-02', 'custody_successor', 'CUS-SYN-0310-3-01'),
    E('CUS-SYN-0310-3-03', 'custody_successor', 'CUS-SYN-0310-3-02'),
    E('CUS-SYN-0310-3-04', 'custody_successor', 'CUS-SYN-0310-3-03'),
  ];
  return { id: 'incident:INC-SYN-0007', title: 'INC-SYN-0007 evidence provenance', description: 'Incident-scoped projection: original, re-acquired and derived evidence with activities, actors, custody, a verification result, an external commitment placeholder and a preserved conflict.', category: 'INCIDENT', tenantId: 'TEN-SYN-ALPHA', graphVersion: 'g-syn-7.3', suppliedCompleteness: 'COMPLETE', truncation: null, startNodeId: 'EV-SYN-000420@1', nodes, edges, conflicts };
}

function caseProjection(id: string, title: string, description: string, build: () => { nodes: GraphNodeVM[]; edges: GraphEdgeVM[]; conflicts?: GraphConflictVM[]; start: string; supplied?: unknown; truncation?: GraphProjectionVM['truncation'] }): GraphProjectionVM {
  edgeSeq = 0;
  const b = build();
  return { id, title, description, category: 'CASE', tenantId: 'TEN-SYN-ALPHA', graphVersion: `g-syn-${id}`, suppliedCompleteness: b.supplied ?? 'COMPLETE', truncation: b.truncation ?? null, startNodeId: b.start, nodes: b.nodes, edges: b.edges, conflicts: b.conflicts ?? [] };
}
const ev0 = (id: string, type: 'EVIDENCE' | 'DERIVED' = 'EVIDENCE', over: Partial<GraphNodeVM> = {}) => N({ id, type, label: id, version: 1, integrity: 'VALID', digest: `syn-${id}`, ...over });

function chain(prefix: string, n: number): { nodes: GraphNodeVM[]; edges: GraphEdgeVM[] } {
  const nodes = [ev0(`${prefix}-0`)];
  const edges: GraphEdgeVM[] = [];
  for (let i = 1; i < n; i++) {
    nodes.push(ev0(`${prefix}-${i}`, 'DERIVED'));
    edges.push(E(`${prefix}-${i}`, 'derived_from', `${prefix}-${i - 1}`));
  }
  return { nodes, edges };
}

export const CASE_PROJECTIONS: GraphProjectionVM[] = [
  caseProjection('case:valid-derivation', 'Valid derivation', 'Original → two derivatives, each with a recorded activity and actor.', () => ({
    start: 'D-2',
    nodes: [ev0('E-1'), ev0('D-1', 'DERIVED'), ev0('D-2', 'DERIVED'), N({ id: 'A-1', type: 'ACTIVITY', label: 'normalize' }), N({ id: 'A-2', type: 'ACTIVITY', label: 'extract-iocs' }), N({ id: 'W-1', type: 'AGENT', label: 'svc.worker' })],
    edges: [E('D-1', 'derived_from', 'E-1'), E('D-2', 'derived_from', 'D-1'), E('D-1', 'generated_by', 'A-1'), E('D-2', 'generated_by', 'A-2'), E('A-1', 'performed_by', 'W-1'), E('A-2', 'performed_by', 'W-1', { support: 'INDEPENDENTLY_VERIFIED' })],
  })),
  caseProjection('case:missing-parent', 'Missing parent reference', 'A derived artifact cites an input that is absent from the projection (EV-SYN-000903 → EV-SYN-000899).', () => ({
    start: 'EV-SYN-000903@1',
    nodes: [ev0('EV-SYN-000903@1', 'DERIVED', { ref: evRef('EV-SYN-000903@1') }), ev0('D-X', 'DERIVED')],
    edges: [E('EV-SYN-000903@1', 'derived_from', 'EV-SYN-000899@1', { support: 'MISSING_SUPPORT' }), E('D-X', 'derived_from', 'EV-SYN-000903@1')],
  })),
  caseProjection('case:identity-conflict', 'Conflicting node identities', 'The same identifier is supplied twice with different content digests. Both records are listed; the first is drawn.', () => ({
    start: 'EV-SYN-000420@1',
    nodes: [ev0('EV-SYN-000420@1', 'DERIVED', { digest: 'syn-3a7f1c9e', ref: evRef('EV-SYN-000420@1') }), ev0('EV-SYN-000420@1', 'EVIDENCE', { digest: 'syn-99bb00aa', label: 'EV-SYN-000420 (competing record)' }), ev0('EV-SYN-000310@3', 'EVIDENCE', { ref: evRef('EV-SYN-000310@3') })],
    edges: [E('EV-SYN-000420@1', 'derived_from', 'EV-SYN-000310@3')],
    conflicts: [{ id: 'CNF-SYN-ID-0420', kind: 'IDENTITY_CONFLICT', subjects: ['EV-SYN-000420@1'], detail: 'Two records claim the same immutable identity with different digests.' }],
  })),
  caseProjection('case:invalid-integrity', 'Invalid integrity upstream', 'An original with an INVALID integrity outcome feeds two derivatives and an incident.', () => ({
    start: 'E-BAD',
    nodes: [ev0('E-BAD', 'EVIDENCE', { integrity: 'INVALID' }), ev0('D-A', 'DERIVED'), ev0('D-B', 'DERIVED'), N({ id: 'INC-X', type: 'INCIDENT', label: 'Incident reporting D-B' })],
    edges: [E('D-A', 'derived_from', 'E-BAD'), E('D-B', 'derived_from', 'D-A'), E('INC-X', 'reports', 'D-B', { support: 'DECLARED' })],
  })),
  caseProjection('case:unavailable-source', 'Unavailable node in lineage', 'An intermediate revision is UNAVAILABLE; ancestry beyond it cannot be expanded.', () => ({
    start: 'D-3',
    nodes: [ev0('E-0'), ev0('D-1', 'DERIVED'), ev0('D-2', 'DERIVED', { availability: 'UNAVAILABLE', integrity: 'UNAVAILABLE' }), ev0('D-3', 'DERIVED')],
    edges: [E('D-1', 'derived_from', 'E-0'), E('D-2', 'derived_from', 'D-1'), E('D-3', 'derived_from', 'D-2')],
  })),
  caseProjection('case:multiple-paths', 'Multiple derivation paths', 'A diamond: one output derived from two intermediates that share an original (EV-SYN-000901).', () => ({
    start: 'D-OUT',
    nodes: [ev0('EV-SYN-000901@1', 'EVIDENCE', { ref: evRef('EV-SYN-000901@1') }), ev0('EV-SYN-000902@1', 'DERIVED', { ref: evRef('EV-SYN-000902@1') }), ev0('D-HDR', 'DERIVED', { label: 'Header extraction' }), ev0('D-OUT', 'DERIVED', { label: 'Merged IOC set' })],
    edges: [E('EV-SYN-000902@1', 'derived_from', 'EV-SYN-000901@1'), E('D-HDR', 'derived_from', 'EV-SYN-000901@1'), E('D-OUT', 'derived_from', 'EV-SYN-000902@1'), E('D-OUT', 'derived_from', 'D-HDR')],
  })),
  caseProjection('case:disconnected', 'Disconnected components', 'Two unrelated lineages in one projection; no path connects them.', () => {
    const a = chain('LA', 3);
    const b = chain('LB', 4);
    return { start: 'LA-2', nodes: [...a.nodes, ...b.nodes], edges: [...a.edges, ...b.edges] };
  }),
  caseProjection('case:deep-chain', 'Deep dependency chain (40)', 'A 40-step derivation chain; the default depth budget (8) yields a PARTIAL ancestry.', () => {
    const c = chain('DC', 40);
    return { start: 'DC-39', nodes: c.nodes, edges: c.edges };
  }),
  caseProjection('case:forbidden-cycle', 'Forbidden cycle (as supplied)', 'derived_from and custody_successor must be acyclic. This projection contains cycles; they are flagged, not hidden.', () => ({
    start: 'C-1',
    nodes: [ev0('C-0'), ev0('C-1', 'DERIVED'), ev0('C-2', 'DERIVED'), N({ id: 'K-1', type: 'CUSTODY_ACTION', label: 'Custody 1' }), N({ id: 'K-2', type: 'CUSTODY_ACTION', label: 'Custody 2' })],
    edges: [E('C-1', 'derived_from', 'C-0'), E('C-2', 'derived_from', 'C-1'), E('C-1', 'derived_from', 'C-2', { support: 'CONFLICTED', disputed: true }), E('K-2', 'custody_successor', 'K-1'), E('K-1', 'custody_successor', 'K-2', { support: 'CONFLICTED', disputed: true }), E('C-0', 'correlates_with', 'C-2', { support: 'DECLARED' }), E('C-2', 'correlates_with', 'C-0', { support: 'DECLARED' })],
  })),
  caseProjection('case:cross-scope', 'Cross-scope reference', 'An edge reaches a node outside the simulated tenant. It is shown only as "not visible" — identical to a missing node.', () => ({
    start: 'D-LOCAL',
    nodes: [ev0('E-LOCAL'), ev0('D-LOCAL', 'DERIVED'), N({ id: 'HIDDEN-1', type: 'EVIDENCE', label: 'Not visible in scope', notVisible: true, availability: 'WITHHELD' })],
    edges: [E('D-LOCAL', 'derived_from', 'E-LOCAL'), E('D-LOCAL', 'derived_from', 'HIDDEN-1', { support: 'UNRESOLVED' })],
  })),
  caseProjection('case:truncated', 'Truncated projection (supplier)', 'The supplier stopped expansion at a fan-out limit and labelled the projection PARTIAL.', () => {
    const nodes = [ev0('E-HUB')];
    const edges: GraphEdgeVM[] = [];
    for (let i = 0; i < 12; i++) { nodes.push(ev0(`D-${i}`, 'DERIVED')); edges.push(E(`D-${i}`, 'derived_from', 'E-HUB')); }
    return { start: 'E-HUB', nodes, edges, supplied: 'PARTIAL', truncation: { reason: 'Fan-out limit reached at E-HUB (12 of 57 dependents returned)', limit: 'fan-out 12' } };
  }),
];

/** Seeded scale projection: originals, derivatives (DAG), activities, agents and incidents. */
export function scaleProjection(n: number): GraphProjectionVM {
  const rnd = mulberry32(0x5ca1e + n);
  edgeSeq = 0;
  const nodes: GraphNodeVM[] = [];
  const edges: GraphEdgeVM[] = [];
  const evidence: string[] = [];
  const agents = Array.from({ length: Math.max(2, Math.round(n * 0.02)) }, (_, i) => `AG-${i}`);
  for (const a of agents) nodes.push(N({ id: a, type: 'AGENT', label: `agent ${a}` }));
  let i = 0;
  while (nodes.length < n) {
    const r = rnd();
    if (r < 0.2 || evidence.length < 3) {
      const id = `S${n}-E${i++}`;
      nodes.push(ev0(id, 'EVIDENCE', { integrity: rnd() < 0.05 ? 'INVALID' : 'VALID' }));
      evidence.push(id);
    } else if (r < 0.75) {
      const id = `S${n}-D${i++}`;
      nodes.push(ev0(id, 'DERIVED', { availability: rnd() < 0.02 ? 'UNAVAILABLE' : 'AVAILABLE' }));
      const parents = 1 + (rnd() < 0.25 ? 1 : 0);
      for (let p = 0; p < parents; p++) edges.push(E(id, 'derived_from', evidence[Math.floor(rnd() * evidence.length)]!));
      evidence.push(id);
    } else if (r < 0.93) {
      const id = `S${n}-A${i++}`;
      nodes.push(N({ id, type: 'ACTIVITY', label: `activity ${id}` }));
      edges.push(E(evidence[Math.floor(rnd() * evidence.length)]!, 'generated_by', id));
      edges.push(E(id, 'performed_by', agents[Math.floor(rnd() * agents.length)]!));
    } else {
      const id = `S${n}-I${i++}`;
      nodes.push(N({ id, type: 'INCIDENT', label: `incident ${id}` }));
      for (let k = 0; k < 3; k++) edges.push(E(id, 'reports', evidence[Math.floor(rnd() * evidence.length)]!, { support: 'DECLARED' }));
    }
  }
  const start = evidence[evidence.length - 1]!;
  return { id: `scale:${n}`, title: `Scale projection (${n} nodes)`, description: `Seeded synthetic projection of ${n} nodes for bounded rendering and performance measurement.`, category: 'SCALE', tenantId: 'TEN-SYN-ALPHA', graphVersion: `g-syn-scale-${n}`, suppliedCompleteness: 'COMPLETE', truncation: null, startNodeId: start, nodes, edges, conflicts: [] };
}

export const SCALE_SIZES = [25, 100, 500, 1000, 1600] as const;
export const INCIDENT_PROJECTIONS: GraphProjectionVM[] = [incident7()];

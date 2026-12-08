/**
 * SYNTHETIC FIXTURES — fixture set A01-FIX-v1.
 *
 * Every record here is invented for UI prototyping. No record describes a real organization,
 * person, asset, incident, Registry commitment or blockchain transaction. Digests are
 * deterministic placeholders prefixed `syn-` and are NOT hashes of any artifact.
 * Generation is deterministic (seeded PRNG) so tests and screenshots are reproducible.
 */
import type {
  AliasVM, AssetVM, AssessmentVM, CollectorLinkVM, CommandOverviewVM, EvidenceRefVM,
  OrganizationVM, PrincipalVM, SeriesPoint,
} from '../../../domain/viewModels';
import { ASSET_CLASSES } from '../../../domain/viewModels';

export const FIXTURE_SET = 'A01-FIX-v1';
/** Fixed reference clock so fixtures do not depend on wall time. */
export const FIXTURE_NOW = '2026-12-06T09:00:00Z';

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

function pick<T>(rnd: () => number, arr: readonly T[]): T {
  return arr[Math.floor(rnd() * arr.length)]!;
}

function synDigest(rnd: () => number): string {
  let s = 'syn-';
  for (let i = 0; i < 40; i++) s += '0123456789abcdef'[Math.floor(rnd() * 16)];
  return s;
}

function isoMinusHours(h: number): string {
  return new Date(Date.parse(FIXTURE_NOW) - h * 3600_000).toISOString().replace('.000', '');
}

// ---------------- Organizations / tenants ----------------
export const SYN_TENANTS = [
  { id: 'TEN-SYN-ALPHA', name: 'Synthetic Org Alpha' },
  { id: 'TEN-SYN-BRAVO', name: 'Synthetic Org Bravo' },
  { id: 'TEN-SYN-CHARLIE', name: 'Synthetic Org Charlie' },
  { id: 'TEN-SYN-DELTA', name: 'Synthetic Org Delta (pending provisioning)' },
] as const;

export const ORGANIZATIONS: OrganizationVM[] = [
  {
    id: 'TEN-SYN-ALPHA',
    name: 'Synthetic Org Alpha',
    status: 'ACTIVE',
    policyVersion: 'POL-SYN-ALPHA-v7',
    serviceScopes: ['Evidence capture', 'SOC observation', 'CTI preparation'],
    region: 'synthetic-eu-1',
    createdAt: '2026-03-02T10:00:00Z',
    membership: { total: 14, byRole: { 'ACT-ORG-ADMIN': 1, 'ACT-SOC-MANAGER': 2, 'ACT-ANALYST': 6, 'ACT-CUSTODIAN': 2, 'ACT-AUDITOR': 1, 'ACT-CTI': 2 }, pending: 2 },
    pendingApprovals: [
      { id: 'APR-SYN-0101', kind: 'MEMBERSHIP', subject: 'syn.analyst.07 → ACT-ANALYST', requestedBy: 'PRN-SYN-ALPHA-ADMIN', requestedAt: isoMinusHours(20), capabilityId: 'CAP-02-02' },
      { id: 'APR-SYN-0102', kind: 'POLICY', subject: 'Recipient policy POL-SYN-ALPHA-v8 draft', requestedBy: 'PRN-SYN-ALPHA-ADMIN2', requestedAt: isoMinusHours(5), capabilityId: 'CAP-03-02' },
    ],
    integrations: [
      { id: 'REGISTRY', name: 'Registry (Compellio)', status: 'UNAVAILABLE', lastObserved: null, note: 'Not connected in A01 prototype' },
      { id: 'BCBCTI', name: 'BCBCTI exchange', status: 'UNAVAILABLE', lastObserved: null, note: 'Not connected in A01 prototype' },
    ],
  },
  {
    id: 'TEN-SYN-BRAVO',
    name: 'Synthetic Org Bravo',
    status: 'ACTIVE',
    policyVersion: 'POL-SYN-BRAVO-v3',
    serviceScopes: ['Evidence capture', 'Independent verification packages'],
    region: 'synthetic-eu-2',
    createdAt: '2026-05-19T08:30:00Z',
    membership: { total: 6, byRole: { 'ACT-ORG-ADMIN': 1, 'ACT-ANALYST': 3, 'ACT-CUSTODIAN': 1, 'ACT-AUDITOR': 1 }, pending: 0 },
    pendingApprovals: [],
    integrations: [],
  },
  {
    id: 'TEN-SYN-CHARLIE',
    name: 'Synthetic Org Charlie',
    status: 'SUSPENDED',
    policyVersion: 'POL-SYN-CHARLIE-v2',
    serviceScopes: ['SOC observation'],
    region: 'synthetic-us-1',
    createdAt: '2026-07-01T12:00:00Z',
    membership: { total: 3, byRole: { 'ACT-ORG-ADMIN': 1, 'ACT-ANALYST': 2 }, pending: 0 },
    pendingApprovals: [],
    integrations: [],
  },
  {
    id: 'TEN-SYN-DELTA',
    name: 'Synthetic Org Delta (pending provisioning)',
    status: 'PENDING_APPROVAL',
    policyVersion: 'POL-SYN-DELTA-v1 (draft)',
    serviceScopes: [],
    region: 'synthetic-eu-1',
    createdAt: '2026-12-01T15:45:00Z',
    membership: null,
    pendingApprovals: [
      { id: 'APR-SYN-0201', kind: 'PROVISIONING', subject: 'Tenant activation TEN-SYN-DELTA', requestedBy: 'PRN-SYN-PLATFORM-1', requestedAt: isoMinusHours(110), capabilityId: 'CAP-02-01' },
    ],
    integrations: [],
  },
];

// ---------------- Principals ----------------
interface PrincipalSeed {
  id: string; name: string; kind: 'HUMAN' | 'SERVICE'; tenant: string; status: string; roles: string[]; rotation?: string; mfa?: boolean | null; expiresInDays?: number | null;
}
const PRINCIPAL_SEEDS: PrincipalSeed[] = [
  { id: 'PRN-SYN-ALPHA-ADMIN', name: 'syn.orgadmin.alpha', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'ACTIVE', roles: ['ACT-ORG-ADMIN'], mfa: true },
  { id: 'PRN-SYN-ALPHA-ADMIN2', name: 'syn.orgadmin2.alpha', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'ACTIVE', roles: ['ACT-ORG-ADMIN'], mfa: true },
  { id: 'PRN-SYN-PLATFORM-1', name: 'syn.platform.ops', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'ACTIVE', roles: ['ACT-PLATFORM'], mfa: true },
  { id: 'PRN-SYN-SOCMGR-1', name: 'syn.socmanager.01', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'ACTIVE', roles: ['ACT-SOC-MANAGER'], mfa: true },
  { id: 'PRN-SYN-ANALYST-1', name: 'syn.analyst.01', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'ACTIVE', roles: ['ACT-ANALYST'], mfa: true, expiresInDays: 120 },
  { id: 'PRN-SYN-ANALYST-2', name: 'syn.analyst.02', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'ACTIVE', roles: ['ACT-ANALYST', 'ACT-CTI'], mfa: true, expiresInDays: 12 },
  { id: 'PRN-SYN-ANALYST-7', name: 'syn.analyst.07', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'PENDING_APPROVAL', roles: [], mfa: null },
  { id: 'PRN-SYN-INCIDENT-1', name: 'syn.incident.01', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'ACTIVE', roles: ['ACT-INCIDENT'], mfa: true },
  { id: 'PRN-SYN-FORENSIC-1', name: 'syn.forensic.01', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'SUSPENDED', roles: ['ACT-FORENSIC'], mfa: true },
  { id: 'PRN-SYN-CUSTODIAN-1', name: 'syn.custodian.01', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'ACTIVE', roles: ['ACT-CUSTODIAN'], mfa: true },
  { id: 'PRN-SYN-AUDITOR-1', name: 'syn.auditor.01', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'ACTIVE', roles: ['ACT-AUDITOR'], mfa: true, expiresInDays: 30 },
  { id: 'PRN-SYN-STAKE-1', name: 'syn.stakeholder.01', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'REVOKED', roles: ['ACT-STAKEHOLDER'], mfa: false },
  { id: 'PRN-SYN-VERIFIER-1', name: 'syn.verifier.external', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'ACTIVE', roles: ['ACT-VERIFIER'], mfa: null, expiresInDays: 3 },
  { id: 'SVC-SYN-COLLECTOR-01', name: 'svc.collector.edge-01', kind: 'SERVICE', tenant: 'TEN-SYN-ALPHA', status: 'ACTIVE', roles: ['ACT-COLLECTOR'], rotation: 'VERIFIED' },
  { id: 'SVC-SYN-COLLECTOR-02', name: 'svc.collector.edge-02', kind: 'SERVICE', tenant: 'TEN-SYN-ALPHA', status: 'ACTIVE', roles: ['ACT-COLLECTOR'], rotation: 'STALE' },
  { id: 'SVC-SYN-WORKER-01', name: 'svc.worker.normalize', kind: 'SERVICE', tenant: 'TEN-SYN-ALPHA', status: 'ACTIVE', roles: ['ACT-WORKER'], rotation: 'PENDING' },
  { id: 'SVC-SYN-INTEG-01', name: 'svc.integration.registry-read', kind: 'SERVICE', tenant: 'TEN-SYN-ALPHA', status: 'SUSPENDED', roles: ['ACT-INTEGRATION'], rotation: 'UNAVAILABLE' },
  // Untrusted-text canary: display name contains markup that must render as inert text.
  { id: 'PRN-SYN-CANARY-1', name: '<img src=x onerror="window.__xss=1">syn.canary', kind: 'HUMAN', tenant: 'TEN-SYN-ALPHA', status: 'not-a-status', roles: ['ACT-ANALYST'], mfa: null },
  { id: 'PRN-SYN-BRAVO-ADMIN', name: 'syn.orgadmin.bravo', kind: 'HUMAN', tenant: 'TEN-SYN-BRAVO', status: 'ACTIVE', roles: ['ACT-ORG-ADMIN'], mfa: true },
  { id: 'PRN-SYN-BRAVO-ANALYST', name: 'syn.analyst.bravo', kind: 'HUMAN', tenant: 'TEN-SYN-BRAVO', status: 'ACTIVE', roles: ['ACT-ANALYST'], mfa: true },
];

export const PRINCIPALS: PrincipalVM[] = PRINCIPAL_SEEDS.map((p, i) => ({
  id: p.id,
  displayName: p.name,
  kind: p.kind,
  tenantId: p.tenant,
  status: p.status,
  issuer: p.kind === 'SERVICE' ? 'synthetic-service-issuer' : 'synthetic-idp',
  roles: p.roles.map((r) => ({
    actorProfile: r,
    tenantId: p.tenant,
    grantedAt: isoMinusHours(400 + i * 13),
    expiresAt: p.expiresInDays == null ? null : new Date(Date.parse(FIXTURE_NOW) + p.expiresInDays * 86400_000).toISOString().replace('.000', ''),
    approvalRef: `APR-SYN-${String(900 + i).padStart(4, '0')}`,
  })),
  lastSession: p.status === 'ACTIVE' ? isoMinusHours(1 + i * 3) : null,
  credentialRotation: p.kind === 'SERVICE' ? p.rotation ?? 'INDETERMINATE' : 'NOT_APPLICABLE',
  mfa: p.kind === 'SERVICE' ? null : p.mfa ?? null,
}));

// ---------------- Assets ----------------
const ASSET_NAME_STEMS = ['ws', 'srv', 'fw', 'k8s-node', 'idp', 'app'] as const;
const LIFECYCLES = ['ACTIVE', 'ACTIVE', 'ACTIVE', 'ACTIVE', 'RETIRED', 'CONFLICT', 'PENDING_APPROVAL'] as const;
const INTEGRITY = ['VERIFIED', 'VERIFIED', 'VERIFIED', 'VERIFIED', 'INVALID', 'MISSING', 'UNAVAILABLE', 'PENDING', 'INDETERMINATE'] as const;
const EVIDENCE_KINDS = ['ORIGINAL_CAPTURE', 'DERIVED_NORMALIZED', 'COLLECTOR_RECEIPT'] as const;

function buildAssets(count: number): AssetVM[] {
  const rnd = mulberry32(0xa01);
  const out: AssetVM[] = [];
  const tenants = ['TEN-SYN-ALPHA', 'TEN-SYN-ALPHA', 'TEN-SYN-ALPHA', 'TEN-SYN-BRAVO'] as const;
  for (let i = 1; i <= count; i++) {
    const clsIdx = Math.floor(rnd() * ASSET_CLASSES.length);
    const assetClass = ASSET_CLASSES[clsIdx]!;
    const stem = ASSET_NAME_STEMS[clsIdx]!;
    const id = `AST-SYN-${String(i).padStart(4, '0')}`;
    const lifecycle = pick(rnd, LIFECYCLES);
    const aliasCount = 1 + Math.floor(rnd() * 3);
    const aliases: AliasVM[] = [];
    for (let a = 0; a < aliasCount; a++) {
      const kind = pick(rnd, ['HOSTNAME', 'IP', 'CLOUD_ID'] as const);
      const value =
        kind === 'HOSTNAME' ? `${stem}-${String(i).padStart(3, '0')}.syn.invalid` :
        kind === 'IP' ? `192.0.2.${(i * 7 + a) % 254 + 1}` : // RFC 5737 documentation range
        `syn-cloud-${Math.floor(rnd() * 1e6).toString(16)}`;
      aliases.push({
        value, kind,
        effectiveFrom: isoMinusHours(2000 - a * 400 - i),
        effectiveTo: a < aliasCount - 1 && rnd() > 0.5 ? isoMinusHours(1600 - a * 400) : null,
        assertedBy: pick(rnd, ['SVC-SYN-COLLECTOR-01', 'SVC-SYN-COLLECTOR-02', 'PRN-SYN-ALPHA-ADMIN']),
        revision: a + 1,
        conflict: lifecycle === 'CONFLICT' && a === aliasCount - 1,
      });
    }
    const collectors: CollectorLinkVM[] = rnd() > 0.2
      ? [{ id: pick(rnd, ['SVC-SYN-COLLECTOR-01', 'SVC-SYN-COLLECTOR-02']), kind: pick(rnd, ['endpoint-agent', 'syslog-forwarder', 'cloud-audit-pull']), enrollmentRef: `ENR-SYN-${String(i * 3).padStart(5, '0')}`, status: pick(rnd, ['VERIFIED', 'VERIFIED', 'STALE', 'UNAVAILABLE'] as const), lastDelivery: isoMinusHours(Math.floor(rnd() * 72)) }]
      : [];
    const evCount = Math.floor(rnd() * 4);
    const evidence: EvidenceRefVM[] = Array.from({ length: evCount }, (_, e) => {
      const integrity = pick(rnd, INTEGRITY);
      return {
        id: `EV-SYN-${String(i * 10 + e).padStart(6, '0')}`,
        kind: pick(rnd, EVIDENCE_KINDS),
        version: 1 + Math.floor(rnd() * 3),
        digest: integrity === 'MISSING' ? null : synDigest(rnd),
        integrity,
        observedAt: integrity === 'UNAVAILABLE' ? null : isoMinusHours(Math.floor(rnd() * 240)),
      };
    });
    const unc = rnd();
    out.push({
      id,
      name: `${stem}-${String(i).padStart(3, '0')}`,
      assetClass,
      owningOrgId: pick(rnd, tenants),
      origin: collectors.length ? 'COLLECTOR_ENROLLMENT' : pick(rnd, ['MANUAL_REGISTRATION', 'IMPORT'] as const),
      lifecycle,
      version: 1 + Math.floor(rnd() * 5),
      criticality: pick(rnd, ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNASSESSED'] as const),
      aliases,
      collectors,
      sources: collectors.length ? [`SRC-SYN-${String(i).padStart(4, '0')}`] : [],
      evidence,
      identityUncertainty:
        lifecycle === 'CONFLICT' ? { level: 'HIGH', basis: 'Conflicting alias assertions at the same effective time' } :
        unc > 0.85 ? { level: null, basis: 'No alias resolution run recorded' } :
        unc > 0.55 ? { level: 'MODERATE', basis: 'Alias history includes an unattributed gap' } :
        { level: 'LOW', basis: 'Single continuous alias history with collector attribution' },
      updatedAt: isoMinusHours(Math.floor(rnd() * 500)),
    });
  }
  // Untrusted-text and malformed-status canaries (deterministic positions).
  const c1 = out[4]!;
  c1.owningOrgId = 'TEN-SYN-ALPHA';
  c1.name = `<script>window.__xss=1</script>${c1.name}`;
  c1.evidence = [{ id: 'EV-SYN-CANARY1', kind: 'ORIGINAL_CAPTURE', version: 1, digest: 'syn-canary', integrity: 'verified ', observedAt: null }];
  const c2 = out[9]!;
  c2.owningOrgId = 'TEN-SYN-ALPHA';
  c2.lifecycle = '"><svg onload=alert(1)>';
  c2.evidence = [{ id: 'EV-SYN-CANARY2', kind: 'ORIGINAL_CAPTURE', version: 1, digest: 'syn-canary-2', integrity: 42, observedAt: null }];
  return out;
}

export const ASSETS: AssetVM[] = buildAssets(240);

// ---------------- Command overview ----------------
const ASSESSMENTS: AssessmentVM[] = [
  {
    id: 'TA-SYN-0031', subject: 'EV-SYN-000310 (ORIGINAL_CAPTURE v2)', incidentId: 'INC-SYN-0007',
    dimensions: [
      { dimension: 'INTEGRITY_AUTHENTICITY', status: 'INVALID', reason: 'Manifest digest mismatch on re-read', assessmentVersion: 'trust-syn-v1' },
      { dimension: 'COMPLETENESS', status: 'MISSING', reason: 'Expected sequence 1182–1190 not received', assessmentVersion: 'trust-syn-v1' },
      { dimension: 'RELIABILITY_QUALITY', status: 'VERIFIED', reason: 'Collector enrolled and attributed', assessmentVersion: 'trust-syn-v1' },
    ],
    checks: [
      { id: 'c1', label: 'Original digest re-read', kind: 'DETERMINISTIC', status: 'INVALID', required: true, detail: 'mismatch' },
      { id: 'c2', label: 'Manifest signature', kind: 'DETERMINISTIC', status: 'VERIFIED', required: true },
      { id: 'c3', label: 'Registry TAR version', kind: 'EXTERNAL', status: 'UNAVAILABLE', required: true, detail: 'not connected' },
      { id: 'c4', label: 'Anomaly classifier (ML)', kind: 'MODEL_ASSISTED', status: 'VERIFIED', required: false },
    ],
    risk: 'HIGH', modelConfidence: 0.97, modelLabel: 'ML anomaly classifier (synthetic)', asOf: isoMinusHours(1),
  },
  {
    id: 'TA-SYN-0032', subject: 'EV-SYN-000420 (DERIVED_NORMALIZED v1)', incidentId: 'INC-SYN-0007',
    dimensions: [
      { dimension: 'INTEGRITY_AUTHENTICITY', status: 'VERIFIED', reason: 'Digest and signature verified locally', assessmentVersion: 'trust-syn-v1' },
      { dimension: 'COMPLETENESS', status: 'INDETERMINATE', reason: 'Source observation window not declared', assessmentVersion: 'trust-syn-v1' },
      { dimension: 'RELIABILITY_QUALITY', status: 'STALE', reason: 'Collector last delivery > 48h', assessmentVersion: 'trust-syn-v1' },
    ],
    checks: [
      { id: 'c1', label: 'Original digest re-read', kind: 'DETERMINISTIC', status: 'VERIFIED', required: true },
      { id: 'c2', label: 'Manifest signature', kind: 'DETERMINISTIC', status: 'VERIFIED', required: true },
      { id: 'c3', label: 'Registry TAR version', kind: 'EXTERNAL', status: 'UNAVAILABLE', required: true, detail: 'not connected' },
    ],
    risk: 'MEDIUM', modelConfidence: null, modelLabel: null, asOf: isoMinusHours(2),
  },
  {
    id: 'TA-SYN-0033', subject: 'EV-SYN-000511 (COLLECTOR_RECEIPT v1)', incidentId: null,
    dimensions: [
      { dimension: 'INTEGRITY_AUTHENTICITY', status: 'VERIFIED', reason: 'Local digest and receipt signature verified', assessmentVersion: 'trust-syn-v1' },
      { dimension: 'COMPLETENESS', status: 'VERIFIED', reason: 'Contiguous sequence within declared window', assessmentVersion: 'trust-syn-v1' },
      { dimension: 'RELIABILITY_QUALITY', status: 'PENDING', reason: 'Quality review queued', assessmentVersion: 'trust-syn-v1' },
    ],
    checks: [
      { id: 'c1', label: 'Original digest re-read', kind: 'DETERMINISTIC', status: 'VERIFIED', required: true },
      { id: 'c2', label: 'Receipt signature', kind: 'DETERMINISTIC', status: 'VERIFIED', required: true },
    ],
    risk: 'LOW', modelConfidence: 0.41, modelLabel: 'ML anomaly classifier (synthetic)', asOf: isoMinusHours(3),
  },
];

function series(seed: number, keys: string[], hours: number, base: number, gapAt?: number): SeriesPoint[] {
  const rnd = mulberry32(seed);
  return Array.from({ length: hours }, (_, i) => {
    const t = new Date(Date.parse(FIXTURE_NOW) - (hours - 1 - i) * 3600_000);
    const p: SeriesPoint = { t: `${String(t.getUTCHours()).padStart(2, '0')}:00` };
    for (const [k, key] of keys.entries()) {
      p[key] = gapAt !== undefined && i >= gapAt && i < gapAt + 2 ? null : Math.round(base / (k + 1) + rnd() * base * 0.6 + Math.sin(i / 3) * base * 0.2);
    }
    return p;
  });
}

export const COMMAND_OVERVIEW: CommandOverviewVM = {
  integritySummary: { VERIFIED: 1184, INVALID: 3, MISSING: 11, UNAVAILABLE: 46, PENDING: 27, INDETERMINATE: 8 },
  assessments: ASSESSMENTS,
  incidents: [
    { id: 'INC-SYN-0007', title: 'Synthetic: digest mismatch on captured endpoint log', status: 'TRIAGE', severity: 'HIGH', owner: 'syn.incident.01', evidenceState: 'INVALID', updatedAt: isoMinusHours(1) },
    { id: 'INC-SYN-0006', title: 'Synthetic: collector sequence gap on edge-02', status: 'OPEN', severity: 'MEDIUM', owner: 'syn.analyst.01', evidenceState: 'MISSING', updatedAt: isoMinusHours(4) },
    { id: 'INC-SYN-0005', title: 'Synthetic: suspicious authentication burst (exercise)', status: 'INVESTIGATING', severity: 'MEDIUM', owner: 'syn.analyst.02', evidenceState: 'PENDING', updatedAt: isoMinusHours(18) },
    { id: 'INC-SYN-0004', title: 'Synthetic: policy drift drill', status: 'CLOSED', severity: 'LOW', owner: 'syn.socmanager.01', evidenceState: 'VERIFIED', updatedAt: isoMinusHours(70) },
  ],
  missingEvidence: [
    { id: 'GAP-SYN-0012', expected: 'Sequence 1182–1190 from SVC-SYN-COLLECTOR-02', scope: 'AST-SYN-0017', status: 'MISSING', since: isoMinusHours(6) },
    { id: 'GAP-SYN-0013', expected: 'Registry TAR readback for EV-SYN-000310', scope: 'INC-SYN-0007', status: 'UNAVAILABLE', since: isoMinusHours(1) },
    { id: 'GAP-SYN-0014', expected: 'Heartbeat window 06:00–07:00', scope: 'AST-SYN-0102', status: 'MISSING', since: isoMinusHours(3) },
  ],
  external: [
    { id: 'REGISTRY', name: 'Registry (Compellio)', status: 'UNAVAILABLE', lastObserved: null, note: 'No genuine integration in the A01 prototype; nothing is inferred.' },
    { id: 'CHAIN', name: 'Chain readback', status: 'UNAVAILABLE', lastObserved: null, note: 'No chain adapter configured; no commitments are displayed.' },
    { id: 'BCBCTI', name: 'BCBCTI exchange', status: 'UNAVAILABLE', lastObserved: null, note: 'No genuine integration in the A01 prototype.' },
    { id: 'EXPLORER', name: 'Asset Explorer', status: 'UNAVAILABLE', lastObserved: null, note: 'Not connected.' },
  ],
  services: [
    { id: 'svc-ingest', name: 'Ingestion (synthetic)', status: 'VERIFIED', lastCheck: isoMinusHours(0.1) },
    { id: 'svc-vault', name: 'Evidence vault (synthetic)', status: 'VERIFIED', lastCheck: isoMinusHours(0.1) },
    { id: 'svc-trust', name: 'Trust engine (synthetic)', status: 'STALE', lastCheck: isoMinusHours(3) },
    { id: 'svc-audit', name: 'Audit store (synthetic)', status: 'PENDING', lastCheck: null },
  ],
  activity: [
    { id: 'ACTV-1', at: isoMinusHours(0.3), actor: 'syn.incident.01', action: 'Opened drill-down', target: 'TA-SYN-0031', section: 'Command' },
    { id: 'ACTV-2', at: isoMinusHours(0.9), actor: 'svc.collector.edge-02', action: 'Delivery late', target: 'AST-SYN-0017', section: 'Assets' },
    { id: 'ACTV-3', at: isoMinusHours(1.5), actor: 'syn.orgadmin.alpha', action: 'Requested membership', target: 'syn.analyst.07', section: 'Users and Roles' },
    { id: 'ACTV-4', at: isoMinusHours(4.2), actor: 'syn.analyst.01', action: 'Escalated alert', target: 'INC-SYN-0006', section: 'Incident Management' },
    { id: 'ACTV-5', at: isoMinusHours(7.8), actor: 'syn.custodian.01', action: 'Viewed evidence metadata', target: 'EV-SYN-000420', section: 'Evidence Vault' },
  ],
  evidenceActivity: series(11, ['captured'], 24, 60),
  eventTrends: series(23, ['authentication', 'network', 'endpoint'], 24, 140, 15),
};

/**
 * A04 view models (DASH-10/11/12/16). Frontend need statements for IR-38 onward, NOT contracts: the
 * IF-31 projection contract remains unresolved and no shared contract is approved here.
 */
import type { AuditCheckpoint, AuditEntryRecord, AuditSegment } from './a04/auditChain';
import type { TrustConfiguration, VerificationPolicy } from './a04/verifier';

// ---------------------------------------------------------------- DASH-10
export interface VerificationPackageMetaVM {
  id: string;
  scenario: string;
  title: string;
  fileSha256: string;
  sizeBytes: number;
  defaultPolicy: string;
  defaultTrustConfig: string;
  tenant: string;
  evidenceRef: string;
}
export interface VerificationCatalogVM {
  packages: VerificationPackageMetaVM[];
  policies: VerificationPolicy[];
  trustConfigurations: TrustConfiguration[];
  productionTrust: { configId: string; status: 'NOT_CONFIGURED'; note: string };
  packageFormat: string;
  /** Exact original fixture text, served immutably (the tamper demo edits a working copy only). */
}
export interface VerificationPackageVM {
  meta: VerificationPackageMetaVM;
  text: string;
}

// ---------------------------------------------------------------- DASH-11
export interface ReportClaimVM {
  text: string;
  /** Section and record the claim is tied to (cross-link). */
  ref: { section: string; id: string; params?: Record<string, string> } | null;
  outcome: string | null;
  basis: 'FIXTURE_DECLARED' | 'BROWSER_COMPUTED' | 'NOT_EVALUATED';
  qualification: string | null;
}
export interface ReportVM {
  id: string;
  version: number;
  title: string;
  category: string;
  canonicalType: 'product' | 'audit';
  state: string;
  tenantId: string;
  capability: 'CAP-23-02' | 'CAP-23-03';
  preparedBy: string;
  reviewedBy: string | null;
  approvedBy: string | null;
  createdAt: string;
  updatedAt: string;
  summary: string;
  claims: ReportClaimVM[];
  limitations: string[];
  sources: { kind: string; id: string }[];
  supersededBy: string | null;
  supersedes: string | null;
  withdrawnReason: string | null;
  history: { at: string; state: string; actor: string; note: string }[];
}
export interface ReportQuery {
  text: string;
  category: string;
  state: string;
  from: string;
  to: string;
  page: number;
  pageSize: number;
}

// ---------------------------------------------------------------- DASH-12
export type AuditEntryVM = AuditEntryRecord;
export interface AuditQuery {
  text: string;
  outcome: string;
  segment: string;
  actor: string;
  action: string;
  from: string;
  to: string;
  page: number;
  pageSize: number;
}
export interface AuditPageVM {
  items: AuditEntryVM[];
  total: number;
  scopeTotal: number;
  segments: AuditSegment[];
  projection: 'FULL' | 'METADATA_ONLY' | 'CUSTODY_ONLY';
  projectionNote: string;
}
export interface AuditSegmentVM {
  segment: AuditSegment;
  entries: AuditEntryVM[];
  checkpoint: AuditCheckpoint | null;
  projection: AuditPageVM['projection'];
}

// ---------------------------------------------------------------- DASH-16
export interface ServiceHealthVM {
  id: string;
  name: string;
  kind: string;
  module: string;
  configuration: 'CONFIGURED_SYNTHETIC' | 'NOT_CONFIGURED';
  reportedStatus: unknown;
  lastObservedAt: string | null;
  staleAfterSeconds: number;
  basis: 'FIXTURE_DECLARED' | 'NOT_CONFIGURED';
  detail: string;
  dependsOn: string[];
  metrics: { name: string; value: string; basis: 'FIXTURE_DECLARED' }[];
  limitations: string[];
  history: { at: string; status: string; note: string }[];
}
export interface RecoveryItemVM {
  id: string;
  kind: 'BACKUP' | 'RESTORE_VALIDATION' | 'RECONCILIATION';
  state: string;
  at: string | null;
  note: string;
}
export interface SystemHealthVM {
  observedAt: string;
  services: ServiceHealthVM[];
  recovery: RecoveryItemVM[];
  projection: 'FULL' | 'RECOVERY_ONLY';
  notes: string[];
}

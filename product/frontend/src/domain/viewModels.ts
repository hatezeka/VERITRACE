/**
 * Presentation VIEW MODELS for the A01 prototype.
 *
 * These describe what the UI needs to render. They are NOT backend response formats and do not
 * define the IF-31 dashboard projection contract, which remains unapproved (see
 * docs/cloud/package-a/a01/A01_INTEGRATION_HANDOFF.md). Fields that arrive from adapters are
 * typed `unknown` where the UI must defend against malformed input (status values).
 */

export type DataMode = 'SYNTHETIC' | 'NONE';

export interface Provenance {
  mode: DataMode;
  fixtureSet: string;
  adapter: string;
}

/** Discriminated view state returned by every adapter read. */
export type ViewResult<T> =
  | { state: 'ready'; data: T; asOf: string; provenance: Provenance }
  | { state: 'partial'; data: T; asOf: string; missingParts: string[]; provenance: Provenance }
  | { state: 'empty'; asOf: string; provenance: Provenance }
  | { state: 'unavailable'; dependency: string; lastObserved: string | null; provenance: Provenance }
  | { state: 'error'; message: string; correlationId: string; provenance: Provenance }
  | { state: 'denied'; provenance: Provenance };

/** Simulated session scope. Presentation-layer only: NOT authentication or tenant isolation. */
export interface SimulatedScope {
  tenantId: string;
  actorId: string;
  principalId: string;
}

export interface EvidenceRefVM {
  id: string;
  kind: string;
  version: number;
  /** Synthetic digest placeholder; never a real artifact digest. */
  digest: string | null;
  integrity: unknown;
  observedAt: string | null;
}

export interface CheckVM {
  id: string;
  label: string;
  kind: 'DETERMINISTIC' | 'EXTERNAL' | 'MODEL_ASSISTED';
  status: unknown;
  required: boolean;
  detail?: string;
}

export interface UncertaintyVM {
  /** Qualitative level; null = not assessed. */
  level: 'LOW' | 'MODERATE' | 'HIGH' | null;
  basis: string;
}

// ---------- Command (DASH-01) ----------
export interface TrustDimensionVM {
  dimension: 'INTEGRITY_AUTHENTICITY' | 'COMPLETENESS' | 'RELIABILITY_QUALITY';
  status: unknown;
  reason: string;
  assessmentVersion: string;
}

export interface AssessmentVM {
  id: string;
  subject: string;
  incidentId: string | null;
  dimensions: TrustDimensionVM[];
  checks: CheckVM[];
  /** Operational risk is separate from trust (CAP-21-02). */
  risk: unknown;
  /** ML model confidence, informational only; never overrides deterministic failures. */
  modelConfidence: unknown;
  modelLabel: string | null;
  asOf: string;
}

export interface IncidentVM {
  id: string;
  title: string;
  status: 'OPEN' | 'TRIAGE' | 'CONTAINED' | 'CLOSED' | string;
  severity: unknown;
  owner: string;
  evidenceState: unknown;
  updatedAt: string;
}

export interface MissingEvidenceVM {
  id: string;
  expected: string;
  scope: string;
  /** MISSING (expected and absent) vs UNAVAILABLE (could not check) are distinct. */
  status: 'MISSING' | 'UNAVAILABLE';
  since: string;
}

export interface ExternalDependencyVM {
  id: 'REGISTRY' | 'CHAIN' | 'BCBCTI' | 'EXPLORER' | string;
  name: string;
  status: unknown;
  lastObserved: string | null;
  note: string;
}

export interface ServiceHealthVM {
  id: string;
  name: string;
  status: unknown;
  lastCheck: string | null;
}

export interface ActivityVM {
  id: string;
  at: string;
  actor: string;
  action: string;
  target: string;
  section: string;
}

export interface SeriesPoint {
  t: string;
  [series: string]: number | string | null;
}

export interface CommandOverviewVM {
  /** Set when the simulated actor receives a reduced projection (e.g. stakeholder published view). */
  projectionNote?: string;
  integritySummary: Record<string, number>;
  assessments: AssessmentVM[];
  incidents: IncidentVM[];
  missingEvidence: MissingEvidenceVM[];
  external: ExternalDependencyVM[];
  services: ServiceHealthVM[];
  activity: ActivityVM[];
  evidenceActivity: SeriesPoint[];
  eventTrends: SeriesPoint[];
}

// ---------- Assets (DASH-13) ----------
export const ASSET_CLASSES = ['ENDPOINT', 'SERVER', 'NETWORK_DEVICE', 'CLOUD_WORKLOAD', 'IDENTITY_SERVICE', 'APPLICATION'] as const;
export type AssetClass = (typeof ASSET_CLASSES)[number];

export interface AliasVM {
  value: string;
  kind: 'HOSTNAME' | 'IP' | 'CLOUD_ID' | 'MAC' | 'SERIAL';
  effectiveFrom: string;
  effectiveTo: string | null;
  assertedBy: string;
  revision: number;
  conflict: boolean;
}

export interface CollectorLinkVM {
  id: string;
  kind: string;
  enrollmentRef: string;
  status: unknown;
  lastDelivery: string | null;
}

export interface AssetVM {
  id: string;
  name: string;
  assetClass: AssetClass | string;
  owningOrgId: string;
  origin: 'MANUAL_REGISTRATION' | 'COLLECTOR_ENROLLMENT' | 'IMPORT';
  lifecycle: unknown;
  version: number;
  criticality: unknown;
  aliases: AliasVM[];
  collectors: CollectorLinkVM[];
  sources: string[];
  evidence: EvidenceRefVM[];
  identityUncertainty: UncertaintyVM;
  updatedAt: string;
}

export interface AssetQuery {
  text: string;
  assetClass: string;
  lifecycle: string;
  evidence: string;
  page: number;
  pageSize: number;
}

export interface Page<T> {
  items: T[];
  total: number;
  /** Count across the full visible scope before filters (never includes hidden records). */
  scopeTotal: number;
}

// ---------- Organizations (DASH-14) ----------
export interface OrganizationVM {
  id: string;
  name: string;
  status: unknown;
  policyVersion: string;
  serviceScopes: string[];
  region: string;
  createdAt: string;
  /** null when the simulated actor is not entitled to membership detail. */
  membership: { total: number; byRole: Record<string, number>; pending: number } | null;
  pendingApprovals: PendingApprovalVM[];
  integrations: ExternalDependencyVM[];
}

export interface PendingApprovalVM {
  id: string;
  kind: 'MEMBERSHIP' | 'POLICY' | 'PROVISIONING';
  subject: string;
  requestedBy: string;
  requestedAt: string;
  capabilityId: string;
}

// ---------- Users and Roles (DASH-15) ----------
export interface RoleAssignmentVM {
  actorProfile: string;
  tenantId: string;
  grantedAt: string;
  expiresAt: string | null;
  approvalRef: string | null;
}

export interface PrincipalVM {
  id: string;
  displayName: string;
  kind: 'HUMAN' | 'SERVICE';
  tenantId: string;
  status: unknown;
  issuer: string;
  roles: RoleAssignmentVM[];
  lastSession: string | null;
  credentialRotation: unknown;
  mfa: boolean | null;
}

export interface PrincipalQuery {
  text: string;
  role: string;
  status: string;
  kind: string;
}

/** Result of a mock (simulated) action. A mock action never mutates protected fixture state. */
export type SimulatedActionResult =
  | { outcome: 'SIMULATED_REQUEST_RECORDED'; requestId: string; note: string }
  | { outcome: 'DENIED'; reason: string }
  | { outcome: 'INVALID_INPUT'; errors: Record<string, string> };

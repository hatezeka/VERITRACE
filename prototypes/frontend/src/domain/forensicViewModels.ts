/**
 * A02 presentation VIEW MODELS for Evidence Vault (DASH-02), Evidence Provenance (DASH-03),
 * Chain of Custody (DASH-04) and Incident Management (DASH-05).
 *
 * These are frontend need statements, NOT IF-31 or module API formats (see
 * docs/cloud/package-a/a02/A02_INTEGRATION_HANDOFF.md). Fields carrying status tokens are typed
 * `unknown` wherever a future adapter could deliver malformed input.
 */
import type { CheckBasis, DigestKind, EdgeType, EvidenceCheck, NodeType } from './forensics';
import type { UncertaintyVM } from './viewModels';

export interface DigestVM {
  kind: DigestKind;
  /** Hex digest, `syn-` placeholder, or null when absent. */
  value: string | null;
  /** True when the value is a real SHA-256 of synthetic preview bytes (recomputable here). */
  recomputable: boolean;
  note?: string;
}

export interface VerificationRunVM {
  id: string;
  state: unknown; // SM-02 run state
  at: string;
  policy: string;
  scope: string;
  note: string;
}

export interface EvidenceVM {
  id: string;
  version: number;
  kind: 'ORIGINAL' | 'DERIVED';
  /** A01 asset evidence-reference kind, preserved for cross-reference. */
  refKind: string;
  tenantId: string;
  evidenceType: string;
  classification: 'RESTRICTED' | 'CONFIDENTIAL' | 'INTERNAL';
  title: string;
  source: { id: string; name: string } | null;
  collector: { id: string } | null;
  stream: { id: string; epoch: string; sequence: number | null } | null;
  acquiredAt: string | null;
  acquiredUncertainty: string;
  ingestedAt: string | null;
  ingestionState: unknown; // SM-01
  sizeBytes: number | null;
  availability: unknown; // Engine G availability
  digests: DigestVM[];
  signatureRef: { envelope: string; keyRef: string } | null;
  chainRef: { stream: string; epoch: string; position: number } | null;
  merkleRef: { batchId: string; leafIndex: number; treeSize: number } | null;
  /** External TAR reference: always synthetic placeholder or null in A02. */
  tarRef: { id: string; logicalVersion: number; note: string } | null;
  retention: { state: unknown; policy: string; holdRef: string | null };
  derivedFrom: { id: string; version: number; transformation: string } | null;
  assetIds: string[];
  incidentIds: string[];
  checks: EvidenceCheck[];
  runs: VerificationRunVM[];
  limitations: string[];
  humanReview: { required: boolean; reason: string };
  /** Synthetic preview bytes (UTF-8 text); rendered as text only. */
  preview: { mediaType: 'text/plain'; content: string } | null;
  identityConflict: string | null;
  provenanceProjectionId: string | null;
}

export interface EvidenceQuery {
  text: string;
  evidenceType: string;
  kind: string;
  source: string;
  incident: string;
  classification: string;
  retention: string;
  integrity: string;
  version: 'latest' | 'all';
  page: number;
  pageSize: number;
}

// ---------- Provenance ----------
export interface GraphNodeVM {
  id: string;
  type: NodeType | string;
  label: string;
  tenantId: string;
  version: number | null;
  availability: unknown;
  /** Integrity outcome token for evidence nodes, when known. */
  integrity: unknown;
  /** Content digest used for identity-conflict detection (two records, same id, different digest). */
  digest: string | null;
  /** Link to a prototype record in another section, if one exists. */
  ref: { section: 'evidence-vault' | 'incident-management' | 'chain-of-custody' | 'assets'; id: string } | null;
  /** Foreign or missing endpoint placeholder supplied by the projection (NOT_VISIBLE). */
  notVisible?: boolean;
}

export interface GraphEdgeVM {
  id: string;
  type: EdgeType | string;
  source: string;
  target: string;
  support: unknown;
  assertedBy: string;
  interval: { from: string | null; to: string | null };
  receivedAt: string;
  evidenceRef: string | null;
  disputed: boolean;
  conflictId: string | null;
}

export interface GraphConflictVM {
  id: string;
  kind: 'IDENTITY_CONFLICT' | 'TIMELINE_INCOMPATIBLE' | 'LINEAGE_DIGEST_MISMATCH' | 'PARALLEL_CUSTODY_CLAIM' | 'DISPUTED_ASSERTION' | string;
  subjects: string[];
  detail: string;
}

export interface GraphProjectionVM {
  id: string;
  title: string;
  description: string;
  category: 'INCIDENT' | 'CASE' | 'SCALE';
  tenantId: string;
  graphVersion: string;
  /** Completeness declared by the supplier of the projection (Engine G labels). */
  suppliedCompleteness: unknown;
  truncation: { reason: string; limit: string } | null;
  startNodeId: string;
  nodes: GraphNodeVM[];
  edges: GraphEdgeVM[];
  conflicts: GraphConflictVM[];
}

export interface ProjectionSummaryVM {
  id: string;
  title: string;
  category: GraphProjectionVM['category'];
  nodeCount: number;
  edgeCount: number;
}

// ---------- Custody ----------
export interface CustodyEventVM {
  id: string;
  evidenceId: string;
  evidenceVersion: number;
  action: 'ACQUIRED' | 'SEALED' | 'ACCESS_FOR_ANALYSIS' | 'TRANSFER_RELEASE' | 'TRANSFER_RECEIPT' | 'HOLD_APPLIED' | 'CORRECTION' | string;
  state: unknown; // SM-07
  actor: { principalId: string; actorProfile: string };
  at: string;
  predecessorId: string | null;
  checkpointRef: string | null;
  approval: { approverId: string; at: string } | null;
  requestedBy: string | null;
  transfer: { from: string; to: string; recipientType: 'INTERNAL_CUSTODIAN' | 'EXTERNAL_VERIFIER' | 'LAW_ENFORCEMENT' | 'PARTNER_TENANT'; receipt: 'OBSERVED' | 'NOT_OBSERVED' | 'UNKNOWN'; receiptRef: string | null } | null;
  reason: string;
  signature: { outcome: unknown; basis: CheckBasis; keyRef: string | null };
  verification: unknown; // check outcome token
  disputeRef: string | null;
  correctsId: string | null;
}

export interface CustodyTimelineVM {
  evidenceId: string;
  evidenceVersion: number;
  evidenceTitle: string;
  events: CustodyEventVM[];
  /** Supplier marks a still-loading or bounded timeline as incomplete. */
  complete: boolean;
}

export interface CustodySummaryVM {
  evidenceId: string;
  evidenceVersion: number;
  evidenceTitle: string;
  eventCount: number;
  lastAt: string;
  actions: string[];
  actors: string[];
  recipientTypes: string[];
  states: string[];
}

export interface CustodyQuery {
  text: string;
  action: string;
  actor: string;
  state: string;
  recipientType: string;
  from: string;
  to: string;
}

// ---------- Missing evidence (SM-06) ----------
export interface GapVM {
  id: string;
  scope: { tenantId: string; source: string; stream: string; epoch: string };
  interval: { fromSeq: number; toSeq: number };
  state: unknown; // SM-06
  mechanism: 'A_SEQUENCE';
  tSeen: string;
  basis: string;
  history: { from: string | null; to: string; at: string; reason: string }[];
  limitations: string[];
  relatedEvidence: string[];
}

// ---------- Incidents ----------
export interface FindingVM {
  id: string;
  statement: string;
  evidenceRefs: { id: string; version: number }[];
  support: unknown; // Engine G support status vocabulary
  assertedBy: string;
  reviewState: 'DRAFT' | 'SUBMITTED' | 'ACCEPTED' | 'RETURNED';
  /** Model-assisted context: informational only; never establishes a fact. */
  model: { label: string; confidence: unknown } | null;
}

export interface IncidentVM {
  id: string;
  title: string;
  tenantId: string;
  state: unknown; // SM-09
  severity: unknown;
  risk: unknown;
  rule: string;
  owner: string;
  assignees: string[];
  openedAt: string;
  updatedAt: string;
  caseVersion: number;
  submittedBy: string | null;
  alerts: { id: string; state: unknown; rule: string; at: string }[];
  assetIds: string[];
  evidence: { id: string; version: number; role: string }[];
  findings: FindingVM[];
  cti: { id: string; kind: string; label: string; version: number; sharing: string }[];
  gaps: GapVM[];
  externalCommitments: { target: string; state: 'UNAVAILABLE' | 'PENDING_INTEGRATION' | 'MISSING'; note: string }[];
  timeline: { at: string; kind: string; text: string; actor: string }[];
  review: { required: boolean; reason: string; reviewerProfile: string };
  uncertainty: UncertaintyVM;
  provenanceProjectionId: string | null;
  /** Fixture flag: this case version is stale relative to the supplier. */
  staleVersion: boolean;
}

export interface IncidentQuery {
  text: string;
  state: string;
  severity: string;
  owner: string;
  rule: string;
  evidence: string;
  from: string;
  to: string;
}

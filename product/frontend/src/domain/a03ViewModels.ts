/**
 * A03 prototype view models (DASH-06..09). These are FRONTEND NEED STATEMENTS (IR-25..IR-37),
 * not IF-18/19/21..28 or IF-31 contracts. Every status field is typed `unknown` where it carries an
 * untrusted token and is parsed against a canonical vocabulary at render time.
 */
import type { GapVM } from './forensicViewModels';

export interface EvidenceKey {
  id: string;
  version: number;
}

// ---------- DASH-06 SOC ----------
export interface SocEventVM {
  id: string;
  revision: number;
  tenantId: string;
  sourceId: string;
  stream: string;
  epoch: string;
  sequence: number | null;
  assetId: string | null;
  category: string;
  action: string | null;
  result: string | null;
  actor: string | null;
  /** Times are kept apart: original (claimed by source), source clock, collector receipt. */
  originalTime: string | null;
  receiptTime: string;
  clock: unknown; // CLOCK_QUALITY
  parse: unknown; // PARSE_STATE
  parseIssues: string[];
  /** Raw payload: untrusted text, rendered as text only. */
  raw: string;
  rawRef: EvidenceKey | null;
  ruleResults: { ruleId: string; ruleVersion: number; result: unknown; missingFields: string[] }[];
  alertIds: string[];
}

export interface SocRuleVM {
  id: string;
  version: number;
  family: unknown; // DETECTION_FAMILY
  name: string;
  requiredFields: string[];
  description: string;
  synthetic: true;
}

export interface SocAlertVM {
  id: string;
  tenantId: string;
  state: unknown; // SM-08
  ruleId: string;
  ruleVersion: number;
  window: { from: string; to: string };
  severity: unknown;
  inputEvents: { id: string; revision: number }[];
  duplicateObservations: number;
  evidence: EvidenceKey[];
  incidentId: string | null;
  ctiRefs: { id: string; version: number }[];
  mlJobId: string | null;
  gapIds: string[];
  assetIds: string[];
  /** Trust vector per input evidence (Engine I): never a scalar. */
  trust: TrustVectorVM | null;
  /** Operational risk is a separate assessment (Engine I RiskAssessment). */
  risk: { level: unknown; basis: string; uncertainty: string };
  history: { from: string | null; to: string; at: string; actor: string; reason: string }[];
  disposition: string | null;
}

export interface TrustVectorVM {
  subject: string;
  policy: string;
  dims: { dim: 'I' | 'A' | 'C' | 'R' | 'Q' | 'U'; state: unknown; basis: string; inputs: { ref: string; outcome: unknown }[] }[];
}

export interface SocSourceHealthVM {
  sourceId: string;
  stream: string;
  epoch: string;
  assetId: string | null;
  timeline: { from: string; to: string; state: unknown; note: string }[];
  lastChecked: string | null;
}

export interface SocQuery {
  text: string;
  asset: string;
  rule: string;
  from: string;
  to: string;
  stream: string;
  status: string;
  gap: string;
  ingestion: string;
}

export interface SocObservationsVM {
  window: { from: string; to: string };
  coverage: unknown; // QUERY_COVERAGE
  coverageNote: string;
  events: SocEventVM[];
  alerts: SocAlertVM[];
  gaps: GapVM[];
  sources: SocSourceHealthVM[];
  rules: SocRuleVM[];
  /** Totals within the visible scope only, before filters. */
  scopeTotals: { events: number; alerts: number; gaps: number };
}

export type SocRecordVM =
  | { kind: 'event'; event: SocEventVM; rules: SocRuleVM[] }
  | { kind: 'alert'; alert: SocAlertVM; rule: SocRuleVM | null; events: SocEventVM[] }
  | { kind: 'gap'; gap: GapVM; health: SocSourceHealthVM | null };

// ---------- DASH-07 Threat Intelligence ----------
export interface CtiObjectVM {
  id: string;
  version: number;
  tenantId: string;
  collection: string;
  /** Synthetic STIX-shaped identifier; not a real STIX object. */
  stixId: string;
  stixType: string;
  modified: string;
  kind: unknown; // CTI_ASSERTION_KIND
  observableType: string;
  /** Inert display value. Reserved documentation ranges only. Never resolved or linked. */
  value: string;
  normalizedValue: string;
  normalization: string[];
  state: unknown; // SM-10
  origin: { sourceId: string; sourceLabel: string; producerConfidence: string | null; internal: boolean };
  disposition: unknown; // INDICATOR_DISPOSITION
  dispositionClaims: { source: string; claim: unknown; at: string }[];
  validFrom: string | null;
  validUntil: string | null;
  quality: { factor: string; state: unknown; detail: string }[];
  uncertainty: string;
  relationships: { type: 'ASSERTED' | 'CO_OCCURRENCE'; target: string; assertedBy: string | null; note: string }[];
  references: { scheme: 'ATTACK' | 'CVE' | 'CWE'; id: string; note: string }[];
  incidents: string[];
  alerts: string[];
  nlpJobId: string | null;
  evidence: EvidenceKey[];
  versions: { version: number; modified: string; state: unknown; change: string }[];
  classification: string;
}

export interface CtiQuery {
  text: string;
  collection: string;
  type: string;
  state: string;
  quality: string;
  freshness: string;
  incident: string;
  sharing: string;
}

export interface CtiSharingItemVM {
  ctiId: string;
  version: number;
  state: unknown; // SM-11
  basis: unknown; // VALUE_BASIS
  statusRef: string | null;
  tarRef: { urn: string | null; version: number | null; state: unknown };
  manifest: unknown;
  chain: unknown;
  history: { at: string; state: unknown; note: string }[];
  note: string;
}

export interface CtiSharingVM {
  lastObserved: string | null;
  integration: unknown; // AVAILABILITY
  items: CtiSharingItemVM[];
  publishedFindings: { id: string; text: string; source: string }[];
}

// ---------- DASH-08 AI ----------
export interface AiJobBase {
  id: string;
  kind: 'ml' | 'nlp' | 'llm';
  tenantId: string;
  state: unknown; // SM-12
  requestedBy: string;
  requestedAt: string;
  purpose: string;
  caseId: string | null;
  inputs: { ref: string; deterministic: unknown; note: string }[];
  modelOrRecipe: string;
  review: { requirement: unknown; state: string; reviewer: string | null };
  reason: string | null;
  fixture: string;
}

export interface MlResultVM {
  contract: 'veritrace.b01.result.v1';
  dataset: 'HDFS_v1' | 'BGL';
  modelFamily: 'LR' | 'RF' | 'IF' | 'ROBUST_MAD' | 'PRIOR';
  modelVersion: string;
  cohort: string;
  decision: unknown; // ML_DECISION
  scoreSemantics: string;
  rawScore: number | null;
  calibratedProbability: number | null;
  threshold: number | null;
  policyId: 'b01-abstention-v1' | 'b01-abstention-v2';
  uncertainty: { unseenEventShare: number | null; extrapolatedFeatures: string[]; nearThresholdBand: boolean | null };
  reasonCodes: string[];
  featureContext: { feature: string; deviation: string }[];
  authority: 'ADVISORY_ONLY';
  integrityOverride: false;
}

export interface NlpMentionVM {
  id: string;
  start: number;
  end: number;
  text: string;
  type: string;
  isIndicator: boolean;
  method: unknown;
  confidence: number | null;
  confidenceSemantics: unknown;
  assertion: unknown[];
  factuality: 'TEXTUAL_ASSERTION_UNVERIFIED';
  note: string | null;
}
export interface NlpResultVM {
  contract: 'veritrace.b02.nlp_result.v1';
  status: unknown; // NLP_STATUS
  documentRef: string;
  /** Untrusted source text. Rendered as text only. */
  text: string;
  mentions: NlpMentionVM[];
  relations: { id: string; subject: string; predicate: string; object: string; cue: string; lifecycle: 'PROPOSED_INFERENCE_UNADJUDICATED' }[];
  documentReferences: { scheme: string; id: string; status: 'TEXTUAL_REFERENCE_ONLY' }[];
  fallbacks: string[];
  extractionErrors: string[];
}

export interface LlmCitationVM {
  id: string;
  evidence: string;
  chunk: string;
  span: [number, number];
  quote: string;
  status: unknown; // CITATION_STATUS
}
export interface LlmClaimVM {
  id: string;
  text: string;
  kind: unknown; // CLAIM_KIND
  support: unknown; // SUPPORT_STATE
  citations: LlmCitationVM[];
  uncertainty: string;
}
export interface LlmResultVM {
  outcomes: unknown[];
  /**
   * Who produced the claims. GENUINE_LLM never occurs in A03-FIX-v1 (genuine LLM unavailable,
   * PD-06/PD-07). SIMULATED_VALIDATION_FIXTURE is hand-authored text used only to exercise the
   * citation and claim validators; it is not model inference.
   */
  generator: 'GENUINE_LLM' | 'EXTRACTIVE_BASELINE_NOT_LLM' | 'SIMULATED_VALIDATION_FIXTURE' | 'NONE';
  claims: LlmClaimVM[];
  retrieval: { index: unknown; retrieved: { ref: string; chunk: string; authorized: boolean }[] };
  reviewRequirement: unknown;
  note: string;
}

export type AiJobVM =
  | (AiJobBase & { kind: 'ml'; ml: MlResultVM | null })
  | (AiJobBase & { kind: 'nlp'; nlp: NlpResultVM | null })
  | (AiJobBase & { kind: 'llm'; llm: LlmResultVM | null });

export interface AiQuery {
  text: string;
  model: string;
  caseId: string;
  status: string;
  reason: string;
  from: string;
  to: string;
}

export interface AiAvailabilityVM {
  kind: 'ml' | 'nlp' | 'llm';
  model: unknown; // AVAILABILITY
  index: unknown | null;
  research: { status: string; source: string; summary: string };
  limitations: string[];
}

export interface MlPublishedMetricVM {
  dataset: string;
  model: string;
  threshold: number;
  prAuc: number;
  f1: number;
}

// ---------- DASH-09 Registry ----------
export interface RegistryCommitmentVM {
  id: string;
  tenantId: string;
  operation: 'CREATE' | 'UPDATE';
  profile: string;
  subject: EvidenceKey;
  payloadScope: string;
  state: unknown; // SM-04
  stateBasis: unknown; // VALUE_BASIS
  expectedPriorVersion: number | null;
  chain: string;
  createdAt: string;
  updatedAt: string;
  blockers: string[];
  observations: { at: string; kind: string; result: string; basis: unknown }[];
  tarVersions: { version: number; state: unknown; basis: unknown; observedAt: string | null; current: boolean; note: string }[];
  reconciliation: { state: unknown; note: string; history: { at: string; state: unknown; note: string }[] } | null;
  representations: { kind: string; value: string | null; basis: unknown; note: string }[];
  batchId: string | null;
}

export interface RegistryQuery {
  operation: string;
  tenant: string;
  state: string;
  profile: string;
  version: string;
  chain: string;
  from: string;
  to: string;
}

export interface MerkleBatchVM {
  id: string;
  tenantId: string;
  state: unknown; // SM-03
  stateBasis: unknown;
  policy: 'FixedSize' | 'FixedTime' | 'AdaptiveDeadline';
  leaves: { index: number; ref: string; hM: string }[];
  /** Fixture-declared root (hex) that the browser recomputation is compared with. */
  declaredRoot: string | null;
  sealedAt: string | null;
  history: { from: string | null; to: string; at: string; reason: string }[];
  simulation: { metric: string; value: number; unit: string }[];
  actual: { metric: string; value: null; reason: string }[];
  notes: string[];
}

export interface ChecksumEvidenceVM {
  source: { path: string; sha256: string; baseline: string };
  fixtures: number;
  comparisons: { label: string; matched: number; of: number }[];
  contract: unknown; // CONTRACT_STATE
  notes: string[];
}

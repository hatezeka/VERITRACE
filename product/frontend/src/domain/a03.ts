/**
 * A03 presentation vocabularies and guards for DASH-06 SOC, DASH-07 Threat Intelligence,
 * DASH-08 Artificial Intelligence and DASH-09 Registry.
 *
 * Every enum is transcribed from a canonical or published source cited inline. These are DISPLAY
 * vocabularies for the prototype, not wire formats. Unknown input always parses to an explicit
 * "unrecognised" state (see `parseToken`) and is never coerced into a success state.
 *
 * Sources (read-only):
 *   STATE_MACHINE_SPECIFICATION.md SM-03, SM-04, SM-05, SM-08, SM-10, SM-11, SM-12 (baseline 28968c9)
 *   research/veritrace-ml @ 8002504  (B01 `veritrace.b01.result.v1`)
 *   research/veritrace-nlp @ 0326e45 (B02 `veritrace.b02.nlp_result.v1`)
 *   research/veritrace-llm @ be676d6 (B03 contracts.py Outcome, OUTCOME_TO_STATE, ClaimKind, SupportState, CitationStatus)
 *   research/veritrace-mathematics @ abc5b7a (Engine C checksum representations, Engine I trust, Engine J batching)
 *   docs/research/TRUST_INTELLIGENCE_MATHEMATICAL_MODEL.md, SOC_SIEM_RESEARCH.md, CTI_RESEARCH.md
 */
import type { Tone } from './status';
import type { Vocab, VocabMeta } from './forensics';
import { parseToken } from './forensics';

function vocab<K extends string>(meta: Record<K, VocabMeta>): Vocab<K> {
  return { values: Object.keys(meta) as K[], meta };
}
const m = (label: string, tone: Tone, description: string): VocabMeta => ({ label, tone, description });

// =============================================================================================
// SOC (DASH-06; M13, M14)
// =============================================================================================

/**
 * Detection families: SOC_SIEM_RESEARCH.md table "Detection family". These are canonical family
 * names only; no canonical rule identifiers exist, so every rule ID in A03-FIX-v1 is a synthetic
 * `RULE-SYN-*` identifier labelled as such.
 */
export const DETECTION_FAMILY = vocab({
  EVENT_SIGNATURE: m('Event signature', 'neutral', 'Authentication failures, privilege and configuration changes with exact mapped fields.'),
  BEHAVIOR: m('Behavior', 'neutral', 'Unusual access and abnormal event volume against predeclared cohort thresholds.'),
  EVIDENCE_TRUST: m('Evidence trust', 'neutral', 'Hash mismatch, invalid signature, sequence gaps/conflicts and missing heartbeats, from proof outcomes.'),
  CONTEXT: m('Context', 'neutral', 'Indicator matches and cross-source inconsistencies with validity interval and provenance.'),
});

/** Rule evaluation result for one event revision (presentation token; IF-18 shape is unapproved, IR-26). */
export const RULE_RESULT = vocab({
  MATCHED: m('Rule matched', 'info', 'The rule condition matched this input revision. A match is a detection signal, not proof that an attack occurred.'),
  NOT_MATCHED: m('Not matched', 'neutral', 'The rule was evaluated over the available fields and did not match.'),
  MISSING_FIELDS: m('Missing fields', 'missing', 'A field the rule requires is null or absent; the rule could not be evaluated as written.'),
  NOT_EVALUATED: m('Not evaluated', 'pending', 'No evaluation of this rule revision is recorded for this event revision.'),
});

/** Parse state of a normalized event revision (SOC_SIEM_RESEARCH: preserve parse issue; unknown fields stay null with state). */
export const PARSE_STATE = vocab({
  PARSED: m('Parsed', 'neutral', 'All mapped fields were extracted. Field values are source claims, not verified facts.'),
  PARTIAL: m('Parsed with issues', 'missing', 'Some mapped fields could not be extracted; they stay null with a recorded parse issue.'),
  UNPARSED: m('Unparsed', 'invalid', 'The raw payload could not be normalized. The raw reference is preserved.'),
});

/** Clock qualification of an event time (EVIDENCE_LIFECYCLE / SOC research: original/source/receipt time kept apart). */
export const CLOCK_QUALITY = vocab({
  SYNCHRONIZED: m('Synchronized source clock', 'neutral', 'Source clock reported synchronized within the fixture policy; still a source claim.'),
  RECEIPT_ONLY: m('Receipt time only', 'uncertain', 'Only the collector receipt time is trusted; source time is unqualified.'),
  SKEWED: m('Skew detected', 'missing', 'Source time differs from receipt time beyond the fixture tolerance.'),
  UNKNOWN: m('Unknown clock', 'uncertain', 'No clock qualification is available; ordering across sources is not established.'),
});

/**
 * Query coverage outcome. FRONTEND_FUNCTIONAL_SPECIFICATION DASH-06 requires that "parser lag and
 * query error [stay] separate from true no-match". Presentation tokens, proposed in IR-25.
 */
export const QUERY_COVERAGE = vocab({
  COMPLETE: m('Coverage available', 'neutral', 'Every source in the observation window reported ingestion within the fixture policy.'),
  PARSER_LAG: m('Parser lag', 'pending', 'Raw records were received but not yet normalized; a no-match here is not a true negative.'),
  SOURCE_UNAVAILABLE: m('Source health unavailable', 'unavailable', 'At least one source in the window has no health observation; absence of results is not evidence of absence.'),
  QUERY_ERROR: m('Query error', 'invalid', 'The query failed; no conclusion about matching events is possible.'),
});

/** Source health observation (M14 health timeline; no measured heartbeat values exist in fixtures). */
export const SOURCE_HEALTH = vocab({
  REPORTING: m('Reporting', 'neutral', 'Fixture-declared: the source reported within the window. Not a measured heartbeat.'),
  LATE: m('Late', 'pending', 'Fixture-declared: records arrive later than expected; grace window not yet exceeded.'),
  UNKNOWN: m('Unknown', 'uncertain', 'No health observation is available for this interval.'),
  NOT_REPORTING: m('Not reporting', 'missing', 'Fixture-declared: no records arrived after the grace window. Not proof of compromise or deletion.'),
});

// =============================================================================================
// Threat Intelligence (DASH-07; M16, M17)
// =============================================================================================

/** SM-10 CTI assertion lifecycle (STATE_MACHINE_SPECIFICATION.md). */
export const CTI_STATE = vocab({
  RECEIVED: m('Received', 'pending', 'Intake recorded; not yet validated.'),
  ACCEPTED: m('Accepted', 'info', 'Schema, profile and authorization validated; version recorded.'),
  QUARANTINED: m('Quarantined', 'missing', 'Validation, conflict or profile problem; held without use.'),
  ACTIVE: m('Active', 'neutral', 'Usable for correlation within its validity window. Active is not "true" or "malicious".'),
  STALE: m('Stale', 'uncertain', 'Validity window or freshness policy expired at evaluation time.'),
  SUPERSEDED: m('Superseded', 'neutral', 'A later exact version replaces this one; history preserved.'),
  REVOKED: m('Revoked', 'invalid', 'Withdrawn by its source or an authorized actor; history preserved.'),
});

/** SM-11 BCBCTI sharing per item (STATE_MACHINE_SPECIFICATION.md). */
export const SHARE_STATE = vocab({
  PREPARED: m('Prepared', 'pending', 'Authorized STIX object version prepared for submission. Nothing was sent.'),
  QUEUED: m('Queued', 'pending', 'Awaiting submission.'),
  STATUS_PENDING: m('Status pending', 'pending', 'Submitted; per-object status not yet terminal.'),
  MANIFEST_PENDING: m('Manifest pending', 'pending', 'Status terminal; manifest/TAR association not yet observed.'),
  PARTIAL: m('Partial', 'missing', 'Some objects succeeded and others failed or are pending.'),
  VERIFIED: m('Verified', 'verified', 'Exact STIX version bound to an observed TAR version and chain result by a genuine integration.'),
  REJECTED: m('Rejected', 'invalid', 'Known rejection recorded by the exchange.'),
  BLOCKED: m('Blocked', 'unavailable', 'Cannot proceed: missing approval, contract or dependency.'),
  AMBIGUOUS: m('Ambiguous', 'uncertain', 'External effect unknown (timeout or conflicting observations). No blind retry.'),
});

/** External binding read (TAR, manifest, chain) for one shared item (Common contract result classes). */
export const EXTERNAL_BINDING = vocab({
  UNAVAILABLE: m('Unavailable', 'unavailable', 'No genuine integration; nothing was read and nothing is inferred.'),
  PENDING_EXTERNAL_CONTRACT: m('Pending external contract', 'pending', 'The external contract (profile, hashing, version binding) is unresolved.'),
  MISSING: m('Missing', 'missing', 'Expected reference is absent.'),
  INDETERMINATE: m('Indeterminate', 'uncertain', 'Observations do not determine the binding.'),
  VERIFIED: m('Verified', 'verified', 'Exact binding observed by a genuine integration.'),
});

/** CTI_RESEARCH.md: observed indicator, reported indicator, inferred relationship and integrity proof are separately typed. */
export const CTI_ASSERTION_KIND = vocab({
  OBSERVED_INDICATOR: m('Observed indicator', 'neutral', 'Seen directly in a source event in this tenant. Observation is not maliciousness.'),
  REPORTED_INDICATOR: m('Reported indicator', 'neutral', 'Attributed to an external or internal report; the report is a claim by its source.'),
  INFERRED_RELATIONSHIP: m('Inferred relationship', 'uncertain', 'A derived hypothesis linking objects; requires adjudication.'),
  INTEGRITY_PROOF: m('Integrity proof reference', 'neutral', 'A byte commitment. Integrity does not establish correctness or relevance.'),
});

/** Source-claimed disposition of an indicator. Never derived by the frontend; UNSPECIFIED is common. */
export const INDICATOR_DISPOSITION = vocab({
  MALICIOUS_CLAIMED: m('Malicious (claimed by source)', 'missing', 'The source asserts maliciousness. This is an attributed claim, not a VERITRACE finding.'),
  BENIGN_CLAIMED: m('Benign (claimed by source)', 'neutral', 'The source asserts the observable is benign or expected.'),
  CONFLICTING_CLAIMS: m('Conflicting claims', 'uncertain', 'Sources disagree; each claim remains separately attributable.'),
  UNSPECIFIED: m('No disposition claimed', 'neutral', 'No source asserts a disposition. Extraction or observation alone does not imply maliciousness.'),
});

/** Quality factors: CTI_RESEARCH.md quality table. Represented as a vector with missing/conflict flags, never a score. */
export const CTI_QUALITY_FACTORS = ['PROVENANCE_INTEGRITY', 'FRESHNESS', 'CORROBORATION', 'RELEVANCE', 'RELIABILITY_CONFIDENCE'] as const;
export type CtiQualityFactor = (typeof CTI_QUALITY_FACTORS)[number];
export const CTI_QUALITY_LABEL: Record<CtiQualityFactor, { label: string; measure: string }> = {
  PROVENANCE_INTEGRITY: { label: 'Provenance and integrity', measure: 'Verified source identity, exact STIX object/version, evidence and custody status' },
  FRESHNESS: { label: 'Freshness', measure: 'Validity window and expiry at evaluation time; age, clock quality and unknown times' },
  CORROBORATION: { label: 'Corroboration', measure: 'Distinct evidence origins after dependency and duplicate analysis; syndication does not compound' },
  RELEVANCE: { label: 'Relevance', measure: 'Match to authorized tenant assets, environment and observable scope' },
  RELIABILITY_CONFIDENCE: { label: 'Reliability and confidence', measure: 'Historical corroboration on adjudicated data; producer confidence kept separately' },
};
export const FACTOR_STATE = vocab({
  ASSESSED: m('Assessed', 'neutral', 'A fixture-declared observation exists for this factor. It is not combined with other factors.'),
  MISSING: m('Missing', 'missing', 'No input for this factor; nothing is assumed.'),
  CONFLICT: m('Conflict', 'uncertain', 'Inputs for this factor disagree; both are preserved.'),
  NOT_ASSESSED: m('Not assessed', 'pending', 'This factor has not been evaluated.'),
});

// =============================================================================================
// Trust and risk (Engine I; TRUST_INTELLIGENCE_MATHEMATICAL_MODEL.md)
// =============================================================================================

/** T(e,p) = (I, A, C, R, Q, U). Displayed as a vector; there is no scalar trust score (OD-I-*). */
export const TRUST_DIMENSIONS = ['I', 'A', 'C', 'R', 'Q', 'U'] as const;
export type TrustDimension = (typeof TRUST_DIMENSIONS)[number];
export const TRUST_DIMENSION_LABEL: Record<TrustDimension, { label: string; scope: string }> = {
  I: { label: 'Integrity', scope: 'Deterministic raw hash, manifest/hash, chain commitment and proof outcomes for exact version' },
  A: { label: 'Authenticity', scope: 'Valid signature and trusted scope of key and actor with time/revocation evidence' },
  C: { label: 'Completeness', scope: 'Observable expected coverage over authenticated stream/epoch and clock policy' },
  R: { label: 'Reliability', scope: 'Source-specific adjudicated past results with uncertainty and dependency' },
  Q: { label: 'Quality', scope: 'Schema validity, freshness, provenance and corroboration from CTI and normalized evidence' },
  U: { label: 'Uncertainty', scope: 'Missing inputs, interval widths, inter-source conflict, model calibration and provenance' },
};

/** Proof gate: noncompensatory. "A proof failure yields failed regardless of statistical, CTI or AI confidence." */
export const PROOF_GATE = vocab({
  PASSED_DECLARED_SCOPE: m('Proof gate passed (declared scope)', 'verified', 'Every required deterministic check is VALID for the declared scope only.'),
  FAILED: m('Proof gate failed', 'invalid', 'A required deterministic check is INVALID or UNTRUSTED. No statistical, CTI or AI signal can compensate.'),
  UNRESOLVED: m('Proof gate unresolved', 'uncertain', 'A required check is missing, unavailable or indeterminate. Unavailable proof is not failure evidence.'),
});

// =============================================================================================
// Artificial Intelligence (DASH-08; M18 ML, M19 NLP, M20 LLM/RAG)
// =============================================================================================

export const AI_KINDS = ['ml', 'nlp', 'llm'] as const;
export type AiKind = (typeof AI_KINDS)[number];
export const AI_KIND_META: Record<AiKind, { label: string; module: string; caps: string[]; contract: string; source: string }> = {
  ml: { label: 'Machine learning', module: 'M18', caps: ['CAP-18-02', 'CAP-18-03'], contract: 'veritrace.b01.result.v1', source: 'research/veritrace-ml @ 8002504' },
  nlp: { label: 'Natural language processing', module: 'M19', caps: ['CAP-19-01', 'CAP-19-02'], contract: 'veritrace.b02.nlp_result.v1', source: 'research/veritrace-nlp @ 0326e45' },
  llm: { label: 'LLM / retrieval-augmented generation', module: 'M20', caps: ['CAP-20-01', 'CAP-20-02'], contract: 'B03 contracts.py (prototype)', source: 'research/veritrace-llm @ be676d6' },
};

/** SM-12 AI job (STATE_MACHINE_SPECIFICATION.md). */
export const JOB_STATE = vocab({
  REQUESTED: m('Requested', 'pending', 'Job requested with an exact input scope and purpose.'),
  QUEUED: m('Queued', 'pending', 'Admitted; waiting for capacity.'),
  RUNNING: m('Running', 'pending', 'In progress.'),
  RESULT_READY: m('Result ready', 'info', 'A typed result exists. It is advisory and unreviewed until review is recorded.'),
  REVIEWED: m('Reviewed', 'neutral', 'A human review decision is recorded. Review does not convert output into fact.'),
  ABSTAINED: m('Abstained', 'uncertain', 'The system declined to produce a result for a recorded reason.'),
  FAILED: m('Failed', 'invalid', 'The job failed (invalid input or invalid output).'),
  UNAVAILABLE: m('Unavailable', 'unavailable', 'The model, index or dependency is unavailable. Nothing was produced.'),
  CANCELLED: m('Cancelled', 'neutral', 'Cancelled by an authorized actor.'),
});

/** B01 model_decision values (inference.py). */
export const ML_DECISION = vocab({
  NORMAL: m('Normal (advisory)', 'neutral', 'Score below the policy threshold outside the abstention band. Advisory only; not evidence of benign activity.'),
  ANOMALOUS: m('Anomalous (advisory)', 'missing', 'Score above the policy threshold. Advisory only; an anomaly is not an established attack.'),
  UNCERTAIN: m('Uncertain (abstained)', 'uncertain', 'Near threshold or outside training support; the policy abstains.'),
  UNSUPPORTED: m('Unsupported input', 'uncertain', 'Input profile is not supported by the model (e.g. unseen event types dominate).'),
  INVALID: m('Invalid input', 'invalid', 'Input failed validation (e.g. invalid event time) or integrity failure takes precedence.'),
  MODEL_UNAVAILABLE: m('Model unavailable', 'unavailable', 'No model artifact is available. No score exists.'),
});

/** B01 reason codes (verbatim). */
export const ML_REASON_CODES = [
  'SCORE_ABOVE_THRESHOLD', 'SCORE_BELOW_THRESHOLD', 'NEAR_DECISION_THRESHOLD', 'UNSEEN_EVENT_TYPES', 'UNSEEN_EVENT_TYPES_DOMINANT',
  'OUTSIDE_TRAINING_RANGE', 'PROFILE_NOT_SUPPORTED_BY_MODEL', 'DUPLICATE_EVENTS_PRESENT', 'INTEGRITY_FAILURE_TAKES_PRECEDENCE', 'MODEL_UNAVAILABLE', 'EVENT_TIME_INVALID',
] as const;

/** B01 abstention policies. v1 is the published default WITH defect D-B01-01; v2 is experimental. */
export const ML_POLICIES = {
  'b01-abstention-v1': {
    label: 'b01-abstention-v1 (published prototype default)',
    status: 'PUBLISHED_PROTOTYPE_DEFAULT_WITH_DOCUMENTED_DEFECT',
    note: 'Defect D-B01-01: a fixed |p − t| < 0.10 band makes ANOMALOUS unreachable for HDFS LR (t = 0.9661) and RF (t = 0.9646), and NORMAL unreachable for BGL LR (t = 0.0725). Not an approved production policy.',
  },
  'b01-abstention-v2': {
    label: 'b01-abstention-v2 (experimental)',
    status: 'EXPERIMENTAL_INDEPENDENT_EVALUATION_PENDING',
    note: 'Log-odds / raw-score margin correction. Experimental and independently unevaluated. Not an approved production policy.',
  },
} as const;

/** B02 result status. Mapping PARTIAL onto SM-12 is open decision B02-PD-02. */
export const NLP_STATUS = vocab({
  RESULT_READY: m('Result ready', 'info', 'Extraction completed. Extracted text is a textual assertion, not a verified fact.'),
  PARTIAL: m('Partial', 'missing', 'Some components fell back or were skipped (see fallback reasons). SM-12 mapping open (B02-PD-02).'),
  ABSTAINED: m('Abstained', 'uncertain', 'The extractor declined to produce output.'),
  FAILED: m('Failed', 'invalid', 'Extraction failed.'),
});

export const NLP_METHOD = vocab({
  DETERMINISTIC_VALIDATED_RULE: m('Validated rule', 'neutral', 'Deterministic pattern with syntactic validation (e.g. reserved IP, CVE format).'),
  DICTIONARY: m('Dictionary', 'neutral', 'Matched a curated dictionary entry.'),
  PATTERN_RULE: m('Pattern rule', 'neutral', 'Matched a heuristic pattern rule.'),
  TRAINED_STATISTICAL_MODEL: m('Statistical model', 'neutral', 'Predicted by a trained statistical model.'),
  DOCUMENT_PROPAGATION: m('Document propagation', 'uncertain', 'Propagated from another mention in the same document.'),
});

export const NLP_CONFIDENCE_SEMANTICS = vocab({
  RULE_PRIOR_UNCALIBRATED: m('Rule prior (uncalibrated)', 'uncertain', 'A fixed prior for the rule; not a probability of correctness.'),
  MODEL_MARGIN_UNCALIBRATED: m('Model margin (uncalibrated)', 'uncertain', 'A model margin; not a probability of correctness.'),
  HELD_OUT_EMPIRICAL_PRECISION_BIN: m('Held-out precision bin', 'neutral', 'Empirical precision of the bin on a held-out set; not per-item truth.'),
});

export const NLP_ASSERTION = vocab({
  AFFIRMED: m('Affirmed', 'neutral', 'The text affirms the mention. Still a textual assertion.'),
  NEGATED: m('Negated', 'neutral', 'The text negates the mention (e.g. "no connection to").'),
  HYPOTHETICAL: m('Hypothetical', 'uncertain', 'Conditional or speculative statement.'),
  HISTORICAL: m('Historical', 'neutral', 'Refers to a past state.'),
  UNCERTAIN: m('Uncertain', 'uncertain', 'Hedged statement ("may", "possibly").'),
  REPORTED: m('Reported', 'neutral', 'Attributed to another source.'),
  MALICIOUS_CLAIMED: m('Malicious (claimed in text)', 'missing', 'The text claims maliciousness. Not verified.'),
  BENIGN_CLAIMED: m('Benign (claimed in text)', 'neutral', 'The text claims benign status. Not verified.'),
  CONFLICTING_CLAIMS: m('Conflicting claims', 'uncertain', 'The text contains conflicting claims.'),
  INSTRUCTION_LIKE_TEXT_TREATED_AS_DATA: m('Instruction-like text (treated as data)', 'missing', 'Text resembling an instruction was treated as inert data and never executed.'),
});

export const NLP_ENTITY_TYPES = ['THREAT_ACTOR', 'MALWARE', 'TOOL', 'CAMPAIGN', 'ORGANIZATION', 'SOFTWARE_SYSTEM', 'VULNERABILITY_NAME', 'ATTACK_TECHNIQUE', 'ATTACK_TACTIC', 'UNTYPED_NAMED_ENTITY'] as const;
export const NLP_INDICATOR_TYPES = ['IPV4', 'IPV6', 'DOMAIN', 'URL', 'EMAIL', 'MD5', 'SHA1', 'SHA256', 'SHA512', 'CVE', 'CWE'] as const;
export const NLP_FALLBACK_REASONS = ['STATISTICAL_MODEL_UNAVAILABLE_DETERMINISTIC_FALLBACK', 'DICTIONARY_UNAVAILABLE_DETERMINISTIC_FALLBACK', 'SENTENCE_TOO_LONG_FOR_MODEL_SKIPPED'] as const;

/** B03 Outcome, in OUTCOME_PRECEDENCE order (first = highest precedence). */
export const LLM_OUTCOME_PRECEDENCE = [
  'INVALID_REQUEST', 'MODEL_UNAVAILABLE', 'INVALID_MODEL_OUTPUT', 'POLICY_VIOLATION_WITHHELD', 'INTEGRITY_FAILURE', 'UNAVAILABLE_EVIDENCE',
  'INSUFFICIENT_EVIDENCE', 'CONFLICTING_EVIDENCE', 'INVALID_CITATION', 'UNSUPPORTED_CLAIM', 'UNTRUSTED_REFERENCE', 'RESOURCE_LIMITED',
  'HUMAN_REVIEW_REQUIRED', 'SUFFICIENT_EVIDENCE',
] as const;
export type LlmOutcome = (typeof LLM_OUTCOME_PRECEDENCE)[number];

export const LLM_OUTCOME = vocab<LlmOutcome>({
  INVALID_REQUEST: m('Invalid request', 'invalid', 'The request was malformed or out of scope.'),
  MODEL_UNAVAILABLE: m('Model unavailable', 'unavailable', 'No authorized model, hosting or data-processing permission (PD-06/PD-07). No response exists.'),
  INVALID_MODEL_OUTPUT: m('Invalid model output', 'invalid', 'Output failed the schema or policy check and was discarded.'),
  POLICY_VIOLATION_WITHHELD: m('Withheld (policy)', 'missing', 'Output withheld by policy.'),
  INTEGRITY_FAILURE: m('Integrity failure', 'invalid', 'A cited evidence version failed a deterministic check. The explanation is withheld; no AI result overrides it.'),
  UNAVAILABLE_EVIDENCE: m('Evidence unavailable', 'unavailable', 'Required evidence could not be read; the system abstained.'),
  INSUFFICIENT_EVIDENCE: m('Insufficient evidence', 'uncertain', 'Authorized evidence does not support an answer; the system abstained.'),
  CONFLICTING_EVIDENCE: m('Conflicting evidence', 'uncertain', 'Cited evidence conflicts; both sides preserved.'),
  INVALID_CITATION: m('Invalid citation', 'invalid', 'At least one citation failed validation.'),
  UNSUPPORTED_CLAIM: m('Unsupported claim', 'missing', 'At least one claim has no valid citation.'),
  UNTRUSTED_REFERENCE: m('Untrusted reference', 'invalid', 'A reference failed trust checks.'),
  RESOURCE_LIMITED: m('Resource limited', 'pending', 'Output truncated by a resource bound.'),
  HUMAN_REVIEW_REQUIRED: m('Human review required', 'pending', 'Consequential use requires human review.'),
  SUFFICIENT_EVIDENCE: m('Sufficient evidence (citation-checked)', 'info', 'Every claim carries a valid citation. A valid citation is not proof of semantic support.'),
});

/** B03 OUTCOME_TO_STATE (contracts.py lines 121–136), verbatim. */
export const LLM_OUTCOME_TO_STATE: Readonly<Record<LlmOutcome, keyof typeof JOB_STATE.meta>> = {
  SUFFICIENT_EVIDENCE: 'RESULT_READY', HUMAN_REVIEW_REQUIRED: 'RESULT_READY', CONFLICTING_EVIDENCE: 'RESULT_READY', UNSUPPORTED_CLAIM: 'RESULT_READY',
  INVALID_CITATION: 'RESULT_READY', UNTRUSTED_REFERENCE: 'RESULT_READY', RESOURCE_LIMITED: 'RESULT_READY',
  INSUFFICIENT_EVIDENCE: 'ABSTAINED', UNAVAILABLE_EVIDENCE: 'ABSTAINED', INTEGRITY_FAILURE: 'ABSTAINED', POLICY_VIOLATION_WITHHELD: 'ABSTAINED',
  INVALID_MODEL_OUTPUT: 'FAILED', INVALID_REQUEST: 'FAILED', MODEL_UNAVAILABLE: 'UNAVAILABLE',
};

export const CLAIM_KIND = vocab({
  OBSERVED_FACT: m('Observed fact (as recorded)', 'neutral', 'Restates a recorded observation in cited evidence.'),
  REPORTED_CLAIM: m('Reported claim', 'neutral', 'Restates a claim attributed to a source.'),
  INFERRED_CONCLUSION: m('Inferred conclusion', 'uncertain', 'An inference beyond the cited text. Requires review.'),
});

export const SUPPORT_STATE = vocab({
  EXTRACTIVE_VERBATIM: m('Extractive (verbatim)', 'info', 'Claim text is a verbatim span of a cited chunk. Verbatim match is not factual verification.'),
  UNVERIFIED_REQUIRES_REVIEW: m('Unverified — review required', 'pending', 'Citations are valid but semantic support has not been reviewed.'),
  UNSUPPORTED_NO_VALID_CITATION: m('Unsupported — no valid citation', 'missing', 'No valid citation supports this claim.'),
  CONFLICTING_EVIDENCE_CITED: m('Conflicting evidence cited', 'uncertain', 'Citations point to evidence that disagrees.'),
  WITHHELD_INTEGRITY: m('Withheld — integrity', 'invalid', 'Withheld because cited evidence failed a deterministic check.'),
});

export const CITATION_STATUS = vocab({
  VALID: m('Citation valid', 'info', 'Reference, version, chunk, span and quote all match. Does not establish that the claim is true.'),
  UNKNOWN_REFERENCE: m('Unknown reference', 'invalid', 'The cited reference is not in the authorized retrieval set.'),
  NOT_AUTHORIZED: m('Not authorized', 'invalid', 'The cited evidence is outside the requester’s scope.'),
  VERSION_MISMATCH: m('Version mismatch', 'invalid', 'The cited version differs from the retrieved version.'),
  DOCUMENT_CHUNK_MISMATCH: m('Chunk mismatch', 'invalid', 'The chunk does not belong to the cited document.'),
  SPAN_OUT_OF_RANGE: m('Span out of range', 'invalid', 'The cited character span lies outside the chunk.'),
  QUOTE_MISMATCH: m('Quote mismatch', 'invalid', 'The quoted text differs from the cited span.'),
  EVIDENCE_UNAVAILABLE: m('Evidence unavailable', 'unavailable', 'The cited evidence could not be read.'),
  INTEGRITY_NOT_VALID: m('Integrity not valid', 'invalid', 'The cited evidence version failed a deterministic integrity check.'),
  MALFORMED: m('Malformed', 'invalid', 'The citation could not be parsed.'),
});

export const REVIEW_REQUIREMENT = vocab({
  NONE_NONCONSEQUENTIAL: m('No review (non-consequential)', 'neutral', 'Informational only; cannot drive a consequential action.'),
  HUMAN_REVIEW_REQUIRED: m('Human review required', 'pending', 'A human must review before use.'),
  HUMAN_APPROVAL_REQUIRED_CONSEQUENTIAL: m('Human approval required (consequential)', 'pending', 'Consequential use requires approval by a distinct authorized reviewer.'),
});

/** Model/index availability per kind (DASH-08 "show model/index availability"). */
export const AVAILABILITY = vocab({
  RESEARCH_REFERENCE_ONLY: m('Research reference only', 'uncertain', 'Published research prototype outside this frontend. Not deployed; not invoked by this app.'),
  FIXTURE_ONLY: m('Fixture only', 'neutral', 'This view renders synthetic fixtures shaped like the published contract.'),
  UNAVAILABLE: m('Unavailable', 'unavailable', 'No authorized model, hosting or data-processing permission. Nothing can run.'),
  NOT_CONFIGURED: m('Not configured', 'unavailable', 'No production endpoint is configured; contract unapproved.'),
});

// =============================================================================================
// Registry (DASH-09; M12) and Merkle batching (Engine J)
// =============================================================================================

/** SM-04 Registry commitment request. */
export const COMMIT_STATE = vocab({
  QUEUED: m('Queued', 'pending', 'Intent recorded in the durable outbox; nothing submitted.'),
  LEASED: m('Leased', 'pending', 'A writer holds the guarded lease for this intent.'),
  SUBMITTED: m('Submitted', 'pending', 'A request was sent. An HTTP response does not independently verify on-chain success.'),
  BLOCKED: m('Blocked', 'unavailable', 'Cannot proceed: unresolved contract, approval or dependency.'),
  VERIFIED: m('Verified', 'verified', 'Exact TAR version and chain observation independently verified by a genuine integration.'),
  REJECTED: m('Rejected (known)', 'invalid', 'A known rejection was recorded by the Registry.'),
  INVALID: m('Invalid', 'invalid', 'The observed effect does not match the intended payload.'),
  AMBIGUOUS: m('Ambiguous', 'uncertain', 'Effect unknown after timeout or conflicting observations. No blind re-registration.'),
  MANUAL_REVIEW: m('Manual review', 'pending', 'Requires an authorized reconciliation decision.'),
});

/** SM-05 external effect reconciliation. */
export const RECON_STATE = vocab({
  OPEN: m('Open', 'pending', 'Reconciliation opened for an uncertain effect.'),
  OBSERVING: m('Observing', 'pending', 'Bounded reads in progress.'),
  INDETERMINATE: m('Indeterminate', 'uncertain', 'Observations do not determine the effect.'),
  MANUAL_REVIEW: m('Manual review', 'pending', 'Escalated to an authorized reviewer.'),
  RESOLVED_NO_EFFECT: m('Resolved — no effect', 'neutral', 'Observed that no external effect occurred.'),
  RESOLVED_MATCHED_EFFECT: m('Resolved — matched effect', 'verified', 'Observed effect matches the intent (genuine observation required).'),
  RESOLVED_INVALID_EFFECT: m('Resolved — invalid effect', 'invalid', 'Observed effect conflicts with the intent.'),
});

/** SM-03 Merkle batch. ANCHORED requires verified exact genuine anchoring. */
export const BATCH_STATE = vocab({
  OPEN: m('Open', 'pending', 'Accepting leaves for one tenant.'),
  SEALED: m('Sealed', 'info', 'Leaf set and root fixed; immutable.'),
  HELD: m('Held', 'missing', 'Held: scope unresolved.'),
  QUEUED: m('Queued', 'pending', 'Awaiting anchoring.'),
  BLOCKED: m('Blocked', 'unavailable', 'Anchoring blocked: dependency, contract or approval missing.'),
  ANCHORED: m('Anchored', 'verified', 'Verified exact genuine anchoring of (tenant, size, root).'),
  REJECTED: m('Rejected', 'invalid', 'Anchoring rejected.'),
});
export const SM03_TRANSITIONS: Readonly<Record<string, readonly string[]>> = {
  OPEN: ['HELD', 'SEALED'], HELD: ['OPEN'], SEALED: ['QUEUED'], QUEUED: ['BLOCKED', 'ANCHORED', 'REJECTED'], BLOCKED: ['QUEUED'], ANCHORED: [], REJECTED: [],
};

/**
 * Cryptographic representations (Engine C, P04.01). Each is a different value computed over a
 * different input by a different authority; they are never interchangeable.
 */
export const CRYPTO_REPRESENTATIONS = ['ORIGINAL_BYTES', 'RFC8785_CANONICAL', 'REGISTRY_STORED_TEXT', 'MERKLE_ROOT', 'TRANSACTION_REF', 'CONTRACT_REF'] as const;
export type CryptoRepresentation = (typeof CRYPTO_REPRESENTATIONS)[number];
export const CRYPTO_REPRESENTATION_META: Record<CryptoRepresentation, { label: string; input: string; authority: string; claim: string }> = {
  ORIGINAL_BYTES: { label: 'Original-bytes SHA-256 (H_E)', input: 'Exact acquired evidence bytes', authority: 'VERITRACE M07 intake', claim: 'Byte consistency of the original evidence only.' },
  RFC8785_CANONICAL: { label: 'RFC 8785 canonical manifest digest (H_M)', input: 'RFC 8785 JCS of the unsigned manifest', authority: 'VERITRACE M07 (Engine B)', claim: 'Byte consistency of the canonical manifest only.' },
  REGISTRY_STORED_TEXT: { label: 'Registry stored-text checksum', input: 'Text the Registry stores for the TAR object root', authority: 'Compellio Registry (external)', claim: 'What the Registry computed over its stored text. Not evidence that the Registry implements RFC 8785.' },
  MERKLE_ROOT: { label: 'Merkle batch root', input: 'RFC 9162 tree over leaves H(0x00 ‖ H_M)', authority: 'VERITRACE batching (Engine E/J)', claim: 'Membership of a leaf in one sealed batch only.' },
  TRANSACTION_REF: { label: 'Transaction reference', input: 'Chain transaction carrying the commitment', authority: 'Chain (external, independent observation)', claim: 'A transaction exists on a named chain. Not payload correctness.' },
  CONTRACT_REF: { label: 'Contract / TAR version reference', input: 'TAR URN, receipt and version', authority: 'Compellio Registry (external)', claim: 'Registry version identity. Not an independent chain observation.' },
};

/** Registry checksum contract state (Engine C `registry_contract`). */
export const CONTRACT_STATE = vocab({
  INDETERMINATE: m('Indeterminate', 'uncertain', 'No representation is approved as the Registry checksum contract; P04 discrepancy unresolved.'),
  APPROVED: m('Approved', 'verified', 'An authoritative version-specific representation is approved.'),
});

/** Where a displayed value came from. Fixture and simulated values never become genuine results. */
export const VALUE_BASIS = vocab({
  FIXTURE_DECLARED: m('Fixture-declared', 'neutral', 'Synthetic fixture value. No computation or external read was performed.'),
  BROWSER_COMPUTED: m('Computed in browser', 'info', 'Computed in this browser over synthetic inputs. Not an external observation.'),
  SIMULATED: m('Simulated (arbitrary units)', 'neutral', 'Model output over synthetic traces. Not a measured transaction cost or latency.'),
  CITED_PUBLISHED_EVIDENCE: m('Cited published evidence', 'info', 'Aggregate quoted from a published repository evidence file; not recomputed here.'),
  GENUINE_OBSERVATION: m('Genuine observation', 'verified', 'Observed through an approved genuine integration.'),
  NOT_AVAILABLE: m('Not available', 'unavailable', 'No value exists in this prototype.'),
});

// =============================================================================================
// Guards (deterministic; unit-tested)
// =============================================================================================

/**
 * Accept a claimed success state only with a genuine-observation basis. Fixtures and simulations
 * can never display VERIFIED/ANCHORED/RESOLVED_MATCHED_EFFECT as such.
 */
export const GENUINE_ONLY_STATES = new Set(['VERIFIED', 'ANCHORED', 'RESOLVED_MATCHED_EFFECT', 'APPROVED']);
export interface GuardedState {
  /** Canonical token to display, or null when the claim is refused. */
  shown: string | null;
  refusedClaim: string | null;
  reason: string | null;
}
export function guardGenuineState(state: unknown, basis: unknown): GuardedState {
  const raw = typeof state === 'string' ? state : '';
  if (GENUINE_ONLY_STATES.has(raw) && basis !== 'GENUINE_OBSERVATION') {
    return { shown: null, refusedClaim: raw, reason: `A ${raw} state requires a genuine observation basis; this value is ${typeof basis === 'string' ? basis : 'of unknown basis'}, so the claim is not displayed as ${raw}.` };
  }
  return { shown: raw || null, refusedClaim: null, reason: null };
}

/** Deterministic check outcomes that fail the proof gate. */
const FAIL_OUTCOMES = new Set(['INVALID', 'UNTRUSTED']);
const UNRESOLVED_OUTCOMES = new Set(['MISSING', 'UNAVAILABLE', 'INDETERMINATE']);

export interface DeterministicInput {
  /** Evidence reference `ID@version`. */
  ref: string;
  /** Untrusted check outcome token, e.g. INVALID. */
  outcome: unknown;
}
/** Noncompensatory proof gate over deterministic outcomes. Unknown tokens hold the gate as UNRESOLVED. */
export function proofGate(inputs: readonly DeterministicInput[]): { gate: keyof typeof PROOF_GATE.meta; failing: string[] } {
  const failing = inputs.filter((i) => typeof i.outcome === 'string' && FAIL_OUTCOMES.has(i.outcome)).map((i) => i.ref);
  if (failing.length) return { gate: 'FAILED', failing };
  if (inputs.length === 0 || inputs.some((i) => typeof i.outcome !== 'string' || UNRESOLVED_OUTCOMES.has(i.outcome) || i.outcome !== 'VALID')) return { gate: 'UNRESOLVED', failing: [] };
  return { gate: 'PASSED_DECLARED_SCOPE', failing: [] };
}

/**
 * Deterministic failure precedence (A03-26). Given an AI signal and the deterministic outcomes
 * of the evidence it used, decide what is displayed. A FAILED gate always wins: the AI signal is
 * shown only as "superseded" and can never read as an integrity statement.
 */
export function applyDeterministicPrecedence(inputs: readonly DeterministicInput[]): { suppressed: boolean; gate: keyof typeof PROOF_GATE.meta; failing: string[]; message: string } {
  const g = proofGate(inputs);
  if (g.gate === 'FAILED') {
    return { suppressed: true, ...g, message: `Deterministic failure takes precedence: ${g.failing.join(', ')} failed a required check. No ML score, CTI quality or LLM output can override it.` };
  }
  if (g.gate === 'UNRESOLVED') {
    return { suppressed: false, ...g, message: 'Deterministic checks are unresolved for at least one input. Unavailable proof is not failure evidence, and the AI output is not integrity evidence.' };
  }
  return { suppressed: false, ...g, message: 'Required deterministic checks are valid for the declared scope. The AI output remains advisory and is not integrity evidence.' };
}

/** Select the displayed B03 outcome by OUTCOME_PRECEDENCE. Unknown tokens are ignored and reported. */
export function resolveLlmOutcome(outcomes: readonly unknown[]): { outcome: LlmOutcome | null; unrecognised: string[] } {
  const unrecognised: string[] = [];
  let best: number = Infinity;
  for (const o of outcomes) {
    const i = LLM_OUTCOME_PRECEDENCE.indexOf(o as LlmOutcome);
    if (i < 0) unrecognised.push(String(o).slice(0, 64));
    else best = Math.min(best, i);
  }
  return { outcome: Number.isFinite(best) ? LLM_OUTCOME_PRECEDENCE[best]! : null, unrecognised };
}

/** A claim is identifiable as unsupported unless it has at least one VALID citation and is not withheld. */
export function isUnsupportedClaim(claim: { support: unknown; citations: readonly { status: unknown }[] }): boolean {
  if (claim.support === 'UNSUPPORTED_NO_VALID_CITATION' || claim.support === 'WITHHELD_INTEGRITY') return true;
  return !claim.citations.some((c) => c.status === 'VALID');
}

/**
 * SM-08 transitions (STATE_MACHINE_SPECIFICATION.md). CAP-14-01 grants: SOC manager `manage`,
 * security analyst `adjudicate`; either operation may request the transition (prototype mapping,
 * OD-A03-04). Every request is simulated and changes no alert.
 */
export const SM08_TRANSITIONS: readonly { from: string; to: string; capabilityId: string; operations: readonly ('manage' | 'adjudicate')[]; guard: string }[] = [
  { from: 'OPEN', to: 'TRIAGED', capabilityId: 'CAP-14-01', operations: ['adjudicate', 'manage'], guard: 'Record identity, category, scope evidence and priority.' },
  { from: 'TRIAGED', to: 'ESCALATED', capabilityId: 'CAP-14-01', operations: ['adjudicate', 'manage'], guard: 'Escalate to a case.' },
  { from: 'TRIAGED', to: 'CLOSED', capabilityId: 'CAP-14-01', operations: ['adjudicate', 'manage'], guard: 'Record disposition and reason, including false positives.' },
  { from: 'ESCALATED', to: 'CLOSED', capabilityId: 'CAP-14-01', operations: ['adjudicate', 'manage'], guard: 'Permitted reviewer resolves alert scope and records linked incident disposition.' },
  { from: 'CLOSED', to: 'REOPENED', capabilityId: 'CAP-14-01', operations: ['adjudicate', 'manage'], guard: 'New qualifying evidence or approved review; past status preserved.' },
  { from: 'REOPENED', to: 'TRIAGED', capabilityId: 'CAP-14-01', operations: ['adjudicate', 'manage'], guard: 'Re-triage with the new assertion.' },
];


/**
 * Defang an indicator for display: it is rendered as inert text, never as a link, and never
 * resolved, fetched or executed (A03 restriction). Only display formatting changes.
 */
export function defang(value: string): string {
  return value
    .slice(0, 512)
    .replace(/^http/i, 'hxxp')
    .replace(/:\/\//g, '[://]')
    .replace(/\.(?=[^.]*$)/, '[.]')
    .replace(/@/g, '[@]');
}

/** Reserved documentation ranges and names (RFC 5737, RFC 3849, RFC 2606/6761). Fixture guard. */
export function isReservedDocumentationValue(value: string): boolean {
  const v = value.toLowerCase();
  const reservedIp = (x: string) => /^192\.0\.2\.\d{1,3}$|^198\.51\.100\.\d{1,3}$|^203\.0\.113\.\d{1,3}$/.test(x) || /^2001:db8:/.test(x);
  if (reservedIp(v)) return true;
  // URL or e-mail: the host part decides (a reserved IP host or a reserved name).
  const domain = v.includes('@') && !/^[a-z]+:\/\//.test(v) ? v.split('@')[1] ?? '' : v.replace(/^[a-z]+:\/\//, '').split(/[/?#]/)[0]!.replace(/^[^@]*@/, '').replace(/:\d+$/, '');
  if (reservedIp(domain)) return true;
  return /(^|\.)(example|invalid|test)$/.test(domain) || /(^|\.)example\.(com|net|org)$/.test(domain);
}

export { parseToken };

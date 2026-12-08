/**
 * Prepared projection for the F02 AI interface (`veritrace.f02.ai_projection.v1`). F03.01, Priority 4.
 *
 * Source: feature/veritrace-f02-ai-integration @ fa9b4ca1e85147b1796544dba7e382bcf40bc266,
 * product/src/veritrace_ai/projection.py (`to_frontend`) and docs/cloud/package-f/f02/F02_FRONTEND_PROJECTION_CONTRACTS.md.
 *
 * STATUS: decoder and display rules only. F02 publishes the projection as a tested library contract; its HTTP routes
 * (`GET /api/v1/ai/results/{job}` and others, F02_DATABASE_AND_API_REQUIREMENTS.md §3) are requirements, not served
 * routes. No endpoint binding exists and DASH-08 stays BACKEND_UNAVAILABLE with an explicit unavailable state. No
 * response is fabricated: the contract tests use projections produced by F02's own code and fixtures.
 *
 * Rules carried from F02 §1/§4: runtime classes stay visually distinct; banners are shown verbatim and cannot be
 * dismissed; NO_MODEL_EXECUTED is an explicit status, never an empty success; AI text is untrusted data rendered as
 * text; WITHHELD findings show only a count and a reason; AI fields are never turned into trust or risk scores.
 */
import { arr, bool, code, int, literal, nullable, num, obj, opt, sha256hex, str, type Decoded, type Decoder } from './decode';
import type { Tone } from '../../domain/status';

export const F02_PROJECTION_SCHEMA = 'veritrace.f02.ai_projection.v1';
export const RUNTIME_LABELS = ['LIVE_MODEL', 'RULE_BASED', 'EXTRACTIVE_FALLBACK_NOT_LLM', 'TEST_FIXTURE_NOT_LIVE', 'NO_MODEL_EXECUTED'] as const;
export type RuntimeLabel = (typeof RUNTIME_LABELS)[number];

const Citation = obj({ evidenceId: str, evidenceVersion: str, start: int, end: int, verified: bool });
const Withheld = obj({ id: str, class: literal('WITHHELD'), badge: str, reason: opt(str) });
const Visible = obj({
  id: str, class: literal('EVIDENCE_SUPPORTED_FACT', 'TEXTUAL_ASSERTION', 'MODEL_INTERPRETATION'), badge: str, producer: code, text: opt(str),
  entityType: opt(str), predicate: opt(str),
  assertion: nullable(obj({ status: opt(code), polarity: opt(code), certainty: opt(code), attribution: opt(str) })),
  citations: arr(Citation, 500), features: arr(obj({ name: str, value: num }), 500),
});
export type AiFinding = ({ withheld: true } & Decoded<typeof Withheld>) | ({ withheld: false } & Decoded<typeof Visible>);
const Finding: Decoder<AiFinding> = (v, p) => {
  const c = (v as { class?: unknown } | null)?.class;
  return c === 'WITHHELD' ? { withheld: true, ...Withheld(v, p) } : { withheld: false, ...Visible(v, p) };
};

export const AiProjection = obj({
  schema: literal(F02_PROJECTION_SCHEMA), resultDigest: sha256hex, jobId: str, discipline: literal('ML', 'NLP', 'LLM'), jobState: code,
  runtimeLabel: literal(...RUNTIME_LABELS), banners: arr(str, 16), model: obj({ id: str, version: str }),
  confidence: nullable(obj({ value: num, semantics: literal('CALIBRATED_PROBABILITY', 'ANOMALY_SCORE_NOT_PROBABILITY'), calibrated: bool })),
  evidenceState: code,
  humanReview: obj({ required: bool, reasons: arr(code, 32), priority: opt(code), consequential: opt(bool) }),
  protectedIntegrity: arr(obj({ evidenceId: opt(str), kind: opt(code), outcome: opt(code) }), 200),
  findings: arr(Finding, 1000), limitations: arr(str, 64), authority: str,
});
export type AiProjection = Decoded<typeof AiProjection>;

/** Display class per runtime label. Only LIVE_MODEL may say a model ran; nothing here uses the verified tone. */
export const RUNTIME: Readonly<Record<RuntimeLabel, { label: string; tone: Tone; modelRan: boolean }>> = {
  LIVE_MODEL: { label: 'Model executed (laboratory)', tone: 'info', modelRan: true },
  RULE_BASED: { label: 'Deterministic rules — no learned model', tone: 'neutral', modelRan: false },
  EXTRACTIVE_FALLBACK_NOT_LLM: { label: 'Extractive fallback — not LLM output', tone: 'uncertain', modelRan: false },
  TEST_FIXTURE_NOT_LIVE: { label: 'Test fixture — not live intelligence', tone: 'uncertain', modelRan: false },
  NO_MODEL_EXECUTED: { label: 'No AI model ran — runtime unavailable', tone: 'unavailable', modelRan: false },
};

export interface AiView {
  runtime: (typeof RUNTIME)[RuntimeLabel];
  banners: readonly string[];
  provisional: boolean;
  unavailable: boolean;
  withheldCount: number;
  withheldReasons: string[];
  visible: Array<Extract<AiFinding, { withheld: false }>>;
  confidenceText: string;
}

/** Presentation model; never derives a trust or risk score from AI fields. */
export function aiView(p: AiProjection): AiView {
  const withheld = p.findings.filter((f): f is Extract<AiFinding, { withheld: true }> => f.withheld);
  const unavailable = p.runtimeLabel === 'NO_MODEL_EXECUTED';
  return {
    runtime: RUNTIME[p.runtimeLabel],
    banners: p.banners,
    provisional: p.humanReview.required && p.jobState !== 'REVIEWED',
    unavailable,
    withheldCount: withheld.length,
    withheldReasons: [...new Set(withheld.map((w) => w.reason ?? 'not stated'))],
    visible: p.findings.filter((f): f is Extract<AiFinding, { withheld: false }> => !f.withheld),
    confidenceText: p.confidence === null ? 'No confidence value (none is produced for this discipline or runtime)'
      : `${p.confidence.semantics === 'ANOMALY_SCORE_NOT_PROBABILITY' ? 'Anomaly score (not a probability)' : `Probability${p.confidence.calibrated ? ' (calibrated)' : ' (not calibrated)'}`}: ${p.confidence.value.toFixed(4)}`,
  };
}

/** The HTTP route the console would bind once F02 is served (requirement, not a published route). */
export const F02_PENDING_ROUTE = 'GET /api/v1/ai/results/{job} (F02_DATABASE_AND_API_REQUIREMENTS.md §3; not served)';

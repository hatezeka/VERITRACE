"""IN-06 evidence-grounded AI result envelope (``veritrace.f02.ai_result.v1``) and independent validator.

One envelope shape is shared by ML (M18), NLP (M19) and LLM/RAG (M20) results so that downstream
consumers (M21, M23, F03 frontend) can treat every AI output uniformly while the discipline stays
explicit. The discipline-native result (``veritrace.b01.result.v1``, ``veritrace.b02.nlp_result.v1``,
``veritrace.b03.intelligence_result.v1``) is referenced by schema and digest, never replaced.

IN-06 obligations implemented as fields (directive section 28):
  model and version ................ ``model``
  input references ................. ``inputRefs``
  evidence references / passages ... ``findings[].supports`` (SPAN, FEATURE or PROTECTED_CHECK)
  confidence or uncertainty ........ ``confidence``, ``uncertainty``
  known limitations ................ ``limitations``
  decision policy .................. ``decisionPolicy``
  human review requirement ......... ``humanReview``
  fact vs interpretation ........... ``findings[].findingClass``
  missing / contradictory evidence . ``evidenceState``

No chain-of-thought or internal model reasoning is recorded: explanations are evidence attribution
and documented decision factors only.

``validate_result`` is deliberately independent of the producers: services call it before a result
can leave RUNNING, and the tests call it on every produced result.
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Iterable, Mapping, Sequence

SCHEMA = "veritrace.f02.ai_result.v1"
CANONICAL_JSON = "veritrace.f02.cjson.v1 (UTF-8 JSON, sorted keys, compact separators)"

DISCIPLINES = ("ML", "NLP", "LLM")
JOB_STATES = ("REQUESTED", "QUEUED", "RUNNING", "RESULT_READY", "REVIEWED", "ABSTAINED", "FAILED",
              "UNAVAILABLE", "CANCELLED")
# SM-12 allowed transitions (docs/product/STATE_MACHINE_SPECIFICATION.md, SM-12).
SM12_TRANSITIONS: dict[str, frozenset[str]] = {
    "REQUESTED": frozenset({"QUEUED", "ABSTAINED", "CANCELLED"}),
    "QUEUED": frozenset({"RUNNING", "CANCELLED"}),
    "RUNNING": frozenset({"RESULT_READY", "ABSTAINED", "FAILED", "UNAVAILABLE", "CANCELLED"}),
    "RESULT_READY": frozenset({"REVIEWED", "CANCELLED"}),
}
TERMINAL_STATES = frozenset({"REVIEWED", "ABSTAINED", "FAILED", "UNAVAILABLE", "CANCELLED"})

# Package C outcome vocabulary (Engine K), used unchanged for protected deterministic results.
INTEGRITY_OUTCOMES = ("VALID", "INVALID", "UNTRUSTED", "MISSING", "UNAVAILABLE", "INDETERMINATE", "NOT_APPLICABLE")
BLOCKING_OUTCOMES = frozenset({"INVALID", "UNTRUSTED"})

RUNTIME_CLASSES = (
    "GENUINE_MODEL",            # an actual trained or pretrained model was executed
    "DETERMINISTIC_RULES",      # rule or dictionary extraction, no learned model
    "EXTRACTIVE_FALLBACK_NOT_LLM",  # B03 extractive comparator, labelled; not a language model
    "TEST_FIXTURE",             # scripted/simulated provider or synthetic-only model; never product evidence
    "UNAVAILABLE",              # no model executed
)
TRAINING_DATA_CLASSES = ("SYNTHETIC", "LICENSED_PUBLIC", "TENANT_DATA", "NOT_APPLICABLE", "UNKNOWN")
FINDING_CLASSES = (
    "EVIDENCE_SUPPORTED_FACT",  # verbatim-verified against an approved source span; still not cryptographic proof
    "TEXTUAL_ASSERTION",        # a source says so; unverified
    "MODEL_INTERPRETATION",     # model-generated inference, score or relation; requires review
    "WITHHELD",                 # produced but withheld (unsupported, off-scope, integrity-failed, invalid)
)
PRODUCERS = ("MODEL", "RULES", "EXTRACTIVE_FALLBACK_NOT_LLM", "PROTECTED_CHECK")
SUPPORT_KINDS = ("SPAN", "FEATURE", "PROTECTED_CHECK")
EVIDENCE_STATES = ("SUPPORTED", "INSUFFICIENT", "UNAVAILABLE", "CONTRADICTORY", "UNVERIFIED", "INTEGRITY_FAILED",
                   "NOT_APPLICABLE")
CONFIDENCE_SEMANTICS = (
    "CALIBRATED_PROBABILITY",          # cohort-specific calibrated probability in [0, 1]
    "UNCALIBRATED_CLASSIFIER_SCORE",   # classifier output that is not a calibrated probability
    "ANOMALY_SCORE_NOT_PROBABILITY",   # novelty/anomaly score (Isolation Forest, robust MAD)
    "RULE_PRIOR_UNCALIBRATED",         # B02 rule/dictionary prior
    "NONE",                            # no numeric confidence (mandatory for LLM output)
)
AUTHORITY = "ADVISORY_ONLY"
PROOF_AUTHORITY = "NONE"


class EnvelopeError(ValueError):
    """Raised when a producer attempts to publish an envelope that violates IN-06 invariants."""

    def __init__(self, violations: Sequence[str]):
        super().__init__("; ".join(violations))
        self.violations = tuple(violations)


def canonical_json(value: Any) -> bytes:
    def default(o: Any) -> Any:
        raise TypeError(f"not JSON-serialisable: {type(o).__name__}")

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
                      default=default).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_DIGEST_EXCLUDED = ("resultDigest", "timing")


def result_digest(result: Mapping[str, Any]) -> str:
    """SHA-256 over canonical JSON excluding ``resultDigest`` and ``timing`` (non-deterministic)."""
    return sha256_hex(canonical_json({k: v for k, v in result.items() if k not in _DIGEST_EXCLUDED}))


def span_support(evidence_id: str, evidence_version: int | str, text: str, start: int, end: int, *,
                 byte_start: int | None = None, byte_end: int | None = None, role: str = "SUPPORTS",
                 encoded: bytes | None = None) -> dict:
    """Build a SPAN support and verify it against the given source text (independent of the producer).

    ``encoded`` may carry ``text.encode("utf-8")`` precomputed once per document; without it the text is
    encoded per call, which is O(len(text)) per span."""
    ok = isinstance(start, int) and isinstance(end, int) and 0 <= start < end <= len(text)
    quote = text[start:end] if ok else ""
    sup = {"kind": "SPAN", "evidenceId": evidence_id, "evidenceVersion": str(evidence_version), "start": start,
           "end": end, "quoteSha256": sha256_hex(quote.encode("utf-8")) if ok else None, "verified": bool(ok),
           "role": role}
    if byte_start is not None and byte_end is not None:
        b = encoded if encoded is not None else text.encode("utf-8")
        sup["byteStart"], sup["byteEnd"] = byte_start, byte_end
        byte_ok = False
        if ok and isinstance(byte_start, int) and isinstance(byte_end, int) and 0 <= byte_start < byte_end <= len(b):
            try:  # a byte range that splits a multi-byte character is simply not a valid support
                byte_ok = b[byte_start:byte_end].decode("utf-8", "strict") == quote
            except UnicodeDecodeError:
                byte_ok = False
        sup["verified"] = bool(ok and byte_ok)
    return sup


def feature_support(name: str, value: float, reference: Mapping[str, Any] | None = None) -> dict:
    return {"kind": "FEATURE", "feature": name, "value": value, "reference": dict(reference or {}),
            "note": "descriptive deviation from training statistics; not causal attribution"}


def check_support(check_id: str, evidence_id: str, kind: str, outcome: str) -> dict:
    return {"kind": "PROTECTED_CHECK", "checkId": check_id, "evidenceId": evidence_id, "checkKind": kind,
            "outcome": outcome}


def build_result(*, discipline: str, capability: str, tenant_id: str, job_id: str, requested_by: str,
                 state_history: Sequence[str], model: Mapping[str, Any], input_refs: Sequence[Mapping[str, Any]],
                 findings: Sequence[Mapping[str, Any]], confidence: Mapping[str, Any],
                 uncertainty: Mapping[str, Any], limitations: Sequence[str], decision_policy: Mapping[str, Any],
                 human_review: Mapping[str, Any], evidence_state: str, protected_integrity: Sequence[Mapping[str, Any]],
                 native: Mapping[str, Any], reason_codes: Sequence[str] = (), review: Mapping[str, Any] | None = None,
                 timing: Mapping[str, Any] | None = None) -> dict:
    result = {
        "schema": SCHEMA,
        "discipline": discipline,
        "capability": capability,
        "tenantId": tenant_id,
        "jobId": job_id,
        "requestedBy": requested_by,
        "jobState": state_history[-1],
        "stateHistory": list(state_history),
        "model": dict(model),
        "inputRefs": [dict(r) for r in input_refs],
        "findings": [dict(f) for f in findings],
        "confidence": dict(confidence),
        "uncertainty": dict(uncertainty),
        "limitations": list(limitations),
        "decisionPolicy": dict(decision_policy),
        "humanReview": dict(human_review),
        "evidenceState": evidence_state,
        "protectedIntegrity": [dict(p) for p in protected_integrity],
        "native": dict(native),
        "reasonCodes": sorted(set(reason_codes)),
        "review": dict(review) if review else None,
        "authority": AUTHORITY,
        "integrityOverride": False,
        "proofAuthority": PROOF_AUTHORITY,
        "canonicalJson": CANONICAL_JSON,
    }
    if timing is not None:
        result["timing"] = dict(timing)
    result["resultDigest"] = result_digest(result)
    return result


def seal(result: dict) -> dict:
    """Recompute the digest after an authorized append (review). Validation runs separately."""
    result["resultDigest"] = result_digest(result)
    return result


# --------------------------------------------------------------------------- validator


_REQUIRED = ("schema", "discipline", "capability", "tenantId", "jobId", "requestedBy", "jobState", "stateHistory",
             "model", "inputRefs", "findings", "confidence", "uncertainty", "limitations", "decisionPolicy",
             "humanReview", "evidenceState", "protectedIntegrity", "native", "reasonCodes", "authority",
             "integrityOverride", "proofAuthority", "resultDigest")


def _history_ok(hist: Sequence[str]) -> bool:
    if not hist or hist[0] != "REQUESTED":
        return False
    for a, b in zip(hist, hist[1:]):
        if b not in SM12_TRANSITIONS.get(a, frozenset()):
            return False
    return True


def validate_result(result: Any, *, sources: Mapping[tuple[str, str], str] | None = None) -> list[str]:
    """Return IN-06 violations (empty list when valid).

    ``sources`` maps (evidenceId, evidenceVersion) to the exact source text the caller is authorized to
    read; when supplied every SPAN support is re-verified against it.
    """
    v: list[str] = []
    if not isinstance(result, Mapping):
        return ["V-01:NOT_AN_OBJECT"]
    missing = [k for k in _REQUIRED if k not in result]
    if missing:
        return [f"V-01:MISSING_FIELDS:{','.join(missing)}"]
    if result["schema"] != SCHEMA:
        v.append("V-01:SCHEMA")
    disc = result["discipline"]
    if disc not in DISCIPLINES:
        v.append("V-03:DISCIPLINE")
    if result["authority"] != AUTHORITY or result["integrityOverride"] is not False \
            or result["proofAuthority"] != PROOF_AUTHORITY:
        v.append("V-02:AUTHORITY")
    model = result["model"]
    if not isinstance(model, Mapping) or model.get("kind") != disc:
        v.append("V-03:MODEL_KIND")
    runtime = model.get("runtime") if isinstance(model, Mapping) else None
    if runtime not in RUNTIME_CLASSES:
        v.append("V-03:RUNTIME_CLASS")
    for f in ("modelId", "version"):
        if not isinstance(model, Mapping) or not isinstance(model.get(f), str) or not model.get(f):
            v.append(f"V-03:MODEL_{f.upper()}")
    if isinstance(model, Mapping) and model.get("trainingData") not in TRAINING_DATA_CLASSES:
        v.append("V-03:TRAINING_DATA_CLASS")

    hist = result["stateHistory"]
    if result["jobState"] not in JOB_STATES or not isinstance(hist, list) or not _history_ok(hist) \
            or hist[-1] != result["jobState"]:
        v.append("V-04:SM12_HISTORY")

    tenant = result["tenantId"]
    inputs = {(r.get("evidenceId"), str(r.get("evidenceVersion"))) for r in result["inputRefs"]
              if isinstance(r, Mapping)}
    if any(not isinstance(r, Mapping) or r.get("tenantId") != tenant for r in result["inputRefs"]):
        v.append("V-12:INPUT_TENANT_SCOPE")

    blocked = {p.get("evidenceId") for p in result["protectedIntegrity"]
               if isinstance(p, Mapping) and p.get("outcome") in BLOCKING_OUTCOMES}
    for p in result["protectedIntegrity"]:
        if not isinstance(p, Mapping) or p.get("outcome") not in INTEGRITY_OUTCOMES:
            v.append("V-09:PROTECTED_OUTCOME_VOCABULARY")
            break

    has_interp = False
    for i, f in enumerate(result["findings"]):
        if not isinstance(f, Mapping):
            v.append(f"V-05:FINDING_{i}:NOT_OBJECT")
            continue
        cls, prod = f.get("findingClass"), f.get("producer")
        if cls not in FINDING_CLASSES:
            v.append(f"V-05:FINDING_{i}:CLASS")
        if prod not in PRODUCERS:
            v.append(f"V-05:FINDING_{i}:PRODUCER")
        if prod == "MODEL" and runtime not in ("GENUINE_MODEL", "TEST_FIXTURE"):
            v.append(f"V-10:FINDING_{i}:MODEL_OUTPUT_WITHOUT_MODEL")
        if cls == "MODEL_INTERPRETATION":
            has_interp = True
        sups = f.get("supports") or []
        spans = [s for s in sups if isinstance(s, Mapping) and s.get("kind") == "SPAN"]
        for s in sups:
            if not isinstance(s, Mapping) or s.get("kind") not in SUPPORT_KINDS:
                v.append(f"V-06:FINDING_{i}:SUPPORT_KIND")
        for s in spans:
            key = (s.get("evidenceId"), str(s.get("evidenceVersion")))
            if key not in inputs:
                v.append(f"V-06:FINDING_{i}:SPAN_OUTSIDE_INPUTS")
            st, en = s.get("start"), s.get("end")
            if not (isinstance(st, int) and isinstance(en, int) and 0 <= st < en):
                v.append(f"V-06:FINDING_{i}:SPAN_BOUNDS")
                continue
            if sources is not None:
                text = sources.get(key)
                if text is None or en > len(text) \
                        or sha256_hex(text[st:en].encode("utf-8")) != s.get("quoteSha256"):
                    v.append(f"V-06:FINDING_{i}:SPAN_NOT_IN_SOURCE")
        if cls == "EVIDENCE_SUPPORTED_FACT":
            if not any(s.get("verified") is True for s in spans):
                v.append(f"V-05:FINDING_{i}:FACT_WITHOUT_VERIFIED_SPAN")
            if any(s.get("evidenceId") in blocked for s in spans):
                v.append(f"V-09:FINDING_{i}:FACT_CITES_INTEGRITY_FAILED_EVIDENCE")
            if prod == "MODEL" and disc == "ML":
                v.append(f"V-05:FINDING_{i}:ML_SCORE_AS_FACT")

    conf = result["confidence"]
    sem = conf.get("semantics") if isinstance(conf, Mapping) else None
    val = conf.get("value") if isinstance(conf, Mapping) else None
    if sem not in CONFIDENCE_SEMANTICS:
        v.append("V-08:CONFIDENCE_SEMANTICS")
    if disc == "LLM" and (val is not None or sem != "NONE"):
        v.append("V-07:LLM_NUMERIC_CONFIDENCE")
    if val is not None and (isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val)):
        v.append("V-08:CONFIDENCE_VALUE")
    if sem == "CALIBRATED_PROBABILITY":
        if conf.get("calibrated") is not True or val is None or not 0.0 <= float(val) <= 1.0:
            v.append("V-08:CALIBRATED_PROBABILITY")
        if not conf.get("calibrationRef"):
            v.append("V-08:CALIBRATION_REF_MISSING")
    elif isinstance(conf, Mapping) and conf.get("calibrated") is True:
        v.append("V-08:CALIBRATED_FLAG_WITHOUT_PROBABILITY")

    hr = result["humanReview"]
    if not isinstance(hr, Mapping) or not isinstance(hr.get("required"), bool):
        v.append("V-11:HUMAN_REVIEW_SHAPE")
    else:
        if has_interp and not hr["required"]:
            v.append("V-11:INTERPRETATION_WITHOUT_REVIEW")
        if blocked and not hr["required"]:
            v.append("V-09:INTEGRITY_FAILURE_WITHOUT_REVIEW")
        if hr.get("consequential") and not hr["required"]:
            v.append("V-11:CONSEQUENTIAL_WITHOUT_REVIEW")
    if result["evidenceState"] not in EVIDENCE_STATES:
        v.append("V-05:EVIDENCE_STATE")
    if blocked and result["evidenceState"] == "SUPPORTED":
        v.append("V-09:SUPPORTED_DESPITE_INTEGRITY_FAILURE")

    if result["jobState"] == "REVIEWED":
        rv = result.get("review")
        if not isinstance(rv, Mapping) or not rv.get("reviewer") or rv.get("reviewer") == result["requestedBy"]:
            v.append("V-14:REVIEW_SEPARATION")
    if result["resultDigest"] != result_digest(result):
        v.append("V-13:DIGEST")
    return v


def require_valid(result: Mapping[str, Any], *, sources: Mapping[tuple[str, str], str] | None = None) -> None:
    errs = validate_result(result, sources=sources)
    if errs:
        raise EnvelopeError(errs)


def iter_spans(result: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    for f in result.get("findings", []):
        for s in f.get("supports") or []:
            if s.get("kind") == "SPAN":
                yield s

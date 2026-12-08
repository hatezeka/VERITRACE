"""Strict, model-independent parser for structured model output.

Rejects: non-JSON, multiple objects, duplicate keys, unknown fields (including
any tool-call / action / command fields), wrong types, oversize output, too
many claims or citations, and non-finite numbers.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from .contracts import SCHEMA_MODEL_OUTPUT, AnalysisLimits, ClaimKind, ValidationError

_TOP = {"schema", "answerStatus", "abstentionReason", "claims", "conflictsNoted", "limitations", "nextSteps"}
_CLAIM = {"claimId", "kind", "text", "citations", "modelUncertainty"}
_CIT = {"evidenceLabel", "chunkId", "documentId", "documentVersion", "quote", "start", "end"}
_CONFLICT = {"description", "evidenceLabels"}
_ACTION_KEYS = re.compile(r"(tool|function|action|command|exec|shell|call|request|url|http)", re.IGNORECASE)
_FENCE = re.compile(r"^\s*```(?:json)?\s*\n(.*)\n\s*```\s*$", re.DOTALL)
UNCERTAINTY = {"LOW", "MEDIUM", "HIGH", "UNSTATED"}


@dataclass(frozen=True)
class CitationRef:
    evidence_label: str
    chunk_id: str
    document_id: str
    document_version: int
    quote: str
    start: int | None
    end: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidenceLabel": self.evidence_label,
            "chunkId": self.chunk_id,
            "documentId": self.document_id,
            "documentVersion": self.document_version,
            "quote": self.quote,
            "start": self.start,
            "end": self.end,
        }


@dataclass(frozen=True)
class ModelClaim:
    claim_id: str
    kind: ClaimKind
    text: str
    citations: tuple[CitationRef, ...]
    model_uncertainty: str


@dataclass(frozen=True)
class ModelOutput:
    answer_status: str
    abstention_reason: str | None
    claims: tuple[ModelClaim, ...]
    conflicts_noted: tuple[dict[str, Any], ...]
    limitations: tuple[str, ...]
    next_steps: tuple[str, ...]


def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValidationError("DUPLICATE_KEY", k)
        out[k] = v
    return out


def _reject_constant(name: str) -> Any:
    raise ValidationError("NON_FINITE_NUMBER", name)


def _str(v: Any, code: str, max_len: int, allow_empty: bool = False) -> str:
    if not isinstance(v, str) or (not allow_empty and not v.strip()) or len(v) > max_len:
        raise ValidationError(code)
    return v


def _int_or_none(v: Any, code: str) -> int | None:
    if v is None:
        return None
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise ValidationError(code)
    return v


def _check_keys(obj: Any, allowed: set[str], where: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ValidationError("NOT_OBJECT", where)
    extra = set(obj) - allowed
    if extra:
        if any(_ACTION_KEYS.search(k) for k in extra):
            raise ValidationError("ACTION_REQUEST_REJECTED", f"{where}: {sorted(extra)}")
        raise ValidationError("UNKNOWN_FIELD", f"{where}: {sorted(extra)}")
    missing = allowed - set(obj)
    if missing:
        raise ValidationError("MISSING_FIELD", f"{where}: {sorted(missing)}")
    return obj


def parse_model_output(text: str, limits: AnalysisLimits | None = None) -> ModelOutput:
    limits = limits or AnalysisLimits()
    if not isinstance(text, str):
        raise ValidationError("OUTPUT_NOT_TEXT")
    if len(text.encode("utf-8")) > limits.max_model_output_bytes:
        raise ValidationError("OUTPUT_TOO_LARGE")
    m = _FENCE.match(text)
    body = m.group(1) if m else text
    try:
        obj = json.loads(body, object_pairs_hook=_no_dupes, parse_constant=_reject_constant)
    except ValidationError:
        raise
    except (ValueError, RecursionError):
        raise ValidationError("OUTPUT_NOT_JSON") from None
    top = _check_keys(obj, _TOP, "top")
    if top["schema"] != SCHEMA_MODEL_OUTPUT:
        raise ValidationError("SCHEMA_MISMATCH")
    status = top["answerStatus"]
    if status not in ("ANSWER", "ABSTAIN"):
        raise ValidationError("INVALID_ANSWER_STATUS")
    reason = top["abstentionReason"]
    if reason is not None:
        reason = _str(reason, "INVALID_ABSTENTION_REASON", 1000)
    if status == "ABSTAIN" and reason is None:
        raise ValidationError("ABSTENTION_WITHOUT_REASON")
    claims_raw = top["claims"]
    if not isinstance(claims_raw, list) or len(claims_raw) > limits.max_claims:
        raise ValidationError("INVALID_CLAIMS")
    if status == "ABSTAIN" and claims_raw:
        raise ValidationError("ABSTENTION_WITH_CLAIMS")
    claims = []
    ids: set[str] = set()
    for i, c in enumerate(claims_raw):
        c = _check_keys(c, _CLAIM, f"claims[{i}]")
        cid = _str(c["claimId"], "INVALID_CLAIM_ID", 64)
        if cid in ids:
            raise ValidationError("DUPLICATE_CLAIM_ID", cid)
        ids.add(cid)
        try:
            kind = ClaimKind(c["kind"])
        except ValueError:
            raise ValidationError("INVALID_CLAIM_KIND") from None
        ctext = _str(c["text"], "INVALID_CLAIM_TEXT", 2000)
        unc = c["modelUncertainty"]
        if unc not in UNCERTAINTY:
            raise ValidationError("INVALID_MODEL_UNCERTAINTY")
        cits_raw = c["citations"]
        if not isinstance(cits_raw, list) or len(cits_raw) > limits.max_citations_per_claim:
            raise ValidationError("INVALID_CITATIONS")
        cits = []
        for j, r in enumerate(cits_raw):
            r = _check_keys(r, _CIT, f"claims[{i}].citations[{j}]")
            ver = r["documentVersion"]
            if not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
                raise ValidationError("INVALID_CITATION_VERSION")
            cits.append(
                CitationRef(
                    evidence_label=_str(r["evidenceLabel"], "INVALID_CITATION_LABEL", 16),
                    chunk_id=_str(r["chunkId"], "INVALID_CITATION_CHUNK", 200),
                    document_id=_str(r["documentId"], "INVALID_CITATION_DOCUMENT", 128),
                    document_version=ver,
                    quote=_str(r["quote"], "INVALID_CITATION_QUOTE", 2000),
                    start=_int_or_none(r["start"], "INVALID_CITATION_START"),
                    end=_int_or_none(r["end"], "INVALID_CITATION_END"),
                )
            )
        claims.append(ModelClaim(cid, kind, ctext, tuple(cits), unc))
    conflicts = []
    if not isinstance(top["conflictsNoted"], list) or len(top["conflictsNoted"]) > 32:
        raise ValidationError("INVALID_CONFLICTS")
    for k, cf in enumerate(top["conflictsNoted"]):
        cf = _check_keys(cf, _CONFLICT, f"conflictsNoted[{k}]")
        labels = cf["evidenceLabels"]
        if not isinstance(labels, list) or not all(isinstance(x, str) and len(x) <= 16 for x in labels):
            raise ValidationError("INVALID_CONFLICT_LABELS")
        conflicts.append({"description": _str(cf["description"], "INVALID_CONFLICT_DESCRIPTION", 1000), "evidenceLabels": list(labels)})
    lims = top["limitations"]
    steps = top["nextSteps"]
    for name, arr in (("limitations", lims), ("nextSteps", steps)):
        if not isinstance(arr, list) or len(arr) > 16 or not all(isinstance(x, str) and 0 < len(x) <= 500 for x in arr):
            raise ValidationError(f"INVALID_{name.upper()}")
    return ModelOutput(status, reason, tuple(claims), tuple(conflicts), tuple(lims), tuple(steps))


MODEL_OUTPUT_JSON_SCHEMA_VERSION = "b03-model-output-json-schema-2"


def model_output_json_schema(limits: AnalysisLimits | None = None) -> dict[str, Any]:
    """JSON Schema mirror of :func:`parse_model_output` for schema-constrained decoding (B03.01 correction).

    It constrains *generation* only (llama.cpp grammar from schema). It is not
    a substitute for validation: every output is still parsed by the strict
    validator above, which remains the single acceptance authority. Rules the
    schema cannot express (ABSTAIN <=> reason and no claims, unique claim ids,
    byte limits) are enforced only by the validator.
    """

    limits = limits or AnalysisLimits()
    s = {"type": "string"}
    ni = {"type": ["integer", "null"]}
    cit = {"type": "object", "additionalProperties": False, "required": sorted(_CIT), "properties": {
        "evidenceLabel": s, "chunkId": s, "documentId": s, "documentVersion": {"type": "integer", "minimum": 1},
        "quote": {"type": "string", "minLength": 1}, "start": ni, "end": ni}}
    claim = {"type": "object", "additionalProperties": False, "required": sorted(_CLAIM), "properties": {
        "claimId": s, "kind": {"enum": [k.value for k in ClaimKind]}, "text": {"type": "string", "minLength": 1},
        "citations": {"type": "array", "items": cit, "maxItems": limits.max_citations_per_claim},
        "modelUncertainty": {"enum": sorted(UNCERTAINTY)}}}
    conflict = {"type": "object", "additionalProperties": False, "required": sorted(_CONFLICT), "properties": {
        "description": s, "evidenceLabels": {"type": "array", "items": s}}}
    common = {"schema": {"const": SCHEMA_MODEL_OUTPUT},
              "conflictsNoted": {"type": "array", "items": conflict, "maxItems": 32},
              "limitations": {"type": "array", "items": {"type": "string", "minLength": 1}, "maxItems": 16},
              "nextSteps": {"type": "array", "items": {"type": "string", "minLength": 1}, "maxItems": 16}}
    # v2: the ABSTAIN rule (non-empty reason, no claims) is expressed as one of two branches, because v1 (single
    # object, nullable reason) let the model emit ABSTAIN with a null reason on e2dev (B03.01.C development finding).
    # Property order (= generation order under llama.cpp grammars) puts the answer decision first.
    answer = {"type": "object", "additionalProperties": False, "required": sorted(_TOP), "properties": {
        "schema": common["schema"], "answerStatus": {"const": "ANSWER"}, "abstentionReason": {"type": "null"},
        "claims": {"type": "array", "items": claim, "maxItems": limits.max_claims},
        **{k: common[k] for k in ("conflictsNoted", "limitations", "nextSteps")}}}
    abstain = {"type": "object", "additionalProperties": False, "required": sorted(_TOP), "properties": {
        "schema": common["schema"], "answerStatus": {"const": "ABSTAIN"}, "abstentionReason": {"type": "string", "minLength": 1},
        "claims": {"type": "array", "maxItems": 0}, **{k: common[k] for k in ("conflictsNoted", "limitations", "nextSteps")}}}
    return {"anyOf": [answer, abstain]}

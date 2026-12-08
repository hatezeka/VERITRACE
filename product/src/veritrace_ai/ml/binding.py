"""F02.01 ML evidence binding (BR-F03-08 / GAP-F02-BR08-01): ``veritrace.f02.ml_evidence_binding.v1``.

An ML result must say exactly what it was computed from, without confusing its layers:

  sourceEvidence[]        the original evidence versions, with the SHA-256 of their stored bytes taken from the
                          **vault record** (authority), never from the caller's reference
  unit                    the B01 unit the model consumed (``unitDigest``: RFC 8785-style canonical JSON of the unit
                          as scored) and how it relates to the evidence (``derivation``: verified or not)
  featureRepresentation   the exact feature vector (``digest``: SHA-256 of the float64 little-endian row), its
                          feature schema version and the digest of the ordered feature names
  transformation          the identity of the unit-to-feature transformation and the trusted pipeline digest
  model                   model id, version, manifest and artifact digests
  inferenceConfiguration  decision policy identity, version, digest and threshold (``digest`` over the canonical
                          configuration)
  bindingDigest           SHA-256 over all of the above (canonical JSON, ``bindingDigest`` excluded)

The feature digest is a digest of *derived features*; it is never labelled, stored or projected as the digest of the
original evidence. Caller-supplied digests are only accepted when they agree with the vault record; a contradiction
refuses the inference. Evidence bytes, when supplied, are re-hashed and must match the vault record.
"""

from __future__ import annotations

import json
import re
from typing import Any, Mapping, Sequence

import numpy as np

from veritrace.errors import NotVisible

from ..contracts import canonical_json, sha256_hex

BINDING_SCHEMA = "veritrace.f02.ml_evidence_binding.v1"
FEATURE_ENCODING = "float64-le-row-major"
TRANSFORMATION_ID = "veritrace_b01.features.FeaturePipeline.transform_counts@8002504"
UNIT_JSON_V1 = "UNIT_JSON_V1"  # evidence bytes are the UTF-8 JSON of the unit (verifiable derivation)

# Binding profiles (F02.01.PUBLICATION). The historical profile exists only for published-F02 compatibility.
PROFILE_MANDATORY = "MANDATORY_EVIDENCE_BINDING"
PROFILE_HISTORICAL_COMPATIBILITY = "HISTORICAL_COMPATIBILITY_UNBOUND_PERMITTED"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

# refusal reasons (job FAILED, no findings)
EVIDENCE_BINDING_MISSING = "EVIDENCE_BINDING_MISSING"
INVALID_EVIDENCE_DIGEST = "INVALID_EVIDENCE_DIGEST"
CONTRADICTORY_EVIDENCE_DIGEST = "CONTRADICTORY_EVIDENCE_DIGEST"
EVIDENCE_BYTES_MISMATCH = "EVIDENCE_BYTES_MISMATCH"
UNIT_DERIVATION_MISMATCH = "UNIT_DERIVATION_MISMATCH"
UNSUPPORTED_UNIT_DERIVATION = "UNSUPPORTED_UNIT_DERIVATION"


class BindingError(ValueError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def feature_digest(row: np.ndarray) -> str:
    """SHA-256 of one feature row as IEEE-754 float64, little-endian. Deterministic across runs and platforms."""
    a = np.ascontiguousarray(np.asarray(row, dtype="<f8"))
    if a.ndim != 1 or not np.all(np.isfinite(a)):
        raise BindingError("NON_FINITE_FEATURES")
    return sha256_hex(a.tobytes())


def _key(r: Mapping) -> tuple[str, str]:
    return str(r.get("evidenceId")), str(r.get("evidenceVersion"))


def source_evidence(tenant_id: str, input_refs: Sequence[Mapping], evidence_records: Sequence[Mapping] | None,
                    evidence_contents: Mapping[str, bytes] | None = None) -> list[dict]:
    """Bind each input reference to its authoritative vault record. Raises BindingError or NotVisible."""
    if not input_refs or evidence_records is None:
        raise BindingError(EVIDENCE_BINDING_MISSING)
    records: dict[tuple[str, str], Mapping] = {}
    for rec in evidence_records:
        if str(rec.get("tenantId")) != tenant_id:
            raise NotVisible()  # uniform not-visible: a foreign record is never used or disclosed
        records[_key(rec)] = rec
    out = []
    for ref in input_refs:
        if str(ref.get("tenantId")) != tenant_id:
            raise NotVisible()
        rec = records.get(_key(ref))
        if rec is None:
            raise BindingError(EVIDENCE_BINDING_MISSING)
        digest = rec.get("sha256")
        if not isinstance(digest, str) or not _HEX64.match(digest):
            raise BindingError(INVALID_EVIDENCE_DIGEST)
        claimed = ref.get("sha256")
        if claimed is not None and claimed != digest:
            raise BindingError(CONTRADICTORY_EVIDENCE_DIGEST)
        authority = "VAULT_RECORD"
        content = (evidence_contents or {}).get(str(ref["evidenceId"]))
        if content is not None:
            if sha256_hex(bytes(content)) != digest:
                raise BindingError(EVIDENCE_BYTES_MISMATCH)
            authority = "VAULT_RECORD_AND_VERIFIED_BYTES"
        out.append({"evidenceId": str(ref["evidenceId"]), "evidenceVersion": str(ref["evidenceVersion"]),
                    "tenantId": tenant_id, "sha256": digest, "digestOf": "ORIGINAL_EVIDENCE_BYTES",
                    "authority": authority})
    return out


def unit_record(unit: Mapping, sources: list[dict], derivation: str | None,
                evidence_contents: Mapping[str, bytes] | None) -> dict:
    """The model-input record and its relation to the evidence; the unit is hashed exactly as scored."""
    try:
        udigest = sha256_hex(canonical_json(unit))
    except (TypeError, ValueError):
        udigest = None
    rec = {"schema": unit.get("schema") if isinstance(unit, Mapping) else None, "digest": udigest,
           "digestOf": "MODEL_INPUT_UNIT_CANONICAL_JSON",
           "derivation": {"id": derivation, "verified": False,
                          "status": "CALLER_SUPPLIED_UNIT_NOT_VERIFIED_AGAINST_EVIDENCE"}}
    if derivation is None:
        return rec
    if derivation != UNIT_JSON_V1:
        raise BindingError(UNSUPPORTED_UNIT_DERIVATION)
    if len(sources) != 1 or not evidence_contents or sources[0]["evidenceId"] not in evidence_contents:
        raise BindingError(EVIDENCE_BINDING_MISSING)
    try:
        derived = json.loads(bytes(evidence_contents[sources[0]["evidenceId"]]).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise BindingError(UNIT_DERIVATION_MISMATCH) from e
    as_scored = {k: v for k, v in unit.items() if k != "integrity_outcome"}  # protected value is added server-side
    if not isinstance(derived, dict) or canonical_json({k: v for k, v in derived.items() if k != "integrity_outcome"}) \
            != canonical_json(as_scored):
        raise BindingError(UNIT_DERIVATION_MISMATCH)
    rec["derivation"] = {"id": UNIT_JSON_V1, "verified": True, "status": "UNIT_EQUALS_EVIDENCE_JSON"}
    return rec


def build_binding(*, sources: list[dict], unit: dict, features: np.ndarray | None, feature_names: Sequence[str],
                  feature_schema: str, unit_schema: str, pipeline_sha256: str, engine: str, model: Mapping[str, Any],
                  inference_config: Mapping[str, Any]) -> dict:
    if features is not None:
        fr = {"digest": feature_digest(features), "digestOf": "DERIVED_FEATURE_VECTOR_NOT_EVIDENCE",
              "encoding": FEATURE_ENCODING, "dimension": int(np.asarray(features).shape[0]),
              "schemaVersion": feature_schema, "featureNamesDigest": sha256_hex(canonical_json(list(feature_names))),
              "status": "COMPUTED"}
    else:
        fr = {"digest": None, "digestOf": "DERIVED_FEATURE_VECTOR_NOT_EVIDENCE", "encoding": FEATURE_ENCODING,
              "dimension": None, "schemaVersion": feature_schema, "featureNamesDigest": None,
              "status": "NOT_COMPUTED_UNIT_NOT_SCORED"}
    cfg = dict(inference_config)
    body = {
        "schema": BINDING_SCHEMA,
        "sourceEvidence": sources,
        "unit": unit,
        "featureRepresentation": fr,
        "transformation": {"id": TRANSFORMATION_ID, "unitSchema": unit_schema, "featurePipelineSha256": pipeline_sha256,
                           "engine": engine},
        "model": dict(model),
        "inferenceConfiguration": {**cfg, "digest": sha256_hex(canonical_json(cfg))},
    }
    body["bindingDigest"] = sha256_hex(canonical_json(body))
    return body


def verify_binding(binding: Mapping) -> list[str]:
    """Structural and digest check of a stored binding (used before persistence and by consumers)."""
    errs = []
    if not isinstance(binding, Mapping) or binding.get("schema") != BINDING_SCHEMA:
        return ["BINDING_SCHEMA"]
    body = {k: v for k, v in binding.items() if k != "bindingDigest"}
    if sha256_hex(canonical_json(body)) != binding.get("bindingDigest"):
        errs.append("BINDING_DIGEST")
    srcs = binding.get("sourceEvidence") or []
    if not srcs:
        errs.append("SOURCE_EVIDENCE_MISSING")
    for s in srcs:
        if not _HEX64.match(str(s.get("sha256"))) or s.get("digestOf") != "ORIGINAL_EVIDENCE_BYTES":
            errs.append("SOURCE_DIGEST")
    fr = binding.get("featureRepresentation") or {}
    if fr.get("digestOf") != "DERIVED_FEATURE_VECTOR_NOT_EVIDENCE":
        errs.append("FEATURE_DIGEST_LABEL")
    if fr.get("digest") is not None and fr.get("digest") in {s.get("sha256") for s in srcs}:
        errs.append("FEATURE_DIGEST_EQUALS_EVIDENCE_DIGEST")
    cfg = {k: v for k, v in (binding.get("inferenceConfiguration") or {}).items() if k != "digest"}
    if sha256_hex(canonical_json(cfg)) != (binding.get("inferenceConfiguration") or {}).get("digest"):
        errs.append("INFERENCE_CONFIGURATION_DIGEST")
    return errs

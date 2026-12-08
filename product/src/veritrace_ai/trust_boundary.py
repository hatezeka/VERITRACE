"""Typed AI-to-trust boundary (P32 preparation; IF-27 input side; Engine I ``ModelAssessment``).

Engine I (Package C, ``veritrace_c03.trust``, research/veritrace-mathematics@abc5b7a, owned by F01/P32) accepts
ML, NLP and LLM outputs only as typed, labelled INPUTS that are recorded and can never change integrity (I),
authenticity (A), completeness (C) or reliability (R) - nor quality (Q), the proof gate or the
interpretation. This module:
  * maps an IN-06 envelope to the exact Engine I ``ModelAssessment`` fields (no new fields, no aggregate score);
  * refuses mappings Engine I forbids (numeric LLM confidence; an anomaly score passed as a probability);
  * evaluates T(e,p) twice - without and with the model inputs - and raises ``NoncompensationViolation`` if any
    of I, A, C, R, Q, U state, their rule IDs, the proof gate, the interpretation or the unresolved set differ.

Engine I is not part of the product tree. ``load_engine_i`` imports it from ``VERITRACE_ENGINE_I_SRC``
(``<c02/src>:<c03/src>`` of the mathematics branch) on top of the product's ``veritrace_math``; when absent the
boundary reports ``ENGINE_I_UNAVAILABLE`` and nothing is evaluated (no substitute engine is used).

Known blocker (recorded, not worked around): the reference Engine I accepts only ``synthetic=True`` model
inputs ("this prototype accepts only clearly identified synthetic model outputs"). Outputs of genuine models or
deterministic extractors on real evidence are therefore REJECTED_BY_ENGINE_I_REFERENCE until P32 approves a
model-input contract (OD-I-8).
"""

from __future__ import annotations

import dataclasses
import importlib
import os
import sys
from types import ModuleType
from typing import Mapping

BOUNDARY_VERSION = "f02-trust-boundary/0.1.0"
ENV_VAR = "VERITRACE_ENGINE_I_SRC"


class EngineIUnavailable(RuntimeError):
    pass


class NoncompensationViolation(AssertionError):
    pass


def load_engine_i() -> ModuleType:
    paths = [p for p in os.environ.get(ENV_VAR, "").split(os.pathsep) if p]
    if not paths:
        raise EngineIUnavailable(f"{ENV_VAR} not set")
    for p in reversed(paths):
        if p not in sys.path:
            sys.path.append(p)  # appended: the product's veritrace_math keeps precedence
    try:
        return importlib.import_module("veritrace_c03.trust")
    except ImportError as exc:
        raise EngineIUnavailable(f"Engine I import failed: {exc}") from None


def _id(s: str) -> str:
    s = "".join(ch if 0x20 <= ord(ch) != 0x7F else "?" for ch in str(s))
    return s[:200] or "-"


def to_model_assessment(engine: ModuleType, result: Mapping) -> dict:
    """Return {status, reason?, assessment?, fields} for one IN-06 envelope."""
    disc = result["discipline"]
    model = result["model"]
    conf = result["confidence"]
    synthetic = model.get("trainingData") == "SYNTHETIC" or model.get("runtime") == "TEST_FIXTURE"
    ref = _id(f"{model['modelId']}@{model['version']}")
    claims: tuple[str, ...]
    if disc == "ML":
        native = result["native"].get("result", {})
        calibrated = conf.get("semantics") == "CALIBRATED_PROBABILITY"
        output_kind = "calibrated_probability" if calibrated else "anomaly_score"
        value = conf.get("value")
        claims = (_id(f"ML_STATE:{native.get('state')}"),)
        text = None
    elif disc == "NLP":
        output_kind, value, calibrated = "textual_extraction", None, False
        claims = tuple(sorted({_id(f"{f.get('entityType') or f.get('predicate')}:{f['assertion']['status']}")
                               for f in result["findings"] if f["findingClass"] != "WITHHELD" and "assertion" in f}))[:64]
        text = None
    else:
        if conf.get("value") is not None:
            return {"status": "REFUSED_BY_BOUNDARY", "reason": "LLM_NUMERIC_CONFIDENCE"}
        output_kind, value, calibrated = "grounded_explanation", None, False
        claims = tuple(_id(f["findingId"]) for f in result["findings"] if f["findingClass"] != "WITHHELD")[:64]
        text = _id(f"outcome={result['native']['result'].get('outcome')};evidenceState={result['evidenceState']}")
    if result["evidenceState"] == "INTEGRITY_FAILED":
        claims = claims + ("EVIDENCE_INTEGRITY_FAILED_INPUT",)
    fields = {"kind": disc, "model_ref": ref, "output_kind": output_kind, "value": value, "calibrated": calibrated,
              "synthetic": synthetic, "asserted_claims": claims, "text": text}
    try:
        ma = engine.ModelAssessment(engine.ModelKind(disc), ref, output_kind, value, calibrated, synthetic, claims, text)
    except Exception as exc:  # Engine I ValidationError
        return {"status": "REJECTED_BY_ENGINE_I_REFERENCE", "reason": str(exc), "fields": fields}
    return {"status": "MAPPED", "assessment": ma, "fields": fields}


def _projection(engine: ModuleType, a) -> dict:
    return {"dimensions": {d.value: (a.dimensions[d].state.value, tuple(a.dimensions[d].rules)) for d in engine.Dim},
            "proofGate": a.proof_gate, "interpretation": a.interpretation, "unresolved": tuple(a.unresolved_required)}


def evaluate_with_models(engine: ModuleType, trust_input, policy, results: list[Mapping]) -> dict:
    """Evaluate T(e,p) without and with the AI inputs and prove noncompensation for this snapshot."""
    mapped, rejected = [], []
    for r in results:
        if r["tenantId"] != trust_input.tenant:
            raise NoncompensationViolation("AI result from another tenant offered to the trust snapshot")
        m = to_model_assessment(engine, r)
        if m["status"] == "MAPPED":
            mapped.append(m["assessment"])
        else:
            rejected.append({"jobId": r["jobId"], "status": m["status"], "reason": m.get("reason")})
    if mapped:
        for m in mapped:
            if not m.synthetic:
                rejected.append({"model": m.model_ref, "status": "REJECTED_BY_ENGINE_I_REFERENCE",
                                 "reason": "reference Engine I accepts synthetic model outputs only (OD-I-8)"})
        mapped = [m for m in mapped if m.synthetic]
    base = engine.evaluate_trust(dataclasses.replace(trust_input, models=()), policy)
    with_models = engine.evaluate_trust(dataclasses.replace(trust_input, models=tuple(mapped)), policy)
    pb, pw = _projection(engine, base), _projection(engine, with_models)
    if pb != pw:
        raise NoncompensationViolation(f"model inputs changed protected trust output: {pb} != {pw}")
    return {"boundary": BOUNDARY_VERSION, "assessment": with_models, "baselineDigest": base.input_digest,
            "recordedModelInputs": len(mapped), "rejected": rejected, "projection": pw,
            "noncompensationVerified": True}

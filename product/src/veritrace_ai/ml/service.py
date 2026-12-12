"""M18 service boundary (IF-24): scoped inference, drift observation and controlled promotion.

* ``ModelRegistry``: ENT-MODEL lifecycle CANDIDATE -> VALIDATED -> APPROVED -> RETIRED / DISABLED. Approval
  is a separate action by a principal holding CAP-18-03 approve who is not the candidate's submitter
  (SC-19). Nothing is promoted automatically, including after drift observation (US-M18-004).
* ``MLService.infer``: authorizes (CAP-18-02), checks tenant and evidence grants, uses only an APPROVED or
  explicitly trial-scoped model, runs SM-12, and returns the IN-06 envelope wrapping the native
  ``veritrace.b01.result.v1`` result.
* Protected deterministic outcomes are taken from the caller's verification records, never from the
  unit body: a unit-supplied ``integrity_outcome`` is replaced by the protected value.
* F02.01 (BR-F03-08): every result carries ``native.inputDigest`` (the job's input digest) and, when vault
  evidence records are supplied, ``native.evidenceBinding`` (``veritrace.f02.ml_evidence_binding.v1``, see
  ``binding.py``). With ``require_evidence_binding=True`` (the setting for any product route) an inference
  without an authoritative binding is FAILED with ``EVIDENCE_BINDING_MISSING``.
* F02.01.PUBLICATION: every result names its binding profile in ``native.bindingProfile``:
  ``MANDATORY_EVIDENCE_BINDING`` or ``HISTORICAL_COMPATIBILITY_UNBOUND_PERMITTED`` (the published F02
  default, kept so that historical callers and results stay reproducible). An integrated product profile must
  be built with ``veritrace_ai.profiles.integrated_ml_service`` and must pass every ML result through
  ``veritrace_ai.profiles.require_bound_ml_result``; neither accepts the historical profile.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping

import numpy as np

from veritrace.errors import Conflict, Forbidden, NotVisible, StateNotReady

from .. import authz
from ..audit import AuditSink, MemoryAuditSink
from ..contracts import (BLOCKING_OUTCOMES, build_result, feature_support, require_valid, sha256_hex,
                         canonical_json)
from ..jobs import AnalysisJob
from . import binding as B
from .engine import ENGINE_VERSION, SCHEMA as UNIT_SCHEMA, F02InferenceEngine

MODEL_STATES = ("CANDIDATE", "VALIDATED", "APPROVED", "RETIRED", "DISABLED")
_LIFECYCLE = {"CANDIDATE": {"VALIDATED", "DISABLED"}, "VALIDATED": {"APPROVED", "DISABLED"},
              "APPROVED": {"RETIRED", "DISABLED"}}
_PRECEDENCE = ("INVALID", "UNTRUSTED", "INDETERMINATE", "UNAVAILABLE", "MISSING", "NOT_APPLICABLE", "VALID")


@dataclass
class RegisteredModel:
    tenant_id: str
    model_id: str
    version: str
    bundle_dir: Path
    manifest_sha256: str
    policy_sha256: str | None
    submitted_by: str
    training_data: str
    state: str = "CANDIDATE"
    history: list[dict] = field(default_factory=list)


class ModelRegistry:
    """In-memory reference of ENT-MODEL governance. Tenant-partitioned by key."""

    def __init__(self, audit: AuditSink | None = None):
        self._m: dict[tuple[str, str, str], RegisteredModel] = {}
        self._lock = threading.Lock()
        self.audit = audit or MemoryAuditSink()

    def submit(self, ctx: authz.AIRequestContext, *, model_id: str, version: str, bundle_dir: Path,
               manifest_sha256: str, policy_sha256: str | None, training_data: str) -> RegisteredModel:
        authz.require(ctx, "ai.ml.candidate.train")
        key = (ctx.tenant_id, model_id, version)
        with self._lock:
            if key in self._m:
                raise Conflict("model version already registered (versions are immutable)")
            m = RegisteredModel(ctx.tenant_id, model_id, version, Path(bundle_dir), manifest_sha256, policy_sha256,
                                ctx.principal_id, training_data)
            m.history.append({"state": "CANDIDATE", "by": ctx.principal_id})
            self._m[key] = m
        self.audit.emit(tenant_id=ctx.tenant_id, principal_id=ctx.principal_id, action="ai.ml.model.submit",
                        outcome="SUCCESS", detail={"modelId": model_id, "modelVersion": version})
        return m

    def get(self, ctx: authz.AIRequestContext, model_id: str, version: str) -> RegisteredModel:
        m = self._m.get((ctx.tenant_id, model_id, version))
        if m is None:
            raise NotVisible()
        return m

    def transition(self, ctx: authz.AIRequestContext, model_id: str, version: str, new_state: str, *,
                   evidence_ref: str) -> RegisteredModel:
        op = "ai.ml.promote" if new_state == "APPROVED" else "ai.ml.candidate.train"
        authz.require(ctx, op)
        m = self.get(ctx, model_id, version)
        if new_state not in _LIFECYCLE.get(m.state, set()):
            raise StateNotReady(f"{m.state} -> {new_state} not permitted")
        if new_state == "APPROVED":
            authz.require_distinct_reviewer(m.submitted_by, ctx.principal_id)
            if not evidence_ref:
                raise StateNotReady("approval requires a validation evidence reference")
        m.state = new_state
        m.history.append({"state": new_state, "by": ctx.principal_id, "evidence": evidence_ref})
        self.audit.emit(tenant_id=ctx.tenant_id, principal_id=ctx.principal_id, action=f"ai.ml.model.{new_state.lower()}",
                        outcome="SUCCESS", detail={"modelId": model_id, "modelVersion": version})
        return m


def worst_outcome(outcomes: Iterable[str]) -> str | None:
    found = [o for o in outcomes if o in _PRECEDENCE]
    return min(found, key=_PRECEDENCE.index) if found else None


_STATE_TO_JOB = {"NORMAL": "RESULT_READY", "ANOMALOUS": "RESULT_READY", "UNCERTAIN": "RESULT_READY",
                 "UNSUPPORTED": "ABSTAINED", "INVALID": "FAILED", "MODEL_UNAVAILABLE": "UNAVAILABLE"}


class MLService:
    def __init__(self, registry: ModelRegistry, audit: AuditSink | None = None, *, allow_trial_models: bool = False,
                 require_evidence_binding: bool = False):
        self.registry = registry
        self.audit = audit or registry.audit
        self.allow_trial_models = allow_trial_models
        if not isinstance(require_evidence_binding, bool):  # "false" or 0 must not silently select a mode
            raise TypeError("require_evidence_binding must be a bool")
        self.require_evidence_binding = require_evidence_binding
        self.binding_profile = (B.PROFILE_MANDATORY if require_evidence_binding
                                else B.PROFILE_HISTORICAL_COMPATIBILITY)
        self._engines: dict[tuple[str, str, str], F02InferenceEngine] = {}

    def _engine(self, m: RegisteredModel) -> F02InferenceEngine:
        key = (m.tenant_id, m.model_id, m.version)
        if key not in self._engines:
            self._engines[key] = F02InferenceEngine.load(m.bundle_dir, m.manifest_sha256,
                                                         expected_policy_sha256=m.policy_sha256)
        return self._engines[key]

    def infer(self, ctx: authz.AIRequestContext, *, model_id: str, version: str, unit: dict,
              input_refs: list[Mapping], protected_checks: list[Mapping] = (),
              evidence_records: list[Mapping] | None = None, evidence_contents: Mapping[str, bytes] | None = None,
              unit_derivation: str | None = None, job_id: str | None = None) -> dict:
        """``evidence_records``: the vault records ({evidenceId, evidenceVersion, tenantId, sha256}) of the
        referenced evidence, read by the caller from the evidence vault under the same tenant transaction. They,
        not ``input_refs``, are the authority for source digests. ``evidence_contents`` optionally carries the
        stored bytes (re-hashed); ``unit_derivation`` names a verifiable unit derivation (``UNIT_JSON_V1``)."""
        t0 = time.perf_counter()
        authz.require(ctx, "ai.ml.infer")
        for r in input_refs:
            authz.require_evidence_granted(ctx, str(r.get("evidenceId")), str(r.get("tenantId")))
        m = self.registry.get(ctx, model_id, version)
        if m.state != "APPROVED" and not (self.allow_trial_models and m.state == "VALIDATED"):
            raise Forbidden("model is not approved for inference in this scope")
        checks = [dict(c) for c in protected_checks if c.get("tenantId") == ctx.tenant_id]
        ids = {str(r["evidenceId"]) for r in input_refs}
        checks = [c for c in checks if c.get("evidenceId") in ids]
        protected = worst_outcome(c["outcome"] for c in checks)
        u = dict(unit) if isinstance(unit, dict) else unit
        if isinstance(u, dict):
            u.pop("integrity_outcome", None)
            if protected is not None:
                u["integrity_outcome"] = protected
        try:
            input_digest = sha256_hex(canonical_json({"unit": u, "refs": input_refs}))
        except (TypeError, ValueError):  # NaN/Infinity or non-JSON values: the engine will return INVALID
            input_digest = "NON_CANONICAL_INPUT:" + sha256_hex(repr(u).encode("utf-8", "backslashreplace"))
        sources = unit_rec = None
        refusal = None
        if evidence_records is not None or self.require_evidence_binding:
            try:  # NotVisible (foreign tenant) propagates before any job exists
                sources = B.source_evidence(ctx.tenant_id, input_refs, evidence_records, evidence_contents)
                unit_rec = B.unit_record(u if isinstance(u, dict) else {}, sources, unit_derivation, evidence_contents)
            except B.BindingError as e:
                refusal = e.reason
        job = AnalysisJob(ctx.tenant_id, "ML", "ai.ml.infer", ctx.principal_id, input_digest, m.version,
                          job_id=job_id or "")
        job.start()
        eng = self._engine(m)
        if refusal:
            native = {"schema": "veritrace.f02.ml_binding_refusal.v1", "state": "BINDING_REFUSED",
                      "reason_codes": [refusal], "authority": "ADVISORY_ONLY"}
            job.to("FAILED", refusal)
            binding = None
        else:
            native = eng.predict(u)
            job.to(_STATE_TO_JOB[native["state"]], native["state"])
            binding = self._binding(m, eng, native, u, sources, unit_rec) if sources is not None else None
        result = self._envelope(ctx, job, m, eng, native, input_refs, checks, t0, binding=binding,
                                binding_status=("REFUSED:" + refusal) if refusal else
                                ("BOUND" if binding else "NOT_BOUND_NO_VAULT_RECORDS"))
        require_valid(result)
        self.audit.emit(tenant_id=ctx.tenant_id, principal_id=ctx.principal_id, action="ai.ml.infer", outcome=job.state,
                        detail={"jobId": job.job_id, "modelId": m.model_id, "modelVersion": m.version,
                                "state": native["state"], "reasonCodes": native.get("reason_codes", []),
                                "resultDigest": result["resultDigest"],
                                "evidenceIds": sorted(ids)})
        return result

    def _binding(self, m: RegisteredModel, eng: F02InferenceEngine, native: dict, u: dict, sources, unit_rec) -> dict:
        manifest = eng.manifest or {}
        scored = native["state"] in ("NORMAL", "ANOMALOUS", "UNCERTAIN")
        features = eng.featurize([u])[0] if scored else None
        return B.build_binding(
            sources=sources, unit=unit_rec, features=features,
            feature_names=eng.pipeline.feature_names if eng.pipeline else [],
            feature_schema="veritrace.b01.feature-pipeline.v1", unit_schema=UNIT_SCHEMA,
            pipeline_sha256=manifest.get("featurePipelineSha256"), engine=ENGINE_VERSION,
            model={"modelId": m.model_id, "version": m.version, "manifestSha256": m.manifest_sha256,
                   "artifactSha256": manifest.get("artifactSha256"), "algorithm": manifest.get("algorithm")},
            inference_config={"policyId": native.get("policy_id"), "policyVersion": native.get("policy_version"),
                              "policySha256": m.policy_sha256, "threshold": native.get("threshold"),
                              "scoreSemantics": native.get("score_semantics")})

    def _envelope(self, ctx, job, m: RegisteredModel, eng: F02InferenceEngine, native: dict, input_refs, checks,
                  t0, *, binding: dict | None = None, binding_status: str = "NOT_BOUND_NO_VAULT_RECORDS") -> dict:
        state = native["state"]
        blocked = any(c.get("outcome") in BLOCKING_OUTCOMES for c in checks)
        findings = []
        if job.state == "RESULT_READY":
            sups = [feature_support(fc["feature"], fc["value"], {"trainMedian": fc["trainMedian"],
                                                                 "robustDeviation": fc["robustDeviation"]})
                    for fc in native.get("feature_context", [])]
            findings.append({"findingId": f"{job.job_id}:ml-state", "findingClass": "MODEL_INTERPRETATION",
                             "producer": "MODEL", "statement": f"ML_STATE:{state}", "modelDecision": native.get("model_decision"),
                             "supports": sups, "evidenceRefs": [r["evidenceId"] for r in input_refs]})
        prob = native.get("calibrated_probability")
        if prob is not None:
            conf = {"value": prob, "semantics": "CALIBRATED_PROBABILITY", "calibrated": True,
                    "calibrationRef": f"platt-logit@calibration-split:{m.manifest_sha256[:16]}",
                    "cohort": f"{eng.manifest.get('profile')} / {m.training_data}"}
        elif "raw_score" in native:
            conf = {"value": native["raw_score"], "semantics": "ANOMALY_SCORE_NOT_PROBABILITY", "calibrated": False}
        else:
            conf = {"value": None, "semantics": "NONE", "calibrated": False}
        review_reasons = []
        if findings:
            review_reasons.append("MODEL_INTERPRETATION_ADVISORY")
        if state in ("ANOMALOUS", "UNCERTAIN"):
            review_reasons.append(f"ML_{state}")
        if blocked:
            review_reasons.append("INTEGRITY_FAILURE_PRESENT")
        limitations = ["An anomaly score or state is not evidence of compromise.",
                       "Calibrated probabilities are cohort-specific and valid only for the declared training profile."]
        if m.training_data == "SYNTHETIC":
            limitations.append("Model trained on SYNTHETIC data: pipeline qualification only, not real-data performance.")
        ev_state = ("INTEGRITY_FAILED" if blocked else {"RESULT_READY": "UNVERIFIED", "ABSTAINED": "INSUFFICIENT",
                                                        "FAILED": "NOT_APPLICABLE", "UNAVAILABLE": "UNAVAILABLE"}[job.state])
        manifest = eng.manifest or {}
        return build_result(
            discipline="ML", capability="CAP-18-02", tenant_id=ctx.tenant_id, job_id=job.job_id,
            requested_by=ctx.principal_id, state_history=job.history,
            model={"kind": "ML", "modelId": m.model_id, "version": m.version, "algorithm": manifest.get("algorithm"),
                   "artifactSha256": manifest.get("artifactSha256"), "manifestSha256": m.manifest_sha256,
                   "engine": ENGINE_VERSION, "runtime": "GENUINE_MODEL" if eng.available else "UNAVAILABLE",
                   "trainingData": m.training_data, "registryState": m.state, "simulated": False},
            input_refs=[{**r} for r in input_refs], findings=findings, confidence=conf,
            uncertainty={"indicators": native.get("uncertainty", {}), "state": state,
                         "reasonCodes": native.get("reason_codes", [])},
            limitations=limitations,
            decision_policy={"policyId": native.get("policy_id"), "version": native.get("policy_version"),
                             "threshold": native.get("threshold"), "scoreSemantics": native.get("score_semantics")},
            human_review={"required": bool(review_reasons), "reasons": review_reasons,
                          "priority": "ELEVATED" if (blocked or state in ("ANOMALOUS", "UNCERTAIN")) else "ROUTINE",
                          "consequential": False},
            evidence_state=ev_state, protected_integrity=checks,
            native={"schema": native["schema"], "digest": sha256_hex(canonical_json(native)), "result": native,
                    "inputDigest": job.input_digest, "evidenceBinding": binding, "bindingStatus": binding_status,
                    "bindingProfile": self.binding_profile},
            reason_codes=native.get("reason_codes", []),
            timing={"seconds": round(time.perf_counter() - t0, 6)})


@dataclass
class DriftReport:
    window: int
    unseenShareMean: float
    unseenShareP95: float
    trainingUnseenP99: float
    extrapolationRate: float
    stateRates: dict
    signals: list[str]
    decision: str = "NO_AUTOMATIC_ACTION"


def observe_drift(ctx: authz.AIRequestContext, results: list[Mapping], *, training_unseen_p99: float) -> DriftReport:
    """CAP-18-03 observation over a window of the caller's own ML results (tenant-checked).

    ``training_unseen_p99`` is the bundle's ``FeaturePipeline.stats["oovEventShareP99"]`` (training split only).
    Signals are descriptive; they never promote, retire or retrain a model (BS-M18-004-F)."""
    authz.require(ctx, "ai.ml.drift.observe")
    for r in results:
        authz.require_same_tenant(ctx, r["tenantId"])
    natives = [r["native"]["result"] for r in results]
    scored = [n for n in natives if "uncertainty" in n]
    shares = np.array([n["uncertainty"]["unseen_event_share"] for n in scored]) if scored else np.array([0.0])
    extrap = float(np.mean([bool(n["uncertainty"]["extrapolated_features"]) for n in scored])) if scored else 0.0
    states: dict[str, int] = {}
    for n in natives:
        states[n["state"]] = states.get(n["state"], 0) + 1
    rates = {k: v / max(len(natives), 1) for k, v in sorted(states.items())}
    p99 = float(training_unseen_p99)
    signals = []
    if float(np.quantile(shares, 0.95)) > p99:
        signals.append("UNSEEN_EVENT_SHARE_ABOVE_TRAINING_P99")
    if extrap > 0.05:
        signals.append("EXTRAPOLATION_RATE_ABOVE_5_PERCENT")
    if rates.get("UNSUPPORTED", 0) > 0.05:
        signals.append("UNSUPPORTED_RATE_ABOVE_5_PERCENT")
    return DriftReport(len(natives), float(shares.mean()), float(np.quantile(shares, 0.95)), p99, extrap, rates, signals)

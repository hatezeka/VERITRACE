"""F02.01.PUBLICATION integration profile for AI services (laboratory candidate, not an approved product profile).

Mandatory evidence binding is the only ML configuration an integrated product profile may use. The historical
profile (``MLService(registry)``, ``require_evidence_binding=False``) stays available so that the published F02
tests and results remain reproducible; it is labelled ``HISTORICAL_COMPATIBILITY_UNBOUND_PERMITTED`` on every
result, and the two functions below refuse it. A composition root that serves product routes therefore:

1. builds the ML service with ``integrated_ml_service`` (or checks an existing one with
   ``require_integrated_ml_service``), and
2. passes every ML result through ``require_bound_ml_result`` before persisting or projecting it.

An unbound, refused or historical-profile result raises ``ProfileViolation``; nothing is downgraded silently.

The NLP gateway is *not* cleared for an integrated multi-process profile: ``require_nlp_exposure`` refuses unless
the gateway reports OS enforcement and, when more than one API process is declared, a shared limiter (RL-08,
owned by F04.01). F02.01 ships only ``InProcessLimiter`` (``scope = "PER_PROCESS"``), so with the shipped limiter
``processes > 1`` always raises. A limiter injected later is trusted on its declared ``scope`` only; qualifying it
is part of the F04.01 contract, not of this function.
"""

from __future__ import annotations

from typing import Mapping

from .ml import binding as B
from .ml.service import MLService

INTEGRATED_PRODUCT_PROFILE = "INTEGRATED_PRODUCT"


class ProfileViolation(RuntimeError):
    """A configuration or result that the integrated product profile does not allow."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def integrated_ml_service(registry, audit=None, **kw) -> MLService:
    """The only sanctioned ML service constructor for an integrated product profile."""
    if kw.pop("require_evidence_binding", True) is not True:
        raise ProfileViolation("EVIDENCE_BINDING_MANDATORY", "the integrated profile cannot disable evidence binding")
    if kw.get("allow_trial_models"):
        raise ProfileViolation("TRIAL_MODELS_NOT_ALLOWED", "trial-scoped models are not an integrated configuration")
    return MLService(registry, audit, require_evidence_binding=True, **kw)


def require_integrated_ml_service(svc: MLService) -> MLService:
    if svc.require_evidence_binding is not True or svc.binding_profile != B.PROFILE_MANDATORY:
        raise ProfileViolation("EVIDENCE_BINDING_MANDATORY", f"service profile is {svc.binding_profile}")
    if svc.allow_trial_models:
        raise ProfileViolation("TRIAL_MODELS_NOT_ALLOWED")
    return svc


def require_bound_ml_result(result: Mapping) -> Mapping:
    """Gate for persistence and projection of ML results in the integrated profile."""
    if result.get("discipline") != "ML":
        return result
    native = result.get("native") or {}
    if native.get("bindingProfile") != B.PROFILE_MANDATORY:
        raise ProfileViolation("EVIDENCE_BINDING_MANDATORY", f"result profile is {native.get('bindingProfile')}")
    status = native.get("bindingStatus")
    if status == "BOUND":
        problems = B.verify_binding(native.get("evidenceBinding") or {})
        if problems:
            raise ProfileViolation("EVIDENCE_BINDING_INVALID", ",".join(problems))
        return result
    if isinstance(status, str) and status.startswith("REFUSED:") and result.get("jobState") == "FAILED":
        return result  # an explicit, finding-free refusal may be stored as such
    raise ProfileViolation("EVIDENCE_BINDING_MANDATORY", f"binding status is {status}")


def require_nlp_exposure(gateway, *, processes: int) -> dict:
    """Refuse NLP exposure that F02.01 cannot bound (OS enforcement missing, or more than one process)."""
    r = gateway.exposure_readiness()
    if not r.get("osLimitsEnforced"):
        raise ProfileViolation("NLP_RESOURCE_ENFORCEMENT_UNAVAILABLE")
    if processes > 1 and not r.get("multiProcessExposureReady"):
        raise ProfileViolation("NLP_SHARED_LIMITER_REQUIRED", "RL-08 is not met; F04.01 owns shared admission")
    return r

"""Experiment configuration validation.

A configuration is rejected (``ConfigError``) when it is malformed. A well-formed
configuration that asks for something this environment cannot honestly provide (a formal
run, an unqualified dataset, an unapproved acceptance threshold) is *accepted for
validation* but produces a BLOCKED disposition with reasons; it never silently runs.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from .canonical import EXPERIMENT_IDS, load_catalog, load_dataset_register

SCHEMA_VERSION = 1
PURPOSES = ("HARNESS_VALIDATION", "FORMAL_EXPERIMENT")
TARGET_GROUPS = ("harness-reference", "faults", "reference-engines", "product")
TOP_KEYS = {"schemaVersion", "experimentId", "purpose", "seed", "dataset", "parameters", "limits", "targets",
            "acceptanceThresholds", "notes"}
LIMIT_BOUNDS = {"timeoutS": (0.1, 3600.0), "memoryMb": (64, 8192), "cpuS": (1, 7200)}
SYNTHETIC_KIND = "SYNTHETIC_PROJECT_GENERATED"


class ConfigError(ValueError):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


@dataclass
class ValidatedConfig:
    raw: dict
    experiment_id: str
    purpose: str
    seed: int
    dataset: dict
    parameters: dict
    limits: dict
    targets: tuple[str, ...]
    blocked_reasons: list[str] = field(default_factory=list)

    @property
    def runnable(self) -> bool:
        return not self.blocked_reasons


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def validate(raw: dict, experiment=None) -> ValidatedConfig:
    """Validate ``raw``; ``experiment`` supplies the parameter specification (looked up if None)."""
    errors: list[str] = []
    if not isinstance(raw, dict):
        raise ConfigError(["configuration must be a JSON object"])
    unknown = set(raw) - TOP_KEYS
    if unknown:
        errors.append(f"unknown keys: {sorted(unknown)}")
    if raw.get("schemaVersion") != SCHEMA_VERSION:
        errors.append(f"schemaVersion must be {SCHEMA_VERSION}")
    exp_id = raw.get("experimentId")
    if exp_id not in EXPERIMENT_IDS:
        errors.append(f"experimentId {exp_id!r} is not a canonical identifier (EXP-01..EXP-12)")
    purpose = raw.get("purpose", "HARNESS_VALIDATION")
    if purpose not in PURPOSES:
        errors.append(f"purpose must be one of {PURPOSES}")
    seed = raw.get("seed")
    if not _is_int(seed) or not 0 <= seed < 2**63:
        errors.append("seed must be an explicit integer in [0, 2^63)")
    dataset = raw.get("dataset")
    if not isinstance(dataset, dict) or not isinstance(dataset.get("id"), str):
        errors.append("dataset must be an object with an 'id'")
        dataset = {}
    limits = copy.deepcopy(raw.get("limits", {}))
    if not isinstance(limits, dict):
        errors.append("limits must be an object")
        limits = {}
    for key, (lo, hi) in LIMIT_BOUNDS.items():
        if key not in limits:
            errors.append(f"limits.{key} is required (bounded execution)")
            continue
        v = limits[key]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
            errors.append(f"limits.{key}={v!r} outside [{lo}, {hi}]")
    if set(limits) - set(LIMIT_BOUNDS):
        errors.append(f"unknown limits: {sorted(set(limits) - set(LIMIT_BOUNDS))}")
    targets = raw.get("targets", list(TARGET_GROUPS))
    if not isinstance(targets, list) or not targets or any(t not in TARGET_GROUPS for t in targets):
        errors.append(f"targets must be a non-empty subset of {TARGET_GROUPS}")
        targets = []
    thresholds = raw.get("acceptanceThresholds")
    if thresholds is not None:
        if not isinstance(thresholds, dict) or not thresholds.get("approvedSource"):
            errors.append("acceptanceThresholds require an 'approvedSource' reference; D01 does not invent thresholds")
    # parameters
    params_out: dict = {}
    if exp_id in EXPERIMENT_IDS:
        if experiment is None:
            from .experiments import registry  # noqa: PLC0415

            experiment = registry.get(exp_id)
        params = raw.get("parameters", {})
        if not isinstance(params, dict):
            errors.append("parameters must be an object")
            params = {}
        spec = experiment.params if experiment else {}
        for k in set(params) - set(spec):
            errors.append(f"unknown parameter {k!r} for {exp_id}")
        for name, ps in spec.items():
            v = params.get(name, ps.default)
            if ps.type is int and not _is_int(v) or ps.type is float and (isinstance(v, bool) or not isinstance(v, (int, float))):
                errors.append(f"parameter {name} must be {ps.type.__name__}")
                continue
            if ps.type is bool and not isinstance(v, bool):
                errors.append(f"parameter {name} must be bool")
                continue
            if ps.minimum is not None and v < ps.minimum or ps.maximum is not None and v > ps.maximum:
                errors.append(f"parameter {name}={v} outside [{ps.minimum}, {ps.maximum}]")
                continue
            params_out[name] = v
    if errors:
        raise ConfigError(errors)

    blocked: list[str] = []
    register = load_dataset_register()
    ds = register.get(dataset["id"])
    if ds is None:
        raise ConfigError([f"dataset id {dataset['id']!r} is not in DATASET_REGISTER.json"])
    if exp_id not in ds.get("experiments", []):
        raise ConfigError([f"dataset {dataset['id']} is not registered for {exp_id}"])
    if purpose == "HARNESS_VALIDATION":
        if dataset.get("kind") != SYNTHETIC_KIND:
            raise ConfigError([f"harness validation only uses project-generated synthetic fixtures "
                               f"(dataset.kind={SYNTHETIC_KIND})"])
    else:
        blocked.append("FORMAL_EXPERIMENT requires an integrated product target, an independent evaluator and an "
                       "independently sealed dataset; none is available to D01")
        if ds.get("verificationPlan", {}).get("status") != "VERIFIED":
            blocked.append(f"dataset {ds['id']} qualification status is {ds.get('verificationPlan', {}).get('status')}"
                           f" (state {ds.get('state')}), not VERIFIED")
        if thresholds is None:
            blocked.append("no approved acceptance thresholds/preregistered criteria exist for this experiment")
    _ = load_catalog()[exp_id]  # canonical record must load (pins verified)
    return ValidatedConfig(raw=raw, experiment_id=exp_id, purpose=purpose, seed=seed, dataset=dataset,
                           parameters=params_out, limits=limits, targets=tuple(targets), blocked_reasons=blocked)


def default_config(experiment_id: str, seed: int = 20261206) -> dict:
    return {
        "schemaVersion": SCHEMA_VERSION,
        "experimentId": experiment_id,
        "purpose": "HARNESS_VALIDATION",
        "seed": seed,
        "dataset": {"id": "DS09", "kind": SYNTHETIC_KIND,
                    "note": "CEIB-shaped fixtures generated by the D01 harness; CEIB itself is PROPOSED"},
        "parameters": {},
        "limits": {"timeoutS": 300, "memoryMb": 2048, "cpuS": 600},
        "targets": list(TARGET_GROUPS),
        "acceptanceThresholds": None,
    }

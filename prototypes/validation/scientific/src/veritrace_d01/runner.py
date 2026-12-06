"""Experiment runner.

For one validated configuration the runner:
1. generates fixtures from the explicit seed and computes input / expected-answer digests;
2. seals expected answers (commitment) and checks that adapter payloads carry inputs only;
3. self-checks the oracle against known-answer vectors;
4. runs the harness reference SUT, every deliberately faulty SUT and every available
   published reference engine in isolated, bounded child processes;
5. scores every run against the sealed answers, classifies the harness outcome and the
   formal-experiment outcome separately, and writes a reproducibility manifest.

Harness PASS means only: the oracle passed its known answers, a correct implementation
was scored correct, and every deliberately wrong implementation was detected. It is never
a formal experiment result.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import inspect
import json
from pathlib import Path
from typing import Any

from . import HARNESS_ID, environment, repo
from .adapters import Limits, SubprocessCallableAdapter, product_targets
from .canonical import load_catalog, verify_pins
from .config import ValidatedConfig
from .experiments import registry
from .experiments.base import Case, Experiment
from .hashing import manifest_digest, sha256_hex
from .sealing import BOUNDARY_STATEMENT, SealedEvaluation, assert_public, verify_reveal
from .vocab import Availability, EvidenceLevel, Status, TargetKind


def _utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def implementation_digest(exp: Experiment) -> str:
    """Digest of the harness source files that define this experiment's behaviour."""
    from . import adapters, metrics, runner, sealing, stats, worker  # noqa: PLC0415

    mods = [inspect.getmodule(type(exp)), metrics, stats, adapters, worker, runner, sealing]
    mods += [m for m in getattr(exp, "oracle_modules", [])]
    h = hashlib.sha256()
    for m in sorted({m for m in mods if m is not None}, key=lambda m: m.__name__):
        h.update(m.__name__.encode() + b"\x00" + Path(m.__file__).read_bytes() + b"\x00")
    return h.hexdigest()


def _cases_digest(cases: list[Case]) -> tuple[str, str]:
    return (manifest_digest([c.public() for c in cases]),
            manifest_digest({c.case_id: {"expected": c.expected, "stratum": c.stratum} for c in cases}))


def run_experiment(cfg: ValidatedConfig, out_dir: Path | None = None) -> dict:
    exp = registry.get(cfg.experiment_id)
    canonical = load_catalog()[cfg.experiment_id]
    started = _utcnow()
    limits = Limits(cfg.limits["timeoutS"], int(cfg.limits["memoryMb"]), int(cfg.limits["cpuS"]))
    record: dict[str, Any] = {
        "experimentId": cfg.experiment_id,
        "canonicalTitle": canonical.title,
        "canonicalStatus": canonical.record["status"],
        "harnessScope": exp.harness_scope,
        "purpose": cfg.purpose,
        "startedAt": started,
        "harnessId": HARNESS_ID,
        "evaluationBoundary": BOUNDARY_STATEMENT,
    }
    if not cfg.runnable:
        record.update({"harnessStatus": Status.BLOCKED, "formalStatus": Status.BLOCKED,
                       "evidenceLevel": EvidenceLevel.BLOCKED, "blockedReasons": cfg.blocked_reasons})
        return _finish(record, cfg, exp, None, None, out_dir)

    cases = exp.generate(cfg.seed, cfg.parameters)
    if len({c.case_id for c in cases}) != len(cases):
        raise ValueError("duplicate case identifiers")
    input_digest, expected_digest = _cases_digest(cases)
    sealed = SealedEvaluation({c.case_id: c.expected for c in cases})
    public = [c.public() for c in cases]
    assert_public(public)

    selfcheck = exp.oracle_self_check()
    oracle_ok = bool(selfcheck) and all(s.get("pass") for s in selfcheck)

    runs: list[dict] = []
    executions = []  # expected answers stay sealed until every SUT has run
    if "harness-reference" in cfg.targets:
        executions.append(("reference", SubprocessCallableAdapter("harness-reference", TargetKind.HARNESS_REFERENCE,
                                                                  exp.reference_sut), cases, None))
    if "faults" in cfg.targets:
        for name, path in exp.faults.items():
            executions.append(("fault", SubprocessCallableAdapter(f"fault:{name}", TargetKind.HARNESS_FAULT, path),
                               cases, None))
    engine_notes = []
    if "reference-engines" in cfg.targets:
        for ec in exp.engine_checks(cases):
            avail, why = ec.adapter.availability()
            subset = [c for c in cases if ec.case_filter(c)]
            if avail != Availability.AVAILABLE:
                engine_notes.append({"adapter": ec.adapter.name, "availability": str(avail), "reason": why})
                continue
            executions.append(("engine", ec.adapter, subset, ec.compare))
            engine_notes.append({"adapter": ec.adapter.name, "availability": str(avail), "reason": why,
                                 "note": ec.note, "cases": len(subset)})

    exec_records = []
    for role, adapter, subset, compare in executions:
        rec = adapter.execute([c.public() for c in subset], limits)
        exec_records.append((role, adapter, subset, rec, compare))

    answers = sealed.reveal()
    if manifest_digest({cid: answers[cid] for cid in sorted(answers)}) != manifest_digest(
            {c.case_id: c.expected for c in sorted(cases, key=lambda c: c.case_id)}):
        raise RuntimeError("sealed answers changed during the run")

    for role, adapter, subset, rec, compare in exec_records:
        score = exp.score(subset, rec.results, compare)
        entry = {
            "role": role, "summary": rec.summary(), "evidenceLevel": str(
                EvidenceLevel.REFERENCE_ENGINE_CHECK if role == "engine" else EvidenceLevel.SYNTHETIC_HARNESS_VALIDATION),
            "cases": len(subset), "mismatches": score.mismatch_count,
            "mismatchSample": score.mismatches[:12], "metrics": score.metrics,
        }
        if role == "fault":
            entry["detected"] = score.mismatch_count > 0
        if role == "engine":
            entry["agreement"] = Status.PASS if score.mismatch_count == 0 else Status.FAIL
        entry["resultDigest"] = manifest_digest(
            {cid: {k: v for k, v in r.to_json().items() if k != "elapsedNs"} for cid, r in sorted(rec.results.items())})
        runs.append(entry)

    extra = exp.extra_checks()
    product = [{"adapter": a.name, "kind": str(a.kind), "availability": str(a.availability()[0]),
                "reason": a.availability()[1], "prerequisites": a.prerequisites}
               for a in product_targets(cfg.experiment_id)] if "product" in cfg.targets else []

    ref = [r for r in runs if r["role"] == "reference"]
    faults = [r for r in runs if r["role"] == "fault"]
    problems = []
    if not oracle_ok:
        problems.append("oracle self-check failed")
    if not ref:
        problems.append("no harness reference execution")
    elif ref[0]["mismatches"] or ref[0]["summary"]["exitCode"] != 0:
        problems.append(f"harness reference SUT disagreed with oracle on {ref[0]['mismatches']} case(s)")
    if not faults:
        problems.append("no deliberately incorrect implementation was executed")
    undetected = [f["summary"]["adapter"] for f in faults if not f["detected"]]
    if undetected:
        problems.append(f"incorrect implementation(s) not detected: {undetected}")
    failed_extra = [e["id"] for e in extra if e.get("status") == Status.FAIL]
    if failed_extra:
        problems.append(f"extra checks failed: {failed_extra}")
    harness_status = Status.PASS if not problems else Status.FAIL

    record.update({
        "harnessStatus": harness_status,
        "harnessProblems": problems,
        "formalStatus": Status.BLOCKED if any(p["availability"] == Availability.BLOCKED for p in product)
        else Status.NOT_EXECUTED,
        "formalStatusReason": "No integrated product target and no independent evaluator are available; harness "
                              "results are synthetic validation of the harness only.",
        "evidenceLevel": EvidenceLevel.SYNTHETIC_HARNESS_VALIDATION,
        "oracleSelfCheck": {"pass": oracle_ok, "checks": selfcheck},
        "fixtures": {"count": len(cases), "strata": _strata(cases), "inputDigest": input_digest,
                     "expectedDigest": expected_digest, "sealCommitment": sealed.commitment,
                     "sealSalt": sealed.salt.hex(),
                     "datasetId": cfg.dataset["id"], "datasetKind": cfg.dataset.get("kind")},
        "runs": runs,
        "revealedExpected": {cid: answers[cid] for cid in sorted(answers)},
        "referenceEngines": engine_notes,
        "extraChecks": extra,
        "productTargets": product,
        "historicalEvidence": exp.historical(),
        "definition": exp.definition(),
    })
    return _finish(record, cfg, exp, input_digest, expected_digest, out_dir)


def _strata(cases: list[Case]) -> dict:
    out: dict[str, int] = {}
    for c in cases:
        out[c.stratum] = out.get(c.stratum, 0) + 1
    return dict(sorted(out.items()))


VOLATILE_TOP = ("startedAt", "finishedAt", "resultDigest", "manifest")


def _stable(record: dict) -> dict:
    """Verdict-bearing content only. Excluded: timestamps, wall time, RSS, metrics (they contain
    timings), the random seal salt and commitment, and any ``measurements`` block of an extra check.
    Everything else (inputs, expected-answer digests, per-case outputs, verdicts) must reproduce."""
    stable = json.loads(json.dumps({k: v for k, v in record.items() if k not in VOLATILE_TOP}, default=str))
    stable.get("fixtures", {}).pop("sealCommitment", None)
    stable.get("fixtures", {}).pop("sealSalt", None)
    for run in stable.get("runs", []):
        run.get("summary", {}).pop("wallSeconds", None)
        run.get("summary", {}).pop("maxRssKb", None)
        run.pop("metrics", None)
    for e in stable.get("extraChecks", []):
        e.pop("measurements", None)
    return stable


def _expected_from_record(result: dict) -> dict:
    exp = result.get("revealedExpected")
    if exp is None:
        raise ValueError("result does not carry revealed expected answers")
    return exp


def _finish(record: dict, cfg: ValidatedConfig, exp: Experiment, input_digest, expected_digest,
            out_dir: Path | None) -> dict:
    record["finishedAt"] = _utcnow()
    record["resultDigest"] = manifest_digest(_stable(record))
    record["manifest"] = build_manifest(cfg, exp, input_digest, expected_digest, record)
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{cfg.experiment_id}.result.json").write_text(json.dumps(record, indent=1, default=str) + "\n")
    return record


def build_manifest(cfg: ValidatedConfig, exp: Experiment, input_digest, expected_digest, record: dict) -> dict:
    pins = verify_pins()
    return {
        "experimentId": cfg.experiment_id,
        "sourceCommit": repo.head_commit(),
        "baselineCommit": repo.BASELINE_COMMIT,
        "workingTreeDirty": bool(repo.worktree_dirty_paths()),
        "implementationDigest": implementation_digest(exp),
        "configurationDigest": manifest_digest(cfg.raw),
        "datasetDigest": input_digest,
        "referenceAnswerDigest": expected_digest,
        "canonicalSourceDigests": {k: v["actual"] for k, v in pins.items()},
        "canonicalSourcesMatchPins": all(v["match"] for v in pins.values()),
        "dependencies": environment.dependency_identities(),
        "runtime": environment.capture(),
        "seed": cfg.seed,
        "executionStatus": str(record.get("harnessStatus")),
        "resultDigest": record.get("resultDigest"),
        "reproduce": f"python -m veritrace_d01 run {cfg.experiment_id} --config configs/{cfg.experiment_id}.json",
    }


def verify_manifest(result: dict) -> list[str]:
    """Re-derive verifiable manifest fields from a stored result. Returns discrepancies."""
    issues = []
    m = result.get("manifest", {})
    if m.get("resultDigest") != result.get("resultDigest"):
        issues.append("manifest resultDigest differs from result")
    if manifest_digest(_stable(result)) != result.get("resultDigest"):
        issues.append("resultDigest does not match result content")
    fx = result.get("fixtures", {})
    if "sealSalt" in fx and not verify_reveal(_expected_from_record(result), bytes.fromhex(fx["sealSalt"]),
                                              fx["sealCommitment"]):
        issues.append("seal commitment does not verify against the revealed expected answers")
    return issues


def config_digest(raw: dict) -> str:
    return sha256_hex(json.dumps(raw, sort_keys=True).encode())

"""Orchestrates a complete D03 run into an output directory."""
from __future__ import annotations

import copy
import datetime as dt
import json
import subprocess
import tempfile
from pathlib import Path

from . import bench, catalog, container_static, depaudit, gates, manifest, qualification, recovery, regression, report
from .bounded import Limits
from .controls import CONTROL_IDS, harness
from .digests import sha256_bytes
from .framework import RunContext
from .secrets_scan import Scanner

DEFAULT_CONFIG = {"seed": 20261206, "limits": Limits().as_dict(), "bench": {"warmup": 20, "repetitions": 5},
                  "advisoryNetwork": False, "controls": list(CONTROL_IDS)}


def dump(path: Path, obj) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, indent=1, sort_keys=True, default=str)
    path.write_text(text + "\n")
    return sha256_bytes(text.encode())


def run_controls(out: Path, cfg: dict) -> dict:
    lim = Limits(**cfg["limits"])
    summary = {}
    for cid in cfg["controls"]:
        with tempfile.TemporaryDirectory(prefix=f"d03-{cid}-") as d:
            r = harness(cid).run(RunContext(cfg["seed"], Path(d), lim))
        # measurement fields are moved out of the deterministic result file
        meas = r.pop("measurement")
        r["referenceTarget"].pop("wallSeconds", None)
        digest = dump(out / "controls" / f"{cid}.json", r)
        summary[cid] = {"harness": r["harnessOutcome"], "negatives": r["negativeControlStatus"],
                        "oracle": r["oracleSelfCheck"]["status"], "formal": r["formalStatus"],
                        "cases": r["referenceTarget"]["caseCount"],
                        "faultyVariants": len(r["negativeControls"]),
                        "detected": sum(n["outcome"] == "DETECTED" for n in r["negativeControls"]),
                        "survivors": [n["variant"] for n in r["negativeControls"] if n["outcome"] != "DETECTED"],
                        "outcomeDigest": r["outcomeDigest"], "fileSha256": digest, "elapsedSeconds": meas["elapsedSeconds"]}
    return summary


def git_files() -> list[Path]:
    root = catalog.repo_root()
    names = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, timeout=60).stdout.split(b"\0")
    return [root / n.decode() for n in names if n]


def run_dependencies(cfg: dict) -> dict:
    root = catalog.repo_root()
    sources = [
        ("C", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/requirements.txt", "pip", "prototypes/mathematical-engines/pyproject.toml"),
        ("C-dev", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/requirements-dev.txt", "pip", None),
        ("B01", "800250447c86967e711d4b4567a7fdda19d49846", "prototypes/artificial-intelligence/b01-ml/requirements.lock", "pip", "prototypes/artificial-intelligence/b01-ml/pyproject.toml"),
        ("B01-dev", "800250447c86967e711d4b4567a7fdda19d49846", "prototypes/artificial-intelligence/b01-ml/requirements-dev.lock", "pip", None),
        ("B02-dev", "0326e45d7c8f8890481ac0e22102191027b1074c", "prototypes/artificial-intelligence/b02-nlp/requirements-dev.lock", "pip", None),
        ("B03-dev", "8f69be1a5da6fe73ef46114d6f62912f1ac5cae9", "prototypes/artificial-intelligence/b03-llm-rag/requirements-dev.lock", "pip", None),
        ("B03-runtime-llm", "8f69be1a5da6fe73ef46114d6f62912f1ac5cae9", "prototypes/artificial-intelligence/b03-llm-rag/runtime-llm.lock", "pip", None),
        ("A", "25e2f4cb1f4e4f5a7f584fdad79c97e4aef4a8e4", "prototypes/frontend/package-lock.json", "npm", None),
        ("D01", "d9cf9f6be93987403505fb8195ddc8d611214b82", "prototypes/validation/scientific/requirements.lock", "pip", "prototypes/validation/scientific/pyproject.toml"),
        ("D02", "a5db5bdf5f2714149a639dceedc87f16fea3ce04", "prototypes/validation/black-box/requirements.lock", "pip", "prototypes/validation/black-box/pyproject.toml"),
        ("D03", None, "prototypes/validation/security-performance/requirements.lock", "pip", "prototypes/validation/security-performance/pyproject.toml"),
        ("D03-dev", None, "prototypes/validation/security-performance/requirements-dev.lock", "pip", None),
    ]
    locks, all_deps = [], []
    for name, commit, path, kind, pyproj in sources:
        if commit:
            text = subprocess.run(["git", "-C", str(root), "show", f"{commit}:{path}"], capture_output=True, timeout=60).stdout.decode()
            ptext = subprocess.run(["git", "-C", str(root), "show", f"{commit}:{pyproj}"], capture_output=True).stdout.decode() if pyproj else ""
        else:
            text = (root / path).read_text()
            ptext = (root / pyproj).read_text() if pyproj else ""
        deps, errs = (depaudit.parse_npm_lock if kind == "npm" else depaudit.parse_pip_lock)(text, name)
        if kind == "pip":
            direct = depaudit.direct_from_pyproject(ptext) if ptext else set()
            for d in deps:
                d.direct = (d.name in direct) if ptext else None
        findings = depaudit.verify_lock(deps)
        locks.append({"lock": name, "commit": commit or "working-tree", "path": path, "sha256": sha256_bytes(text.encode()),
                      "packages": len(deps), "direct": sum(1 for d in deps if d.direct), "transitive": sum(1 for d in deps if d.direct is False),
                      "unknownDirectness": sum(1 for d in deps if d.direct is None),
                      "licensesRecorded": sum(1 for d in deps if d.license), "structuralErrors": errs, "findings": findings,
                      "pins": sorted(f"{d.name}=={d.version}" for d in deps)})
        all_deps.extend(deps)
    # licence identification for the D03 environment (installed metadata)
    import importlib.metadata as md
    lic = {}
    for d in all_deps:
        if d.source.startswith("D03"):
            try:
                m = md.metadata(d.name)
                lic[d.name] = m.get("License-Expression") or m.get("License") or next(
                    (c.split(" :: ")[-1] for c in m.get_all("Classifier") or [] if c.startswith("License ::")), None)
            except md.PackageNotFoundError:
                lic[d.name] = None
    uniq = {}
    for d in all_deps:
        uniq.setdefault((d.ecosystem, d.name, d.version), d)
    queried, advisories = {}, []
    osv = depaudit.probe_osv() if cfg["advisoryNetwork"] else "NOT_ATTEMPTED"
    if cfg["advisoryNetwork"]:
        for (eco, n, v), d in sorted(uniq.items()):
            if eco != "PyPI":
                queried[f"{eco}:{n}=={v}"] = "NOT_SUPPORTED_BY_ROUTE"
                continue
            q = depaudit.query_pypi(n, v)
            queried[f"{eco}:{n}=={v}"] = q["status"]
            for rec in q["records"]:
                advisories.append({"package": n, "version": v, "advisory": rec["id"], "aliases": rec["aliases"],
                                   "fixedIn": rec["fixedIn"], "source": "pypi-json"})
        pc = depaudit.query_pypi("cryptography", "3.3.1")
        positive = {"package": "cryptography==3.3.1", "status": pc["status"], "advisoryCount": len(pc["ids"]),
                    "detected": len(pc["ids"]) > 0, "note": "known-vulnerable version queried only; not installed or executed"}
    else:
        positive = {"status": "NOT_ATTEMPTED"}
    from .controls.sc13 import FIXTURE_ADVISORY
    fx_hit = depaudit.match_advisories([depaudit.Dep("beta", "2.0.0", "PyPI", True)], [FIXTURE_ADVISORY])
    cov = depaudit.coverage(list(uniq.values()), queried, native_assessed=False, osv_status=osv)
    from cryptography.hazmat.backends.openssl.backend import backend
    return {"evidenceClass": "LOCAL_REFERENCE_COMPUTATION", "locks": locks, "uniquePackages": len(uniq),
            "advisoryRoute": "PyPI JSON vulnerabilities field (targeted; same route as published C/D01/D02)",
            "advisoryQueries": queried, "advisoriesFound": advisories,
            "distinctVulnerabilities": [{"package": f"{n}=={v}", "identifiers": g,
                                         "locks": sorted(l["lock"] for l in locks if f"{n}=={v}" in l.get("pins", []))}
                                        for (n, v) in sorted({(a["package"], a["version"]) for a in advisories})
                                        for g in depaudit.distinct_vulnerabilities([{"id": a["advisory"], "aliases": a["aliases"]} for a in advisories if (a["package"], a["version"]) == (n, v)])], "positiveControlLive": positive,
            "positiveControlOffline": {"advisory": FIXTURE_ADVISORY["id"], "matched": bool(fx_hit)},
            "osvStatus": osv, "coverage": cov, "d03Licenses": lic,
            "nativeBundled": [{"component": "OpenSSL statically bundled in cryptography 51.0.1 wheel",
                               "version": backend.openssl_version_text(), "assessed": False},
                              {"component": "llama.cpp vendored in B03 llama-cpp-python 0.3.38 (sdist build)", "assessed": False,
                               "note": "13 published advisories; fixes inferred by B03, not individually verified"}],
            "preservedHistorical": [
                "C/D01/D02: PyPI JSON 0 advisories over 13 locked packages; positive control cryptography 3.3.1 = 22",
                "B01: pip-audit PYSEC-2026-1845 in pytest 8.4.2 fixed (pytest 9.0.3); OSV blocked",
                "B02: pip-audit 0 known vulnerabilities; OSV not queried",
                "B03: CVE-2025-71176 in pytest 9.0.2 fixed; OSV refused (403)",
                "A: npm audit 0 vulnerabilities over 196 locked packages; npm registry advisories only",
                "Bundled OpenSSL in cryptography wheels not assessed (C01-17, D01-30, D02-37 PARTIAL)"]}


def run_static_repo(out: Path, cfg: dict) -> tuple[dict, dict]:
    root = catalog.repo_root()
    files = [f for f in git_files() if f.is_file()]
    sc = Scanner()
    rep = sc.scan_paths(root, files)
    rep["evidenceClass"] = "LOCAL_REFERENCE_COMPUTATION"
    rep["scope"] = "git ls-files of the working tree (read-only); values never recorded"
    rep["classificationNote"] = "CANDIDATE_UNVERIFIED findings require human review; they are not verified secrets."
    comp = {}
    for p in ("infrastructure/compellio/registry-lab/compose.yaml", "infrastructure/compellio/bcbcti-lab/compose.yaml"):
        doc = json.loads((root / p).read_text())
        comp[p] = container_static.assess_compose(doc)
    cont = {"evidenceClass": "LOCAL_REFERENCE_COMPUTATION", "kind": "STATIC_CONFIGURATION_ONLY",
            "files": comp, "codes": {p: container_static.codes(f) for p, f in comp.items()},
            "note": "Read-only static assessment of laboratory compose definitions; not runtime container security; no engine contacted."}
    return rep, cont


def gate_validation(control_summary: dict) -> dict:
    inv, content = gates.synthetic_complete_inventory()
    st = lambda r: {k: v["status"] for k, v in r.items()}
    scenarios = {}
    scenarios["complete-synthetic"] = st(gates.assess(inv, content))
    drop = [e for e in inv if e["item"] != "CONTROL:SC-05"]
    scenarios["missing-SC-05"] = st(gates.assess(drop, content))
    bad = copy.deepcopy(inv)
    next(e for e in bad if e["item"] == "SCENARIO:BB-07")["artifact"]["sha256"] = "1" * 64
    scenarios["digest-mismatch-BB-07"] = st(gates.assess(bad, content))
    selfrev = copy.deepcopy(inv)
    e = next(e for e in selfrev if e["item"] == "EXPERIMENT:EXP-04"); e["reviewers"] = [{"id": e["producer"], "approved": True, "independent": True}]
    scenarios["self-review-EXP-04"] = st(gates.assess(selfrev, content))
    proto = copy.deepcopy(inv)
    next(e for e in proto if e["item"] == "CONTROL:SC-01")["evidenceClass"] = "CONTROLLED_SYNTHETIC_TARGET"
    scenarios["harness-evidence-for-SC-01"] = st(gates.assess(proto, content))
    hist = copy.deepcopy(inv)
    next(e for e in hist if e["item"] == "INTEGRATION:BCBCTI:sandbox")["evidenceClass"] = "HISTORICAL_PUBLISHED_EVIDENCE"
    scenarios["historical-for-BCBCTI"] = st(gates.assess(hist, content))
    failed = copy.deepcopy(inv)
    next(e for e in failed if e["item"] == "RECOVERY:evidence")["status"] = "FAIL"
    scenarios["failed-recovery"] = st(gates.assess(failed, content))
    expected = {
        "complete-synthetic": {g: "PASS" for g in scenarios["complete-synthetic"]},
        "missing-SC-05": {"GATE-01": "PASS", "GATE-02": "PASS", "GATE-03": "PASS", "GATE-04": "PASS", "GATE-05": "BLOCKED", "GATE-06": "BLOCKED", "GATE-07": "BLOCKED"},
        "digest-mismatch-BB-07": {"GATE-01": "PASS", "GATE-02": "PASS", "GATE-03": "PASS", "GATE-04": "PASS", "GATE-05": "PASS", "GATE-06": "FAIL", "GATE-07": "BLOCKED"},
        "self-review-EXP-04": {"GATE-01": "PASS", "GATE-02": "PASS", "GATE-03": "PASS", "GATE-04": "PASS", "GATE-05": "FAIL", "GATE-06": "BLOCKED", "GATE-07": "BLOCKED"},
        "harness-evidence-for-SC-01": {"GATE-01": "PASS", "GATE-02": "PASS", "GATE-03": "PASS", "GATE-04": "PASS", "GATE-05": "NOT_VERIFIED", "GATE-06": "BLOCKED", "GATE-07": "BLOCKED"},
        "historical-for-BCBCTI": {"GATE-01": "PASS", "GATE-02": "NOT_VERIFIED", "GATE-03": "BLOCKED", "GATE-04": "BLOCKED", "GATE-05": "BLOCKED", "GATE-06": "BLOCKED", "GATE-07": "BLOCKED"},
        "failed-recovery": {"GATE-01": "PASS", "GATE-02": "PASS", "GATE-03": "PASS", "GATE-04": "PASS", "GATE-05": "FAIL", "GATE-06": "BLOCKED", "GATE-07": "BLOCKED"},
    }
    checks = {k: scenarios[k] == expected[k] for k in expected}
    prog = sha256_bytes((catalog.repo_root() / "docs/progress/PROGRESS.md").read_bytes())
    actual = gates.assess(gates.actual_inventory({k: {"status": v["harness"], "sha256": v["fileSha256"]} for k, v in control_summary.items()}, prog))
    return {"mapping": gates.gate_requirements(), "checkerValidation": {"scenarios": scenarios, "expected": expected, "checks": checks,
            "status": "PASS" if all(checks.values()) else "FAIL", "label": "SYNTHETIC_FOR_CHECKER_VALIDATION_ONLY"},
            "actualRepositoryAssessment": {k: {"status": v["status"], "counts": v["counts"]} for k, v in actual.items()},
            "actualItemStates": {k: v["itemStates"] for k, v in actual.items()},
            "formalReleaseGateStatus": {g["id"]: g["status"] for g in catalog.release_gates()},
            "note": "Checker validation does not authorize any release. Formal gate status is taken from the canonical architecture."}


def run_all(out: Path, cfg: dict | None = None) -> dict:
    cfg = {**DEFAULT_CONFIG, **(cfg or {})}
    started = dt.datetime.now(dt.timezone.utc).isoformat()
    out.mkdir(parents=True, exist_ok=False)
    pins = catalog.verify_all_pins()
    dump(out / "source-pins.json", pins)
    if not all(v["ok"] for v in pins.values()):
        raise catalog.PinMismatch("canonical source pin mismatch; refusing to map")
    dump(out / "qualification.json", qualification.qualify())
    controls = run_controls(out, cfg)
    dump(out / "controls-summary.json", {k: {kk: vv for kk, vv in v.items() if kk != "elapsedSeconds"} for k, v in controls.items()})
    lim = Limits(**cfg["limits"])
    perf = {"percentileDefinition": "nearest-rank: P_p = x[ceil(p/100*n)] of sorted successful latencies; None for n=0",
            "throughputDefinition": "successful ops / measured wall seconds of a repetition; median across repetitions",
            "evidenceClass": "LOCAL_REFERENCE_COMPUTATION",
            "benchmarks": [bench.run_benchmark(s, cfg["seed"], lim, **cfg["bench"]) for s in bench.DEFAULT_SUITE],
            "controlElapsedSeconds": {k: v["elapsedSeconds"] for k, v in controls.items()},
            "note": "Small controlled laboratory workloads; no integrated VERITRACE throughput or latency is claimed."}
    dump(out / "performance.json", perf)
    dump(out / "performance-outcomes.json", {b["id"]: {"execution": b["execution"], "outcomeDigest": b.get("outcomeDigest"),
                                                       "totals": b.get("measurement", {}).get("totals")} for b in perf["benchmarks"]})
    limits = bench.resource_limit_suite(lim)
    dump(out / "resource-limits.json", [{k: v for k, v in r.items() if k != "wallSeconds"} for r in limits])
    dump(out / "workload-definitions.json", [{"domain": d, "requirement": r, "status": s} for d, r, s in bench.FUTURE_WORKLOADS])
    with tempfile.TemporaryDirectory(prefix="d03-recovery-") as d:
        rec = recovery.run_all(Path(d), cfg["seed"])
    rec_meas = {s["scenario"]: s.pop("measurement") for s in rec["scenarios"]}
    dump(out / "recovery.json", rec)
    perf["recoveryMeasurements"] = rec_meas
    dump(out / "performance.json", perf)
    dump(out / "dependencies.json", run_dependencies(cfg))
    sec, cont = run_static_repo(out, cfg)
    dump(out / "secrets-repo-scan.json", sec)
    dump(out / "container-static.json", cont)
    dump(out / "regression-inventory.json", {"historical": regression.inventory(), "futureIntegratedChecks": regression.FUTURE_INTEGRATED,
                                             "d03Executions": {k: v["harness"] for k, v in controls.items()},
                                             "note": "Historical counts are as published and are not summed with D03 executions."})
    dump(out / "release-gates.json", gate_validation(controls))
    report.write(out)
    # secrets checker over D03's own generated outputs (must contain no secret values)
    own = Scanner().scan_paths(out, [p for p in out.rglob("*") if p.is_file()])
    dump(out / "secrets-own-output-scan.json", own)
    return manifest.write(out, started, cfg)

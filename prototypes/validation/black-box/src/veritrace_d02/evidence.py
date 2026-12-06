"""Evidence outputs: per-scenario JSON results, CSV summary, failure records with reproduction
commands, Markdown report, and a reproducibility manifest (file digests + environment) that can be
re-verified independently with ``verify-manifest``."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

from . import __version__
from .catalog import BASELINE_COMMIT, repo_root
from .digests import sha256_hex
from .generation import GENERATOR_VERSION
from .vocab import TargetKind

CORRECT_KIND = TargetKind.CONTROLLED_CORRECT.value
FAULT_KIND = TargetKind.CONTROLLED_FAULT.value

PKG_ROOT = Path(__file__).resolve().parents[2]  # prototypes/validation/black-box
MANIFEST_SCHEMA = "veritrace-d02-manifest/1"


def _dump(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=1, sort_keys=False, ensure_ascii=False) + "\n", encoding="utf-8")


def source_tree_digest() -> str:
    h = hashlib.sha256()
    src = PKG_ROOT / "src"
    for p in sorted(src.rglob("*.py")):
        h.update(str(p.relative_to(src)).encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


def _git(*args):
    r = subprocess.run(["git", *args], cwd=repo_root(), capture_output=True, text=True, check=False)
    return r.stdout.strip() if r.returncode == 0 else None


def environment() -> dict:
    locks = {}
    for name in ("requirements.lock", "requirements-dev.lock"):
        p = PKG_ROOT / name
        if p.exists():
            locks[name] = sha256_hex(p.read_bytes())
    try:
        from importlib.metadata import version  # noqa: PLC0415

        deps = {d: version(d) for d in ("cryptography", "rfc8785")}
    except Exception:  # noqa: BLE001
        deps = {}
    dirty = _git("status", "--porcelain", "--", str(PKG_ROOT))
    return {"evaluator": "veritrace-d02", "version": __version__, "generatorVersion": GENERATOR_VERSION,
            "python": platform.python_version(), "implementation": sys.implementation.name,
            "platform": platform.platform(terse=True), "machine": platform.machine(),
            "gitHead": _git("rev-parse", "HEAD"), "baselineCommit": BASELINE_COMMIT,
            "frameworkWorkingTreeUncommitted": bool(dirty), "sourceTreeSha256": source_tree_digest(),
            "lockSha256": locks, "runtimeDependencies": deps}


def summary_rows(results: list[dict]) -> list[dict]:
    rows = []
    for r in results:
        for t in r["targets"]:
            c = t["counts"]
            rows.append({"scenario": r["scenario"], "target": t["target"]["target_id"], "kind": t["target"]["kind"],
                         "evidenceLevel": t["evidenceLevel"], "status": t["status"], "cases": c.get("total", 0),
                         "scored": c.get("scored", 0), "pass": c.get("CASE_PASS", 0), "fail": c.get("CASE_FAIL", 0),
                         "timeout": c.get("CASE_TIMEOUT", 0), "targetError": c.get("CASE_TARGET_ERROR", 0),
                         "resourceLimit": c.get("CASE_RESOURCE_LIMIT", 0), "unsupported": c.get("CASE_UNSUPPORTED", 0),
                         "evaluatorError": c.get("CASE_EVALUATOR_ERROR", 0), "diagnostic": c.get("CASE_DIAGNOSTIC", 0),
                         "notExecuted": c.get("CASE_NOT_EXECUTED", 0),
                         "faultDetected": "" if "detected" not in t else str(t["detected"]).lower(),
                         "harnessStatus": r["harnessStatus"], "formalStatus": r["formalStatus"]})
        for p in r["productTargets"]:
            rows.append({"scenario": r["scenario"], "target": p["target"]["target_id"], "kind": p["target"]["kind"],
                         "evidenceLevel": "", "status": p["status"], "cases": 0, "scored": 0, "pass": 0, "fail": 0,
                         "timeout": 0, "targetError": 0, "resourceLimit": 0, "unsupported": 0, "evaluatorError": 0,
                         "diagnostic": 0, "notExecuted": p["casesInInventory"], "faultDetected": "",
                         "harnessStatus": r["harnessStatus"], "formalStatus": r["formalStatus"]})
    return rows


def failure_records(results: list[dict], run_args: dict) -> list[dict]:
    out = []
    for r in results:
        for t in r["targets"]:
            for c in t["cases"]:
                if c["verdict"] in ("CASE_PASS", "CASE_DIAGNOSTIC"):
                    continue
                cmd = (f"python -m veritrace_d02 replay --scenario {r['scenario']} --seed-from results/{r['scenario']}.json "
                       f"--variants {r['variantsPerCategory']} --target {t['target']['target_id']} --case {c['case']}")
                out.append({"scenario": r["scenario"], "target": t["target"]["target_id"], "targetKind": t["target"]["kind"],
                            "case": c["case"], "category": c["category"], "verdict": c["verdict"], "reasons": c["reasons"],
                            "inputDigest": c["inputDigest"], "referenceDigest": c["referenceDigest"],
                            "outputDigest": c["outputDigest"], "expectedForNegativeControl":
                                t["target"]["kind"] == FAULT_KIND, "reproduce": cmd, "runArgs": run_args})
    return out


def report_markdown(results: list[dict], env: dict, run_args: dict) -> str:
    L = ["# VERITRACE D02 black-box harness run report", "",
         "Generated from actual harness execution. **Harness PASS is not a formal scenario PASS.** Every formal BB "
         "scenario remains BLOCKED (P38 prerequisites absent; product, Registry and BCBCTI targets unavailable).", "",
         f"- Evaluator: veritrace-d02 {env['version']} (generator {env['generatorVersion']}), Python {env['python']} "
         f"({env['implementation']})", f"- Git HEAD: `{env['gitHead']}`; baseline `{env['baselineCommit']}`; "
         f"framework working tree uncommitted: {env['frameworkWorkingTreeUncommitted']}",
         f"- Source tree SHA-256: `{env['sourceTreeSha256']}`", f"- Run arguments: `{json.dumps(run_args, sort_keys=True)}`", "",
         "| Scenario | Harness | Formal | Cases (scored/diag) | Correct target | Faults detected | Reference engine | Metamorphic | Product targets |",
         "|---|---|---|---|---|---|---|---|---|"]
    for r in results:
        corr = next((t for t in r["targets"] if t["target"]["kind"] == CORRECT_KIND), None)
        faults = [t for t in r["targets"] if t["target"]["kind"] == FAULT_KIND]
        det = sum(1 for f in faults if f.get("detected"))
        ref = "; ".join(f"{x.get('agree', 0)}/{x.get('compared', 0)} agree" + (f", {x['notComparable']} n/c" if x.get("notComparable") else "")
                        if "agree" in x else x["status"] for x in r["referenceEngineChecks"]) or "n/a"
        meta = ", ".join(("ok" if m["ok"] else "VIOLATED") + f" ({m.get('n', '-')})" for m in r["metamorphic"]) or "none"
        inv = r["inventory"]
        L.append(f"| {r['scenario']} | {r['harnessStatus']} | {r['formalStatus']} | {inv['scoredCases']}/{inv['diagnosticCases']} | "
                 f"{corr['status'] if corr else '-'} | {det}/{len(faults)} | {ref} | {meta} | "
                 f"{len(r['productTargets'])}× TARGET_UNAVAILABLE |")
    L += ["", "## Harness problems", ""]
    probs = [(r["scenario"], p) for r in results for p in r["harnessProblems"]]
    L += [f"- {s}: {p}" for s, p in probs] or ["- none"]
    L += ["", "## Diagnostics (unscored, unresolved contracts)", ""]
    for r in results:
        for t in r["targets"]:
            if t["target"]["kind"] != CORRECT_KIND:
                continue
            for c in t["cases"]:
                if c["verdict"] == "CASE_DIAGNOSTIC":
                    L.append(f"- {r['scenario']} `{c['category']}`: {'; '.join(c['reasons'])}")
        for x in r["referenceEngineChecks"]:
            for c in x.get("cases", []):
                if c["comparison"] == "DIAGNOSTIC":
                    L.append(f"- {r['scenario']} reference engine `{c['category']}`: {'; '.join(c['notes'])}")
    L += ["", "## Formal prerequisites (blocking)", ""]
    for r in results:
        L.append(f"- **{r['scenario']}**: " + "; ".join(r["formalPrerequisites"]))
    return "\n".join(L) + "\n"


def write_run(results: list[dict], outdir: Path, run_args: dict, extra: dict | None = None) -> Path:
    outdir.mkdir(parents=True, exist_ok=True)
    env = environment()
    for r in results:
        _dump(outdir / "results" / f"{r['scenario']}.json", r)
    rows = summary_rows(results)
    buf = io.StringIO()
    if rows:
        w = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    (outdir / "summary.csv").write_text(buf.getvalue(), encoding="utf-8")
    with open(outdir / "failures.jsonl", "w", encoding="utf-8") as fh:
        for rec in failure_records(results, run_args):
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
    for k, v in (extra or {}).items():
        _dump(outdir / f"{k}.json", v)
    (outdir / "report.md").write_text(report_markdown(results, env, run_args), encoding="utf-8")
    return write_manifest(outdir, env, run_args,
                          {r["scenario"]: {"resultDigest": r["resultDigest"], "harnessStatus": r["harnessStatus"],
                                           "formalStatus": r["formalStatus"]} for r in results})


def write_manifest(outdir: Path, env: dict, run_args: dict, scenario_digests: dict) -> Path:
    files = []
    for p in sorted(outdir.rglob("*")):
        if p.is_file() and p.name not in ("manifest.json", "manifest.json.sha256"):
            files.append({"path": str(p.relative_to(outdir)), "bytes": p.stat().st_size, "sha256": sha256_hex(p.read_bytes())})
    man = {"schema": MANIFEST_SCHEMA, "environment": env, "runArguments": run_args, "scenarioResultDigests": scenario_digests,
           "files": files, "reproduce": "PYTHONPATH=src python -m veritrace_d02 run-all " +
           " ".join(f"--{k} {v}" for k, v in sorted(run_args.items()) if k in ("seed", "variants"))}
    text = json.dumps(man, indent=1, sort_keys=True) + "\n"
    (outdir / "manifest.json").write_text(text, encoding="utf-8")
    (outdir / "manifest.json.sha256").write_text(f"{sha256_hex(text.encode())}  manifest.json\n", encoding="utf-8")
    return outdir / "manifest.json"


def verify_manifest(outdir: Path) -> dict:
    problems = []
    mpath = outdir / "manifest.json"
    if not mpath.exists():
        return {"ok": False, "problems": ["manifest.json missing"]}
    text = mpath.read_bytes()
    side = outdir / "manifest.json.sha256"
    if not side.exists() or side.read_text().split()[0] != sha256_hex(text):
        problems.append("manifest.json digest does not match manifest.json.sha256")
    man = json.loads(text)
    listed = set()
    for f in man.get("files", []):
        listed.add(f["path"])
        p = outdir / f["path"]
        if not p.exists():
            problems.append(f"missing file {f['path']}")
        elif sha256_hex(p.read_bytes()) != f["sha256"]:
            problems.append(f"digest mismatch {f['path']}")
    for p in outdir.rglob("*"):
        rel = str(p.relative_to(outdir))
        if p.is_file() and rel not in listed and p.name not in ("manifest.json", "manifest.json.sha256"):
            problems.append(f"unlisted file {rel}")
    for sid, d in (man.get("scenarioResultDigests") or {}).items():
        rp = outdir / "results" / f"{sid}.json"
        if rp.exists():
            from .runner import result_digest  # noqa: PLC0415

            body = json.loads(rp.read_text())
            if body["resultDigest"] != d["resultDigest"]:
                problems.append(f"result digest mismatch {sid}")
            if result_digest(body) != body["resultDigest"]:
                problems.append(f"result body does not reproduce its resultDigest {sid}")
    return {"ok": not problems, "problems": problems, "files": len(man.get("files", []))}

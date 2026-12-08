"""F05 orchestration: freeze -> fresh isolated lab -> sealed holdout -> execute -> open -> score -> publishable record.

    python3 -m f05 run --repo REPO --candidate-commit SHA [--patch FILE] --label LABEL --out RUN_DIR \
        --private DIR_OUTSIDE_REPO [--expected-product-tree TREE] [--f04-suite DIR]

``--out`` receives only sanitized, publishable material. ``--private`` receives the holdout seed, backups and raw
logs and must be outside the repository.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sys
import time
import traceback
from pathlib import Path

from . import HARNESS_VERSION, freeze, lab as labmod, perf, reuse, security
from .bb import common, s_integrity as si, s_ops as so
from .exp import run as ex
from .vocab import BLOCKED, FAIL, NOT_VERIFIED, PARTIAL, PASS, PRE_FREEZE_COMPONENT, worst

BB_IDS = [f"BB-{i:02d}" for i in range(1, 19)]
EXP_IDS = [f"EXP-{i:02d}" for i in range(1, 13)]


def _w(p: Path, obj) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, sort_keys=True, default=str) + "\n")


def run(a) -> int:
    repo = a.repo.resolve()
    out, private = a.out.resolve(), a.private.resolve()
    out.mkdir(parents=True, exist_ok=True)
    private.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.environ["VERITRACE_REPO_ROOT"] = str(repo)
    log = {"harness": HARNESS_VERSION, "startedAt": common.now(), "steps": []}
    frameworks = reuse.load_frameworks(repo, private / "frameworks")

    cand_dir = private / "candidate"
    exp_info = labmod.export(repo, a.candidate_commit, cand_dir, a.patch)
    lab_dir = Path(a.lab_dir)
    lab = labmod.Lab(cand_dir / "product", lab_dir)
    bringup = lab.fresh(double=True)
    log["steps"].append({"step": "fresh-lab", "rc": bringup["rc"], "at": common.now()})
    patch_meta = exp_info.get("patch")
    manifest = freeze.build(repo, a.candidate_commit, cand_dir, lab_dir=lab_dir, label=a.label,
                            expected_product_tree=a.expected_product_tree, patch=patch_meta)
    manifest["export"] = exp_info
    _w(out / "candidate-freeze-manifest.json", manifest)
    cand_digest = hashlib.sha256(json.dumps(manifest["identity"], sort_keys=True).encode()).hexdigest()

    from .holdout import Holdout
    run_id = f"f05-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    ho = Holdout(private / "holdouts", repo, run_id, cand_digest)
    ctx = common.Ctx(lab, ho, private / "scratch", product_dir=cand_dir / "product")
    (private / "scratch").mkdir(exist_ok=True)
    lib = ex.LibWorker(cand_dir / "product")
    extra = {}

    only = set(a.only.split(",")) if a.only else None

    def step(name, fn, *args):
        if only is not None and name not in only:
            log["steps"].append({"step": name, "skipped": "not selected in this targeted run"})
            return None
        t0 = time.time()
        try:
            r = fn(*args)
            log["steps"].append({"step": name, "ok": True, "seconds": round(time.time() - t0, 1)})
            print(f"[f05] {name} ok {time.time() - t0:.1f}s", file=sys.stderr, flush=True)
            return r
        except Exception as e:  # noqa: BLE001 - a crashed step is recorded, never hidden
            log["steps"].append({"step": name, "ok": False, "seconds": round(time.time() - t0, 1),
                                 "error": repr(e), "trace": traceback.format_exc()[-2500:]})
            print(f"[f05] {name} CRASH {e!r}\n{traceback.format_exc()[-1500:]}", file=sys.stderr, flush=True)
            ctx.cases.append(common.Case(name.split(":")[0], "crash-" + os.urandom(4).hex(), "harness-step-crash",
                                         "NO_EXECUTION", error=repr(e)))
            return None

    step("BB-16", so.bb16, ctx, bringup)
    for sid, fn in (("BB-01", si.bb01), ("BB-02", si.bb02), ("BB-03", si.bb03), ("BB-04", si.bb04), ("BB-05", si.bb05),
                    ("BB-08", si.bb08), ("BB-17", si.bb17), ("BB-06/07", so.bb06_07), ("BB-09", so.bb09),
                    ("BB-12", so.bb12), ("BB-13/14/15", so.bb13_14_15)):
        step(sid, fn, ctx)
    extra["EXP-01"] = step("EXP-01", ex.exp01, ctx)
    step("EXP-02", ex.exp02, ctx, lib)
    step("EXP-03", ex.exp03, ctx, lib)
    step("EXP-04", ex.exp04, ctx, lib)
    step("EXP-07", ex.exp07, ctx, lib)
    lib.close()
    sec = step("SECURITY", security.probes, ctx, lab, repo) or {}
    perf_res = step("PERFORMANCE", perf.run_performance, ctx, lab)
    step("BB-10", so.bb10, ctx)
    step("BB-11", so.bb11, ctx, lab)
    rec = step("RECOVERY", perf.run_recovery, ctx, lab, private)
    tamper = step("SC-11", security.audit_tamper, lab) if rec else None
    bneg = step("SC-16", security.backup_negative, lab, private) if rec else None
    f04 = step("SC-20", security.f04_suite, cand_dir / "product", a.f04_suite, private, lab_dir) if a.f04_suite else None

    # ---- all executions finished: open the seal and score
    commitment = ctx.seal()
    ho.opened()
    cases = common.score_all(ctx)
    log["finishedAt"] = common.now()
    for c in cases:  # never publish scratch paths
        c.pop("trace", None)

    with open(out / "cases.jsonl", "w") as fh:
        for c in cases:
            fh.write(json.dumps(c, sort_keys=True, default=str) + "\n")
    summary = summarize(cases, ctx, sec, perf_res, rec, tamper, bneg, f04, extra)
    summary["sealing"] = {"referenceCommitment": commitment, "expectationChainHead": ctx.expectation_chain,
                          "revealedAfterAllExecutions": True, "salt": ctx._sealed.salt_hex()}
    summary["holdout"] = ho.public_record()
    summary["frameworks"] = frameworks
    summary["candidate"] = {"label": a.label, "class": manifest["candidateClass"], "gate": manifest["finalExecutionGate"],
                            "commit": manifest["identity"]["commit"], "productTree": manifest["productTreeCheck"]["observed"]}
    summary["independence"] = {"class": "SEPARATE_SESSION_AI_EVALUATOR",
                               "humanEvaluation": "ABSENT - not an independent human evaluation; P38 human evaluator and "
                                                  "the EXP-09/EXP-11 human adjudicators are still required"}
    _w(out / "summary.json", summary)
    _w(out / "performance.json", perf_res)
    _w(out / "recovery.json", {"recovery": rec, "auditTamper": tamper, "backupNegative": bneg})
    _w(out / "security-probes.json", sec)
    _w(out / "f04-suite.json", f04)
    _w(out / "run-log.json", log)
    files = sorted(p for p in out.rglob("*") if p.is_file() and p.name != "SHA256SUMS")
    (out / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out)}\n"
                                            for p in files))
    print(json.dumps({k: summary[k] for k in ("scenarios", "experiments", "controls")}, indent=1)[:6000])
    return 0


def _status_of(cases, sid):
    sc = [c for c in cases if c["scenario"] == sid]
    return worst([c["status"] for c in sc]), sc


def summarize(cases, ctx, sec, perf_res, rec, tamper, bneg, f04, extra) -> dict:
    scen = {}
    for sid in BB_IDS:
        st, sc = _status_of(cases, sid)
        cnt = {s: sum(1 for c in sc if c["status"] == s) for s in (PASS, FAIL, BLOCKED, NOT_VERIFIED)}
        scen[sid] = {"status": st, "cases": len(sc), "counts": cnt, "notes": ctx.notes.get(sid, [])}
        if not sc:
            scen[sid]["notes"].append("not executed in this run")
    # BB-18 and EXP-12 are measured but not judged: no preregistered latency/recovery envelope exists
    scen["BB-18"] = {"status": NOT_VERIFIED, "cases": 0, "counts": {},
                     "notes": ["Bounded load and recovery executed and recorded (performance.json, recovery.json); no "
                               "prerecorded latency or recovery criterion exists, so nothing is judged."]}
    if rec and scen["BB-11"]["status"] in (PASS, PARTIAL):
        br = rec.get("backup_restore", {})
        ok = br.get("pre_backup_evidence_exact", "").split("/")[0] == br.get("pre_backup_evidence_exact", "x/y").split("/")[-1]
        scen["BB-11"]["notes"].append(f"isolated restore: pre-backup evidence exact {br.get('pre_backup_evidence_exact')}, "
                                      f"post-backup absent {br.get('post_backup_evidence_absent')}, audit verify rc "
                                      f"{br.get('audit_chain_verify_rc')}")
        if not ok:
            scen["BB-11"]["status"] = FAIL
    exps = {}
    for eid in EXP_IDS:
        if eid in ex.BLOCKED_EXP:
            exps[eid] = {"status": BLOCKED, "reason": ex.BLOCKED_EXP[eid]}
            continue
        if eid == "EXP-12":
            exps[eid] = {"status": NOT_VERIFIED,
                         "reason": "Measurements recorded; the adaptive-versus-fixed batching comparator is not configurable in "
                                   "the candidate and no deadline or benefit was preregistered."}
            continue
        st, sc = _status_of(cases, eid)
        by_class = {}
        for c in sc:
            k = c["evidenceClass"]
            d = by_class.setdefault(k, {PASS: 0, FAIL: 0, BLOCKED: 0, NOT_VERIFIED: 0})
            d[c["status"]] += 1
        exps[eid] = {"status": st, "cases": len(sc), "byEvidenceClass": by_class, "notes": ctx.notes.get(eid, []),
                     "extra": extra.get(eid)}
    return {"scenarios": scen, "experiments": exps, "controls": controls(cases, scen, sec, rec, tamper, bneg, f04)}


def controls(cases, scen, sec, rec, tamper, bneg, f04) -> dict:
    def cs(prefix_scn, cat_prefix=None):
        sel = [c for c in cases if c["scenario"] == prefix_scn and (cat_prefix is None or c["category"].startswith(cat_prefix))]
        return worst([c["status"] for c in sel]) if sel else NOT_VERIFIED

    out = {}
    out["SC-01"] = sec.get("SC-01", {"status": NOT_VERIFIED})
    out["SC-02"] = sec.get("SC-02", {"status": NOT_VERIFIED})
    s03 = sec.get("SC-03", {"status": NOT_VERIFIED})
    out["SC-03"] = {**s03, "status": worst([s03.get("status", NOT_VERIFIED), cs("BB-09", "self-approval"),
                                            cs("BB-12", "mutate")])}
    out["SC-04"] = {"status": PARTIAL if scen["BB-12"]["status"] in (PASS, PARTIAL) else scen["BB-12"]["status"],
                    "reason": "API isolation per BB-12; retrieval/citation isolation not exercisable (no RAG route)."}
    out["SC-05"] = sec.get("SC-05", {"status": NOT_VERIFIED})
    out["SC-06"] = sec.get("SC-06", {"status": NOT_VERIFIED})
    out["SC-07"] = {"status": worst([scen["BB-04"]["status"], scen["BB-17"]["status"]]),
                    "reason": "Wrong key, scope, purpose, domain, chain and version cases through the independent verifier "
                              "(BB-04, BB-17); genuine-chain part BLOCKED."}
    out["SC-08"] = sec.get("SC-08", {"status": NOT_VERIFIED})
    out["SC-09"] = {"status": worst([scen["BB-05"]["status"], cs("BB-03", None)]),
                    "reason": "Malformed, duplicate-property and oversize inputs (BB-05, BB-03 duplicate member)."}
    s10 = sec.get("SC-10", {})
    codes = (s10.get("observed") or {}).get("failed_attempt_statuses") or []
    limited = 429 in codes or (codes and codes[-1] in (423, 429))
    out["SC-10"] = {**s10, "status": PARTIAL if limited else FAIL,
                    "reason": "Login attempts are limited (observed statuses). No general API request quota exists: the "
                              "bounded intake load at concurrency 8 was never limited. Recovery after the lockout window "
                              "was not awaited."}
    t_ok = tamper and tamper.get("before_rc") == 0 and tamper.get("after_rc") not in (0, None) and "applied" in tamper.get("tamper", "")
    out["SC-11"] = {"status": PASS if t_ok else (FAIL if tamper else NOT_VERIFIED), "observed": tamper,
                    "reason": "Audit hash-chain verification detects a single altered row in an isolated restored copy."}
    out["SC-12"] = {"status": worst([scen["BB-08"]["status"], scen["BB-10"]["status"]]),
                    "reason": "Replay and uncertain-outcome cases on the TEST DOUBLE; genuine part BLOCKED."}
    out["SC-13"] = {"status": NOT_VERIFIED, "reason": "No hash-pinned product lock exists and no advisory source is "
                    "reachable from this workspace (network allowlist). Installed distribution identities are recorded in "
                    "the freeze manifest; F04's published scan (npm, NuGet, images NOT assessed) is not re-executed here."}
    out["SC-14"] = {"status": NOT_VERIFIED, "reason": "The candidate runs natively; no container image or compose "
                    "deployment is part of it. Listeners observed loopback-only (BB-16)."}
    out["SC-15"] = {"status": BLOCKED, "reason": "No grounded-answer route in the candidate (F02 not integrated)."}
    br = (rec or {}).get("backup_restore", {})
    restore_ok = br.get("pg_restore_rc") == 0 and str(br.get("pre_backup_evidence_exact", "")).startswith(
        str(br.get("pre_backup_evidence_exact", "x/")).split("/")[-1] + "/") and br.get("audit_chain_verify_rc") == 0
    neg_ok = bneg and bneg.get("truncated_restore_rc", 0) != 0
    out["SC-16"] = {"status": PASS if (restore_ok and neg_ok) else (FAIL if rec else NOT_VERIFIED),
                    "observed": {"restore": br, "negative": bneg},
                    "reason": "Isolated logical backup and restore of a novel checkpoint matched the oracle; a truncated "
                              "backup failed restore. Not an application-consistent, encrypted or off-host backup; no RPO/RTO."}
    out["SC-17"] = {"status": BLOCKED, "reason": "PD-04 (rotation, revocation, validity periods) is open; a REVOKED trust "
                    "entry is refused (BB-04) but current-versus-historical trust outcomes are not implemented."}
    out["SC-18"] = sec.get("SC-18", {"status": BLOCKED})
    s19 = sec.get("SC-19", {})
    o19 = s19.get("observed") or {}
    ok19 = o19.get("self_approval_status") in (403, 404) and o19.get("download_before_approval") == 409 and o19.get("denial_audited")
    out["SC-19"] = {"observed": o19, "status": worst([PASS if ok19 else FAIL, cs("BB-09", "self-approval")]),
                    "reason": "Required: self-approval denied (package and custody) and the denial audited; see observed."}
    if f04:
        fails = f04.get("failures", 0) + f04.get("errors", 0) + f04.get("hangs", 0)
        out["SC-20"] = {"status": FAIL if fails else (PASS if f04.get("tests") else NOT_VERIFIED), "observed": f04,
                        "reason": "F04's published security regression suite run against this exact candidate tree. A "
                                  "failure means a known F04 security regression is present in the candidate."}
    else:
        out["SC-20"] = {"status": NOT_VERIFIED, "reason": "F04 suite not executed"}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="f05")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--repo", type=Path, required=True)
    r.add_argument("--candidate-commit", required=True)
    r.add_argument("--patch", type=Path)
    r.add_argument("--label", required=True)
    r.add_argument("--out", type=Path, required=True)
    r.add_argument("--private", type=Path, required=True)
    r.add_argument("--lab-dir", default="/var/tmp/f05/lab")
    r.add_argument("--expected-product-tree")
    r.add_argument("--f04-suite", type=Path)
    r.add_argument("--only", help="comma-separated step names for a targeted run (others are recorded as not run)")
    a = ap.parse_args(argv)
    if a.cmd == "run":
        repo = a.repo.resolve()
        for p in (a.private.resolve(),):
            try:
                p.relative_to(repo)
                print("refusing: --private must be outside the repository", file=sys.stderr)
                return 2
            except ValueError:
                pass
        return run(a)
    return 2

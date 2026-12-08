"""F02 performance measurements (laboratory, single process). Not a production target or scalability claim.

Sections run independently and merge into one JSON file:
  PYTHONPATH=src VERITRACE_ENGINE_I_SRC=... python3 scripts/f02_perf.py --json OUT.json --sections ml,rag,trust
  PYTHONPATH=src python3 scripts/f02_perf.py --json OUT.json --sections nlp --limit 150
Every NLP case runs in a child process with a hard time limit; an exceeded limit is recorded as TIMEOUT.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing as mp
import os
import platform
import random
import resource
import sys
import time
import tracemalloc
from pathlib import Path

import numpy as np

from veritrace_ai.authz import AIRequestContext
from veritrace_ai.contracts import build_result, validate_result
from veritrace_ai.ml import synthetic as S
from veritrace_ai.ml.engine import F02InferenceEngine
from veritrace_ai.ml.train import train_candidates
from veritrace_ai.nlp.service import NLPService
from veritrace_ai.rag.service import RAGService

PROSE = ("APT28 exploited CVE-2023-23397 against the mail server. Researchers suspect APT29 exploited CVE-2021-44228. "
         "Analysts confirmed beaconing to 203.0.113.50 from host web-01. FIN7 did not use CVE-2017-11882. ")
NOBREAK = "APT28 exploited CVE-2023-23397 and suspected FIN7 used 198.51.100.4 and possibly evil.example "


def stats(xs):
    xs = list(xs)
    return {"n": len(xs), "p50": float(np.percentile(xs, 50)), "p95": float(np.percentile(xs, 95)),
            "p99": float(np.percentile(xs, 99)) if len(xs) >= 100 else None, "max": float(max(xs))}


def timed(fn, n):
    out = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t)
    return out


def actx(role, tenant="tenant-alpha", classes=("PUBLIC", "INTERNAL", "RESTRICTED")):
    return AIRequestContext(tenant, "perf", (role,), "PERF", "case-1", allowed_classifications=frozenset(classes))


def section_ml(work: Path) -> dict:
    g = S.generate(3000, seed=4242)
    cands, _ = train_candidates(g["units"], g["labels"], profile=S.PROFILE, out_dir=work / "ml",
                                dataset_ref={"class": "SYNTHETIC"})
    out = {}
    units = g["units"][:1000]
    for kind, c in cands.items():
        eng = F02InferenceEngine.load(c.bundle_dir, c.manifest_sha256, expected_policy_sha256=c.policy_sha256)
        X = eng.featurize(units)
        tracemalloc.start()
        eng.predict_many(units)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        out[kind] = {"featureExtraction1000UnitsSeconds": stats(timed(lambda: eng.featurize(units), 5)),
                     "artifactScore1000UnitsSeconds": stats(timed(lambda: eng.model.score(X), 5)),
                     "predictMany1000UnitsSeconds": stats(timed(lambda: eng.predict_many(units), 3)),
                     "singleUnitPredictSeconds": stats(timed(lambda: eng.predict(units[7]), 300)),
                     "predictMany1000PeakTracedBytes": peak, "features": int(X.shape[1])}
        print("ml", kind, round(out[kind]["singleUnitPredictSeconds"]["p50"], 5), flush=True)
    return {"workload": "f02-synth-hdfs/1 seed 4242; 1000 units, 13-20 events per unit", "models": out}


def _nlp_once(kw, text, reps):
    svc = NLPService(**kw)
    b = text.encode()
    ev = {"evidenceId": "p", "evidenceVersion": "1", "tenantId": "tenant-alpha",
          "sha256": hashlib.sha256(b).hexdigest(), "classification": "INTERNAL"}
    c = actx("ACT-FORENSIC")
    holder = {}
    lat = timed(lambda: holder.__setitem__("r", svc.extract(c, evidence=ev, content=b)), reps)  # no tracemalloc
    r = holder["r"]
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss  # fresh child process per case
    return {"bytes": len(b), "latencySeconds": stats(lat), "childMaxRssKiB": rss, "findings": len(r["findings"]),
            "chunks": r["native"]["chunks"], "jobState": r["jobState"]}


def _child(q, kw, text, reps):
    q.put(_nlp_once(kw, text, reps))


def nlp_limited(kw, text, reps, limit):
    ctx = mp.get_context("fork")
    q = ctx.Queue()
    p = ctx.Process(target=_child, args=(q, kw, text, reps))
    t = time.perf_counter()
    p.start()
    p.join(limit)
    if p.is_alive():
        p.terminate()
        p.join()
        return {"bytes": len(text.encode()), "status": "TIMEOUT", "limitSeconds": limit,
                "elapsedSeconds": round(time.perf_counter() - t, 1)}
    try:
        return q.get(timeout=5)
    except Exception:
        return {"status": "CHILD_FAILED", "exitCode": p.exitcode}


def section_nlp(limit: float, sizes) -> dict:
    out = {"chunkPolicy": {"thresholdChars": 100_000, "maxChunkChars": 50_000}, "perCaseLimitSeconds": limit}
    for label, unit in (("prose", PROSE), ("noSentenceBreaks", NOBREAK)):
        for size in sizes:
            text = (unit * (size // len(unit) + 1))[:size]
            reps = 15 if size <= 10_000 else 3 if size <= 100_000 else 1
            row = {"chunked": nlp_limited({}, text, reps, limit)}
            if size <= 500_000:
                row["unchunked"] = nlp_limited({"chunk_threshold_chars": 10**9, "max_unbroken_chars": 10**9}, text, reps, limit)
            out[f"{label}_{size}"] = row
            print("nlp", label, size, {k: v.get("status") or round(v["latencySeconds"]["p50"], 3) for k, v in row.items()},
                  flush=True)
    return out


def section_rag() -> dict:
    rng = random.Random(5)
    words = ["host", "beacon", "domain", "shell", "registry", "task", "loader", "upload", "outbound", "credential"]
    out = {"note": "LLM inference latency not measured: no language-model runtime is available (PD-06/PD-07)."}
    for n_docs in (100, 1000, 5000):
        svc = RAGService()
        c = actx("ACT-ANALYST", classes=("PUBLIC", "INTERNAL"))
        t0 = time.perf_counter()
        for i in range(n_docs):
            text = " ".join(f"The {rng.choice(words)} {rng.choice(words)} item-{i}-{k} was observed on ws-{i % 97}."
                            for k in range(6))
            b = text.encode()
            svc.index_evidence(c, evidence={"evidenceId": f"d{i}", "evidenceVersion": "1", "tenantId": "tenant-alpha",
                                            "sha256": hashlib.sha256(b).hexdigest(), "classification": "INTERNAL"},
                               content=b, case_ids=["case-1"],
                               source={"sourceId": "s", "sourceType": "SYNTHETIC", "attribution": "perf", "provenance": "perf"},
                               observed_at="2026-12-01T00:00:00Z", ingested_at="2026-12-01T00:00:00Z")
        index_s = time.perf_counter() - t0
        lat, vlat = [], []
        for _ in range(30):
            q = f"which {rng.choice(words)} was observed on ws-{rng.randint(0, 96)}"
            t = time.perf_counter()
            r = svc.explain(c, query_id="q", query=q, mode="EXTRACTIVE_BASELINE")
            lat.append(time.perf_counter() - t)
            vlat.extend(timed(lambda: validate_result(r), 1))
        out[f"docs_{n_docs}"] = {"indexSeconds": round(index_s, 3), "explainExtractiveSeconds": stats(lat),
                                 "envelopeValidationSeconds": stats(vlat)}
        print("rag", n_docs, round(out[f"docs_{n_docs}"]["explainExtractiveSeconds"]["p50"], 4), flush=True)
    return out


def section_trust() -> dict:
    try:
        from veritrace_ai.trust_boundary import evaluate_with_models, load_engine_i
        T = load_engine_i()
        from veritrace_c03.common import ok
    except Exception as exc:
        return {"status": "NOT_MEASURED", "reason": str(exc)}
    ti = T.TrustInput("tenant-alpha", "ev-1", "1", 1, (ok("raw_sha256"), ok("manifest_digest")),
                      ok("ed25519_signature"), ok("signer_trust"))
    pol = T.TrustPolicy("p", "1", frozenset({"raw_sha256", "manifest_digest"}), "manifest-signing",
                        frozenset({T.Dim.I, T.Dim.A}))
    e = build_result(discipline="ML", capability="CAP-18-02", tenant_id="tenant-alpha", job_id="j", requested_by="u",
                     state_history=["REQUESTED", "QUEUED", "RUNNING", "RESULT_READY"],
                     model={"kind": "ML", "modelId": "m", "version": "1", "runtime": "GENUINE_MODEL",
                            "trainingData": "SYNTHETIC"}, input_refs=[], findings=[],
                     confidence={"value": 0.5, "semantics": "ANOMALY_SCORE_NOT_PROBABILITY", "calibrated": False},
                     uncertainty={}, limitations=[], decision_policy={}, human_review={"required": False},
                     evidence_state="UNVERIFIED", protected_integrity=[], native={"result": {"state": "NORMAL"}})
    s = stats(timed(lambda: evaluate_with_models(T, ti, pol, [e]), 200))
    print("trust", round(s["p50"], 5), flush=True)
    return {"evaluateWithModelsSeconds": s, "note": "two Engine I evaluations plus the noncompensation comparison"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", required=True)
    ap.add_argument("--sections", default="ml,nlp,rag,trust")
    ap.add_argument("--limit", type=float, default=150.0)
    ap.add_argument("--sizes", default="1000,10000,100000,500000,1900000")
    ap.add_argument("--work", default="/tmp/f02/perf")
    a = ap.parse_args(argv)
    path = Path(a.json)
    res = json.loads(path.read_text()) if path.exists() else {}
    cpu = next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), "unknown")
    res.update({"schema": "veritrace.f02.performance_results.v1",
                "evidenceClass": "LABORATORY_SINGLE_PROCESS_MEASUREMENT_NOT_A_TARGET",
                "hardware": {"cpu": cpu, "logicalCpus": os.cpu_count(),
                             "memTotalKiB": int(next(l.split()[1] for l in open("/proc/meminfo") if l.startswith("MemTotal")))},
                "runtime": {"python": sys.version.split()[0], "numpy": np.__version__, "platform": platform.platform()}})
    M = res.setdefault("measurements", {})
    runs = res.setdefault("sectionRuns", {})
    sizes = [int(x) for x in a.sizes.split(",")]
    for sec in a.sections.split(","):
        t0 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if sec == "nlp":
            prev = M.get("nlp", {})
            prev.update(section_nlp(a.limit, sizes))
            M["nlp"] = prev
        else:
            M[sec] = {"ml": lambda: section_ml(Path(a.work)), "rag": section_rag, "trust": section_trust}[sec]()
        runs[sec] = {"startedUtc": t0, "finishedUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                     "maxRssKiB": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
        path.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

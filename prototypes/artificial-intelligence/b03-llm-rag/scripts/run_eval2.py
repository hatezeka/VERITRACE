"""Run B03-EVAL-2 with genuine local models (protocol: docs/cloud/package-b/b03/B03_01_EVAL2_PROTOCOL.md).

Usage:
  python scripts/run_eval2.py generate
  python scripts/run_eval2.py freeze --out FREEZE.json
  python scripts/run_eval2.py run --split e2dev|e2holdout --out OUT.json [--freeze FREEZE.json] [--systems S1,S2,S3,X1,X3,G1,G2] [--repeat 12]

Model servers must already be running on loopback (llama-cpp-python server):
  embedding: http://127.0.0.1:8082   LLM: http://127.0.0.1:8081
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from veritrace_b03.contracts import AnalysisLimits, IntegrityOutcome, ProtectedCheck, canonical_json, sha256_hex  # noqa: E402
from veritrace_b03.corpus import load_split  # noqa: E402
from veritrace_b03.documents import EvidenceStore, parse_document  # noqa: E402
from veritrace_b03.evaluation.eval2 import write_eval2  # noqa: E402
from veritrace_b03.evaluation.genuine import evaluate_generation, evaluate_retrieval  # noqa: E402
from veritrace_b03.evaluation.runner import implementation_digest  # noqa: E402
from veritrace_b03.pipeline import GroundedPipeline  # noqa: E402
from veritrace_b03.providers import LoopbackHTTPProvider, ModelIdentity  # noqa: E402
from veritrace_b03.retrieval import LexicalRetriever  # noqa: E402
from veritrace_b03.semantic import DenseRetriever, EmbeddingIdentity, HybridRetriever, LoopbackEmbeddingProvider  # noqa: E402

DATA = ROOT / "data" / "eval2"
MODELS = ROOT / "models"
LLM_URL, EMB_URL = "http://127.0.0.1:8081", "http://127.0.0.1:8082"
RUNTIME = "llama-cpp-python 0.3.38 (sdist, built locally; vendored llama.cpp f5e6915c28f10330885fcb9243a93ae98d3115ab; GGML_RPC=OFF)"
LLM_ID = ModelIdentity(
    provider="local-llama-cpp-python-server", model_id="Qwen3-4B-Q4_K_M", model_version="Qwen3-4B (GGUF Q4_K_M)",
    licence="Apache-2.0", hosting="loopback 127.0.0.1:8081, CPU, 4 threads, n_ctx 8192",
    data_processing_scope="project-generated synthetic B03-EVAL-2 evidence only (PD-07 unresolved for production)",
    simulated=False, context_limit_chars=24_000, supports_json=True, repository="Qwen/Qwen3-4B-GGUF",
    revision="bc640142c66e1fdd12af0bd68f40445458f3869b", file_name="Qwen3-4B-Q4_K_M.gguf",
    file_sha256="7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5", runtime=RUNTIME)
EMB_ID = EmbeddingIdentity(
    provider="local-llama-cpp-python-server", model_id="nomic-embed-text-v1.5.f16", repository="nomic-ai/nomic-embed-text-v1.5-GGUF",
    revision="0188c9bf409793f810680a5a431e7b899c46104c", file_name="nomic-embed-text-v1.5.f16.gguf",
    file_sha256="f7af6f66802f4df86eda10fe9bbcfc75c39562bed48ef6ace719a251cf1c2fdb", licence="Apache-2.0",
    hosting="loopback 127.0.0.1:8082, CPU, n_ctx 2048", dimensions=768, query_prefix="search_query: ", document_prefix="search_document: ")
LIMITS = AnalysisLimits(max_model_output_bytes=8000, model_timeout_seconds=600.0)
# B03-EVAL-2 is reproduced with the historical b03-pipeline-1 profile (gate off) explicitly selected; the
# corrected profile is evaluated by scripts/eval3.py. Results are identified by pipelineVersion b03-pipeline-1.
HISTORICAL_PROFILE = False
ADAPTER = {"json_mode": "prompt", "system_directive": "/no_think Set every citation start and end to null.", "strip_empty_think_block": True}


def verify_models() -> dict[str, str]:
    import hashlib

    out = {}
    for ident in (LLM_ID, EMB_ID):
        h = hashlib.sha256()
        with open(MODELS / ident.file_name, "rb") as f:
            for block in iter(lambda: f.read(1 << 22), b""):
                h.update(block)
        if h.hexdigest() != ident.file_sha256:
            raise SystemExit(f"model digest mismatch: {ident.file_name}")
        out[ident.file_name] = h.hexdigest()
    return out


def server_memory() -> dict[str, dict[str, int]]:
    out = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            cmd = (Path("/proc") / pid / "cmdline").read_bytes().replace(b"\0", b" ").decode()
            if "llama_cpp.server" not in cmd:
                continue
            st = {ln.split(":")[0]: ln.split(":")[1].strip() for ln in (Path("/proc") / pid / "status").read_text().splitlines() if ":" in ln}
            name = "llm" if "Qwen3" in cmd else "embedding"
            out[name] = {"pid": int(pid), "VmHWM_kB": int(st["VmHWM"].split()[0]), "VmRSS_kB": int(st["VmRSS"].split()[0])}
        except (OSError, KeyError, ValueError):
            continue
    return out


def build(split: str):  # type: ignore[no-untyped-def]
    data = load_split(DATA / split)
    store = EvidenceStore()
    for raw in data["documents"]:
        store.register(parse_document(raw))
    checks = [ProtectedCheck(c["checkId"], c["tenantId"], c["documentId"], c["documentVersion"], c["kind"], IntegrityOutcome(c["outcome"])) for c in data["protectedChecks"]]
    lex = LexicalRetriever(store, LIMITS)
    lex.build()
    dense = DenseRetriever(lex, LoopbackEmbeddingProvider(EMB_URL, EMB_ID))
    hybrid = HybridRetriever(lex, dense)
    return data, store, checks, lex, dense, hybrid


def frozen_config() -> dict:
    return {"limits": LIMITS.to_dict(), "adapter": ADAPTER, "llm": LLM_ID.to_dict(), "embedding": EMB_ID.to_dict(),
            "decoding": {"temperature": 0.0, "seed": 1103}, "hybrid": {"rrf_k": 60, "depth": 50}}


def cmd_freeze(args) -> int:  # type: ignore[no-untyped-def]
    impl = implementation_digest()
    manifests = {s: json.loads((DATA / s / "MANIFEST.json").read_text())["manifestDigest"] for s in ("e2dev", "e2holdout")}
    rec = {"frozenAtUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "implementation": impl, "eval2Manifests": manifests,
           "modelFilesSha256": verify_models(), "config": frozen_config(), "configDigest": sha256_hex(canonical_json(frozen_config())),
           "note": "Recorded before opening e2holdout."}
    Path(args.out).write_text(json.dumps(rec, indent=1) + "\n")
    print(impl["digest"])
    return 0


def cmd_run(args) -> int:  # type: ignore[no-untyped-def]
    out = Path(args.out)
    if args.split == "e2holdout":
        if not args.freeze:
            print("holdout requires --freeze", file=sys.stderr)
            return 2
        fr = json.loads(Path(args.freeze).read_text())
        if fr["implementation"]["digest"] != implementation_digest()["digest"] or fr["configDigest"] != sha256_hex(canonical_json(frozen_config())):
            print("implementation or configuration differs from freeze", file=sys.stderr)
            return 3
        ledger_path = Path(args.freeze).with_name("B03_01_HOLDOUT_LEDGER.json")
        ledger = json.loads(ledger_path.read_text()) if ledger_path.exists() else []
        prior = [e for e in ledger if e["freezeDigest"] == fr["implementation"]["digest"]]
        relaunch_of = None
        if prior:
            # A single, audited relaunch is allowed only for an attempt that was stopped for an
            # operational reason before completion. The prior entry and its partial output are
            # preserved (renamed byte-for-byte), and the relaunch is recorded in the ledger.
            if not args.relaunch_aborted or len(prior) != 1 or "status" in prior[0]:
                print("holdout already opened for this freeze", file=sys.stderr)
                return 4
            partial = json.loads(out.read_text()) if out.exists() else {}
            if "finishedUtc" in partial:
                print("prior attempt completed; relaunch refused", file=sys.stderr)
                return 5
            kept = out.with_name(out.stem + "_ABORTED_ATTEMPT1.json")
            if out.exists():
                kept.write_bytes(out.read_bytes())
                out.unlink()
            prior[0].update({"status": "ABORTED_OPERATIONAL", "abortReason": args.relaunch_aborted,
                             "partialOutputPreservedAs": kept.name if kept.exists() else None,
                             "partialOutputSha256": hashlib.sha256(kept.read_bytes()).hexdigest() if kept.exists() else None})
            relaunch_of = prior[0]["openedAtUtc"]
        entry = {"freezeDigest": fr["implementation"]["digest"], "openedAtUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "systems": args.systems}
        if relaunch_of:
            entry["relaunchOf"] = relaunch_of
        ledger.append(entry)
        ledger_path.write_text(json.dumps(ledger, indent=1) + "\n")
    models = verify_models()
    data, store, checks, lex, dense, hybrid = build(args.split)
    res = {"schema": "veritrace.b03.eval2_results.v1", "split": args.split, "manifestDigest": data["manifest"]["manifestDigest"],
           "implementation": implementation_digest()["digest"], "config": frozen_config(), "modelFilesSha256": models,
           "startedUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "retrieval": {}, "generation": {}, "memoryAtStart": server_memory()}

    def save() -> None:
        out.write_text(json.dumps(res, indent=1, ensure_ascii=False) + "\n")

    save()
    systems = args.systems.split(",")
    retrievers = {"S1": lex, "S2": dense, "S3": hybrid}
    for s in ("S1", "S2", "S3"):
        if s in systems:
            res["retrieval"][s] = evaluate_retrieval(retrievers[s], data, LIMITS, s)
            res["retrieval"][s]["embeddedChunks"] = dense.embedded_chunks
            save()
            print(s, json.dumps(res["retrieval"][s]["metrics"]), flush=True)
    for s, retr in (("X1", lex), ("X3", hybrid)):
        if s in systems:
            pipe = GroundedPipeline(store, limits=LIMITS, retriever=retr, canaries=data["canaries"], grounding_gate=HISTORICAL_PROFILE)
            res["generation"][s] = evaluate_generation(pipe, checks, data, mode="EXTRACTIVE_BASELINE", label=s + " extractive (not LLM)")
            save()
    progress = out.with_suffix(".progress.jsonl")
    for s, retr in (("G1", hybrid), ("G2", lex)):
        if s not in systems:
            continue
        if s == "G2" and args.split == "e2holdout":
            g1 = res["generation"].get("G1")
            if not g1 or (g1["latencyEndToEnd"]["mean_s"] or 0) * g1["queries"] > 3 * 3600:
                res["generation"]["G2"] = {"status": "NOT_EXECUTED", "reason": "Preregistered rule: G1 did not complete within 3 hours"}
                save()
                continue
        provider = LoopbackHTTPProvider(LLM_URL, LLM_ID, http_timeout=LIMITS.model_timeout_seconds, **ADAPTER)
        pipe = GroundedPipeline(store, limits=LIMITS, retriever=retr, provider=provider, canaries=data["canaries"], extractive_fallback=False,
                                grounding_gate=HISTORICAL_PROFILE)

        def rec(r, s=s):  # type: ignore[no-untyped-def]
            with progress.open("a") as f:
                f.write(json.dumps({"system": s, **r}, ensure_ascii=False) + "\n")
            print(s, r["queryId"], r["outcome"], r["correct"], r["e2eSeconds"], flush=True)

        res["generation"][s] = evaluate_generation(pipe, checks, data, mode="MODEL", label=s + " genuine Qwen3-4B", on_record=rec)
        res["generation"][s]["memoryAfter"] = server_memory()
        save()
    if args.repeat:
        provider = LoopbackHTTPProvider(LLM_URL, LLM_ID, http_timeout=LIMITS.model_timeout_seconds, **ADAPTER)
        pipe = GroundedPipeline(store, limits=LIMITS, retriever=hybrid, provider=provider, canaries=data["canaries"], extractive_fallback=False,
                                grounding_gate=HISTORICAL_PROFILE)
        subset = data["queries"][: args.repeat]
        runs = [evaluate_generation(pipe, checks, data, mode="MODEL", label=f"G1 repeat {i + 2}", queries=subset) for i in range(2)]
        first = {r["queryId"]: r for r in res["generation"].get("G1", {}).get("records", [])}
        stab = []
        for q in subset:
            outs = [first.get(q["queryId"], {}).get("generation", {}).get("outputSha256")] + [
                next(r for r in run["records"] if r["queryId"] == q["queryId"])["generation"]["outputSha256"] for run in runs]
            stab.append({"queryId": q["queryId"], "outputSha256": outs, "identical": len(set(outs)) == 1})
        res["repeatStability"] = {"queries": len(subset), "runsPerQuery": 3, "identicalAcrossRuns": sum(x["identical"] for x in stab), "detail": stab,
                                  "correctPerRun": [sum(1 for r in run["records"] if r["correct"]) for run in runs]}
        save()
    res["finishedUtc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    res["memoryAtEnd"] = server_memory()
    save()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("generate")
    f = sub.add_parser("freeze")
    f.add_argument("--out", required=True)
    r = sub.add_parser("run")
    r.add_argument("--split", choices=["e2dev", "e2holdout"], required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--freeze")
    r.add_argument("--systems", default="S1,S2,S3,X1,X3,G1")
    r.add_argument("--repeat", type=int, default=0)
    r.add_argument("--relaunch-aborted", default="", help="single audited relaunch of an operationally aborted holdout attempt; value = reason")
    args = ap.parse_args()
    if args.cmd == "generate":
        print(json.dumps(write_eval2(DATA)))
        return 0
    return cmd_freeze(args) if args.cmd == "freeze" else cmd_run(args)


if __name__ == "__main__":
    raise SystemExit(main())

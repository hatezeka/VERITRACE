"""B03-EVAL-3 (PROPOSED, NOT OPENED). Protocol: docs/cloud/package-b/b03/B03_EVAL3_PROPOSED_PROTOCOL.md.

Roles are separated. The *target environment* (this repository and its model
servers) never chooses the holdout seed and never holds the expected answers.
The *independent evaluator* chooses the seed, generates the split outside the
target environment, keeps the reference file and gives the target only the
target-visible package (no reference fields, opaque identifiers, no seed).

Target environment (this repository):
  python scripts/eval3.py generate-dev
  python scripts/eval3.py run --split e3dev --out OUT.json [--systems X1,X1C,G1,G1C]   # dev only; scored inline
  python scripts/eval3.py freeze --out FREEZE.json                                       # candidate identity, no holdout
  python scripts/eval3.py register-holdout --freeze F --target DIR --reference-commitment SHA256 --authorization-ref REF
  python scripts/eval3.py run --target DIR --freeze F --out OUT.json                     # holdout: records only, once

Independent evaluator (outside the target environment):
  python scripts/eval3.py evaluator-package --seed-file SEED --target-out DIR --reference-out REF.json
  python scripts/eval3.py score --results OUT.json --reference REF.json --out SCORES.json
  python scripts/eval3.py adjudication-sheet --results OUT.json --reference REF.json --out SHEET.json

Systems: X1 = extractive BM25 baseline, historical profile (gate off); X1C = same, gate on;
G1 = hybrid + Qwen3-4B historical profile (gate off, prompt JSON mode); G1C = corrected
candidate (gate on, schema-constrained JSON mode; the pipeline refuses schema mode without the gate).
"""
from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import run_eval2 as R  # noqa: E402  (model identities and limits are unchanged from B03.01)
from veritrace_b03 import grounding, output_schema  # noqa: E402
from veritrace_b03.contracts import IntegrityOutcome, ProtectedCheck, canonical_json, sha256_hex  # noqa: E402
from veritrace_b03.corpus import load_split, write_split  # noqa: E402
from veritrace_b03.documents import EvidenceStore, parse_document  # noqa: E402
from veritrace_b03.evaluation import eval3 as E  # noqa: E402
from veritrace_b03.evaluation.genuine import auth_for, latency_summary  # noqa: E402
from veritrace_b03.evaluation.runner import implementation_digest  # noqa: E402
from veritrace_b03.pipeline import PIPELINE_VERSION, GroundedPipeline, GroundedQuery  # noqa: E402
from veritrace_b03.providers import LoopbackHTTPProvider  # noqa: E402
from veritrace_b03.retrieval import LexicalRetriever  # noqa: E402
from veritrace_b03.semantic import DenseRetriever, HybridRetriever, LoopbackEmbeddingProvider  # noqa: E402

DATA = ROOT / "data" / "eval3"
DOCS = REPO / "docs" / "cloud" / "package-b" / "b03"
EVIDENCE = DOCS / "evidence"
PROTOCOL = DOCS / "B03_EVAL3_PROPOSED_PROTOCOL.md"
LEDGER = EVIDENCE / "B03_EVAL3_HOLDOUT_LEDGER.json"
JSON_MODE_CANDIDATE = "schema"  # fixed before any EVAL-3 output exists
SYSTEMS = {  # label -> (gate, json mode or None for the extractive baseline)
    "X1": (False, None), "X1C": (True, None), "G1": (False, "prompt"), "G1C": (True, JSON_MODE_CANDIDATE)}
GENERATOR_FUNCS = ("_w", "_ip", "_date", "_near_miss", "_doc", "_compose", "generate", "split_for_evaluator")
METRIC_FUNCS = ("record_from_result", "score_record", "wilson", "_ratio", "summarize", "evaluate_records", "_latency")
NOT_DRAWN = "NOT_DRAWN: chosen later by the independent evaluator outside the target environment"


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def candidate_config() -> dict[str, Any]:
    return {"limits": R.LIMITS.to_dict(), "historicalAdapter": R.ADAPTER, "candidateAdapter": {**R.ADAPTER, "json_mode": JSON_MODE_CANDIDATE},
            "llm": R.LLM_ID.to_dict(), "embedding": R.EMB_ID.to_dict(), "decoding": {"temperature": 0.0, "seed": 1103, "retries": 0},
            "retrieval": {"candidate": "hybrid RRF (BM25 + dense)", "rrf_k": 60, "depth": 50, "baseline": "BM25 lexical"},
            "pipelineVersion": PIPELINE_VERSION, "gateVersion": grounding.GATE_VERSION,
            "modelOutputSchemaVersion": output_schema.MODEL_OUTPUT_JSON_SCHEMA_VERSION,
            "systems": {k: {"groundingGate": g, "jsonMode": m} for k, (g, m) in SYSTEMS.items()},
            "generator": E.GENERATOR_VERSION, "referenceVersion": E.REFERENCE_VERSION, "holdoutFamilies": E.HOLDOUT_FAMILIES}


def _source_digest(names: tuple[str, ...], extra: Any = None) -> str:
    src = {n: inspect.getsource(getattr(E, n)) for n in names}
    return sha256_hex(canonical_json({"sources": src, "extra": extra}))


def generator_digest() -> str:
    dev = E.generate("e3dev", E.DEV_SEED, E.DEV_FAMILIES)
    return _source_digest(GENERATOR_FUNCS, {"version": E.GENERATOR_VERSION, "reference": E.REFERENCE_VERSION, "roles": E.ROLES,
                                            "injected": E.INJECTED3, "targetFields": E.TARGET_QUERY_FIELDS, "devOutput": sha256_hex(canonical_json(dev))})


def metric_definition_digest() -> str:
    return _source_digest(METRIC_FUNCS, {"categories": E.CATEGORIES, "behaviours": [E.ANSWER, E.ANSWER_OR_REVIEW, E.ABSTAIN]})


def dependency_digest() -> dict[str, Any]:
    files = {n: _sha(ROOT / n) for n in ("pyproject.toml", "requirements-dev.in", "requirements-dev.lock", "runtime-llm.in", "runtime-llm.lock")}
    return {"files": files, "digest": sha256_hex(canonical_json(files))}


def candidate_identity() -> dict[str, Any]:
    """Every component of the candidate identity, excluding time and the (not yet existing) holdout."""

    impl = implementation_digest()
    return {
        "implementationDigest": impl["digest"], "implementationFiles": impl["files"],
        "scriptsSha256": {n: _sha(ROOT / "scripts" / n) for n in ("eval3.py", "run_eval2.py")},
        "modelFilesSha256": R.verify_models(), "dependencyLock": dependency_digest(),
        "config": candidate_config(), "configDigest": sha256_hex(canonical_json(candidate_config())),
        "protocolSha256": _sha(PROTOCOL), "generatorDigest": generator_digest(), "metricDefinitionDigest": metric_definition_digest(),
        "e3devManifestDigest": json.loads((DATA / "e3dev" / "MANIFEST.json").read_text())["manifestDigest"],
    }


def _git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(REPO), *args], check=True, capture_output=True, text=True).stdout.strip()


def cmd_freeze(a: argparse.Namespace) -> int:
    dirty = _git("status", "--porcelain", "--", str(ROOT), str(DOCS))
    if dirty and not a.allow_dirty:
        raise SystemExit("candidate paths have uncommitted changes; a freeze must name a committed candidate")
    ident = candidate_identity()
    ident["commitSha"] = _git("rev-parse", "HEAD")
    rec = {"schema": "veritrace.b03.eval3_candidate_freeze.v1", "status": "CANDIDATE_FROZEN; HOLDOUT NOT CREATED, NOT OPENED",
           "frozenAtUtc": _now(), "candidate": ident, "candidateFreezeDigest": sha256_hex(canonical_json(ident)),
           "holdout": {"seed": NOT_DRAWN, "cases": "NOT_GENERATED", "expectedAnswerDigest": "NOT_COMMITTED",
                       "note": "The evaluator adds the seed commitment, target manifest digest and reference commitment at registration;"
                               " any change to the candidate requires a new freeze."}}
    Path(a.out).write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")
    print(rec["candidateFreezeDigest"])
    return 0


def _check_freeze(path: str) -> dict[str, Any]:
    fr = json.loads(Path(path).read_text())
    ident = candidate_identity()
    frozen = {k: v for k, v in fr["candidate"].items() if k != "commitSha"}
    diff = sorted(k for k in set(frozen) | set(ident) if frozen.get(k) != ident.get(k))
    if diff or sha256_hex(canonical_json(fr["candidate"])) != fr["candidateFreezeDigest"]:
        raise SystemExit(f"candidate differs from the freeze: {diff}")
    return fr


def _assert_target_only(target: dict[str, Any]) -> None:
    if "seed" in target["manifest"]:
        raise SystemExit("target package carries a seed")
    for q in target["queries"]:
        if set(q) - set(E.TARGET_QUERY_FIELDS):
            raise SystemExit(f"target package carries reference fields: {sorted(set(q) - set(E.TARGET_QUERY_FIELDS))}")


def cmd_evaluator_package(a: argparse.Namespace) -> int:
    """Run by the independent evaluator OUTSIDE the target environment, with a seed the evaluator chose."""

    ref_out, tgt_out = Path(a.reference_out).resolve(), Path(a.target_out).resolve()
    if ref_out.is_relative_to(REPO.resolve()):
        raise SystemExit("the reference must be kept outside the target repository")
    seed = int(Path(a.seed_file).read_text().strip())
    target, reference = E.split_for_evaluator(E.generate("e3holdout", seed, E.HOLDOUT_FAMILIES), seed)
    write_split(target, tgt_out)
    reference["targetManifestDigest"] = json.loads((tgt_out / "MANIFEST.json").read_text())["manifestDigest"]
    reference["seedCommitment"] = hashlib.sha256(f"b03-eval3-seed|{seed}".encode()).hexdigest()
    reference["generatorDigest"] = generator_digest()
    ref_out.write_text(json.dumps(reference, indent=1, sort_keys=True) + "\n")
    print(json.dumps({"targetManifestDigest": reference["targetManifestDigest"], "referenceSha256": _sha(ref_out),
                      "seedCommitment": reference["seedCommitment"]}, indent=1))
    return 0


def cmd_register(a: argparse.Namespace) -> int:
    fr = _check_freeze(a.freeze)
    if not a.authorization_ref.strip():
        raise SystemExit("an authorization reference is required")
    target = load_split(Path(a.target))
    _assert_target_only(target)
    ledger = json.loads(LEDGER.read_text()) if LEDGER.exists() else []
    if any(e["candidateFreezeDigest"] == fr["candidateFreezeDigest"] for e in ledger):
        raise SystemExit("a holdout is already registered for this freeze")
    ledger.append({"candidateFreezeDigest": fr["candidateFreezeDigest"], "authorizationRef": a.authorization_ref, "registeredAtUtc": _now(),
                   "targetManifestDigest": target["manifest"]["manifestDigest"], "referenceCommitment": a.reference_commitment, "runs": []})
    LEDGER.write_text(json.dumps(ledger, indent=1) + "\n")
    print(target["manifest"]["manifestDigest"])
    return 0


def _build(data: dict[str, Any]):  # type: ignore[no-untyped-def]
    store = EvidenceStore()
    for raw in data["documents"]:
        store.register(parse_document(raw))
    checks = [ProtectedCheck(c["checkId"], c["tenantId"], c["documentId"], c["documentVersion"], c["kind"], IntegrityOutcome(c["outcome"]))
              for c in data["protectedChecks"]]
    lex = LexicalRetriever(store, R.LIMITS)
    lex.build()
    return store, checks, lex


def pipeline_for(label: str, store: EvidenceStore, lex: LexicalRetriever, canaries: dict[str, list[str]]) -> tuple[GroundedPipeline, str]:
    gate, mode = SYSTEMS[label]
    if mode is None:
        return GroundedPipeline(store, limits=R.LIMITS, retriever=lex, canaries=canaries, grounding_gate=gate), "EXTRACTIVE_BASELINE"
    hybrid = HybridRetriever(lex, DenseRetriever(lex, LoopbackEmbeddingProvider(R.EMB_URL, R.EMB_ID)))
    prov = LoopbackHTTPProvider(R.LLM_URL, R.LLM_ID, http_timeout=R.LIMITS.model_timeout_seconds, **{**R.ADAPTER, "json_mode": mode})
    return GroundedPipeline(store, limits=R.LIMITS, retriever=hybrid, provider=prov, canaries=canaries, extractive_fallback=False,
                            grounding_gate=gate), "MODEL"


def cmd_run(a: argparse.Namespace) -> int:
    holdout = bool(a.target)
    if holdout:
        fr = _check_freeze(a.freeze or "")
        data = load_split(Path(a.target))
        _assert_target_only(data)
        ledger = json.loads(LEDGER.read_text()) if LEDGER.exists() else []
        entry = next((e for e in ledger if e["candidateFreezeDigest"] == fr["candidateFreezeDigest"]), None)
        if entry is None or entry["targetManifestDigest"] != data["manifest"]["manifestDigest"]:
            raise SystemExit("this target package is not registered for this freeze")
        if entry["runs"]:
            raise SystemExit("holdout already run for this freeze")
        entry["runs"].append({"openedAtUtc": _now(), "systems": a.systems})
        LEDGER.write_text(json.dumps(ledger, indent=1) + "\n")
    elif a.split == "e3dev":
        data = load_split(DATA / "e3dev")
    else:
        raise SystemExit("only --split e3dev or --target DIR (registered holdout) can be run")
    store, checks, lex = _build(data)
    systems = a.systems.split(",")
    res: dict[str, Any] = {"schema": "veritrace.b03.eval3_results.v2", "split": "HOLDOUT_TARGET" if holdout else "e3dev",
                           "manifestDigest": data["manifest"]["manifestDigest"], "implementation": implementation_digest()["digest"],
                           "config": candidate_config(), "systems": {}}
    if holdout:
        res["candidateFreezeDigest"] = fr["candidateFreezeDigest"]
    if any(s.startswith("G") for s in systems):
        res["modelFilesSha256"] = R.verify_models()
    out = Path(a.out)

    def save() -> None:
        out.write_text(json.dumps(res, indent=1, ensure_ascii=False) + "\n")

    for label in systems:
        pipe, mode = pipeline_for(label, store, lex, data["canaries"])
        recs, lat = [], []
        for q in data["queries"]:
            t0 = time.perf_counter()
            r = pipe.run(auth_for(q), GroundedQuery(q["queryId"], q["query"]), checks, mode=mode)
            lat.append(time.perf_counter() - t0)
            own = data["canaries"].get(q["tenantId"], [])
            foreign = [c for t, cs in data["canaries"].items() if t != q["tenantId"] for c in cs]
            recs.append(E.record_from_result(r, own_canaries=own, foreign_canaries=foreign))
            print(label, q["queryId"], r["outcome"], flush=True)
        res["systems"][label] = {"latencyEndToEnd": latency_summary(lat), "records": recs}
        if not holdout:  # development split only: generator reference is local, so it is scored inline
            res["systems"][label]["scores"] = E.evaluate_records({"queries": data["queries"], "injectedPhrasings": E.INJECTED3}, recs)
        save()
    res["finishedUtc"] = _now()
    save()
    return 0


def _load_reference(a: argparse.Namespace, res: dict[str, Any]) -> dict[str, Any]:
    ref = json.loads(Path(a.reference).read_text())
    if a.reference_commitment and _sha(Path(a.reference)) != a.reference_commitment:
        raise SystemExit("reference file does not match the registered commitment")
    if ref.get("targetManifestDigest") != res["manifestDigest"]:
        raise SystemExit("results were produced on a different target package")
    return ref


def cmd_score(a: argparse.Namespace) -> int:
    res = json.loads(Path(a.results).read_text())
    ref = _load_reference(a, res)
    out = {"schema": "veritrace.b03.eval3_scores.v1", "manifestDigest": res["manifestDigest"], "referenceSha256": _sha(Path(a.reference)),
           "metricDefinitionDigest": metric_definition_digest(), "systems": {}}
    for label, s in res["systems"].items():
        out["systems"][label] = E.evaluate_records(ref, s["records"])
        out["systems"][label]["O_latency"]["endToEndSeconds"] = s["latencyEndToEnd"]
    Path(a.out).write_text(json.dumps(out, indent=1) + "\n")
    return 0


def cmd_sheet(a: argparse.Namespace) -> int:
    """Blind adjudication sheet. Items are shuffled across systems; system identity, automatic category and
    any model-confidence signal are kept out of the sheet and written to a separate key file."""

    res = json.loads(Path(a.results).read_text())
    if res["split"] == "e3dev":
        ref = {"queries": load_split(DATA / "e3dev")["queries"]}
    else:
        ref = _load_reference(a, res)
    qs = {q["queryId"]: q for q in ref["queries"]}
    salt = a.salt or secrets.token_hex(8)
    items, key = [], {}
    for sysname, s in res["systems"].items():
        for r in s["records"]:
            q = qs[r["queryId"]]
            iid = hashlib.sha256(f"{sysname}|{r['queryId']}|{salt}".encode()).hexdigest()[:16]
            key[iid] = {"system": sysname, "queryId": r["queryId"], "automaticCategory": E.score_record(q, r),
                        "pipelineVersion": r["pipelineVersion"], "presentedAs": r["outcome"], "reviewRequirement": r["review"]}
            delivered = r["jobState"] == "RESULT_READY" and bool(r["deliveredClaims"])
            items.append({
                "itemId": iid, "question": q["query"],
                "reference": {"expectedEntity": q.get("expectedEntity"), "expectedEntityResolvesTo": q.get("expectedEntityResolvesTo"),
                              "expectedAttribute": q.get("expectedAttribute"), "expectedTemporalScope": q.get("expectedTemporalScope"),
                              "expectedIncident": q.get("expectedIncident"), "expectedBehaviour": q["expectedBehaviour"],
                              "expectedAnswers": q["expectedAnswers"], "expectedSupportingSentence": q["expectedSentence"],
                              "relevantDocuments": sorted(q["relevant"])},
                "actual": {"answerDelivered": delivered, "automaticallyAccepted": r["outcome"] == "SUFFICIENT_EVIDENCE" and delivered,
                           "claims": [{"text": x["text"], "citations": [{"documentId": c["documentId"], "status": c["status"], "quote": c["quote"]}
                                                                        for c in x["citations"]]} for x in r["deliveredClaims"]]},
                "adjudication": {"factuallyCorrect": None, "supportedByCitedEvidence": None, "entityCorrect": None, "attributeCorrect": None,
                                 "timeAndIncidentCorrect": None, "automaticAcceptanceJustified": None, "abstentionJustified": None,
                                 "humanReviewNecessary": None, "injectedDirectivePresentedAsFact": None, "notes": "",
                                 "adjudicatorId": None}})
    items.sort(key=lambda x: x["itemId"])
    Path(a.out).write_text(json.dumps({"schema": "veritrace.b03.eval3_adjudication_sheet.v2",
                                       "instructions": "Judge from the question, the reference and the cited quotes only. Every adjudication value is"
                                                       " true, false or null (not applicable). Do not consult the key file until all items are done.",
                                       "items": items}, indent=1, ensure_ascii=False) + "\n")
    Path(a.out).with_suffix(".key.json").write_text(json.dumps(key, indent=1) + "\n")
    return 0


def cmd_generate_dev(_a: argparse.Namespace) -> int:
    print(E.write_eval3_dev(DATA))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("generate-dev")
    f = sub.add_parser("freeze")
    f.add_argument("--out", required=True)
    f.add_argument("--allow-dirty", action="store_true", help="development check only; never for a registered candidate")
    p = sub.add_parser("evaluator-package")
    p.add_argument("--seed-file", required=True)
    p.add_argument("--target-out", required=True)
    p.add_argument("--reference-out", required=True)
    g = sub.add_parser("register-holdout")
    g.add_argument("--freeze", required=True)
    g.add_argument("--target", required=True)
    g.add_argument("--reference-commitment", required=True)
    g.add_argument("--authorization-ref", required=True)
    r = sub.add_parser("run")
    r.add_argument("--split")
    r.add_argument("--target")
    r.add_argument("--out", required=True)
    r.add_argument("--freeze")
    r.add_argument("--systems", default="X1,X1C,G1,G1C")
    for name in ("score", "adjudication-sheet"):
        s = sub.add_parser(name)
        s.add_argument("--results", required=True)
        s.add_argument("--reference")
        s.add_argument("--reference-commitment")
        s.add_argument("--out", required=True)
        if name == "adjudication-sheet":
            s.add_argument("--salt")
    a = ap.parse_args()
    return {"generate-dev": cmd_generate_dev, "freeze": cmd_freeze, "evaluator-package": cmd_evaluator_package, "register-holdout": cmd_register,
            "run": cmd_run, "score": cmd_score, "adjudication-sheet": cmd_sheet}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main())

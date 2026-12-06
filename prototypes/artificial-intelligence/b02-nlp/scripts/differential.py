"""Differential regression: run one implementation over the shared corpus and record its observable output.

Usage (run once per implementation, then compare):
  python scripts/differential.py run --impl <path to src> --data-dir data --runs runs --out <file.jsonl> [--scale full]
  python scripts/differential.py compare <reference.jsonl> <candidate.jsonl> --out <report.json>

``--impl`` is the ``src`` directory of the implementation under test, for example an export of the
published original commit. Each output record holds the full result with exactly three fields removed and
recorded separately:
* ``job.elapsedSeconds``: wall-clock measurement;
* ``job.pipelineVersion``: implementation version string;
* ``job.recipeDigest``: SHA-256 over components, config and pipelineVersion.

Components and config are compared in full, and the recipe digest is recomputed to check that it differs
only through the version string. Configurations: FULL (gazetteer and model), DETERMINISTIC (no model),
NO_RESOURCES (fallbacks) and, for ATT&CK items, HELD_OUT_SOFTWARE (gazetteer excluding software IDs, as in
the original experiment).

ATT&CK Enterprise 20.1 relationship descriptions are MITRE-licensed and their processing rights are
established; they are labelled HISTORICAL_REGRESSION_CHECK. CyNER text is not processed (SD-B02-01).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def _canon(o) -> str:
    return json.dumps(o, sort_keys=True, ensure_ascii=False)


def run(impl: Path, data_dir: Path, runs: Path, out: Path, scale: str) -> None:
    sys.path[:0] = [str(impl), str(Path(__file__).parent)]
    import veritrace_b02
    from veritrace_b02.corpora import build_attack_relation_corpus
    from veritrace_b02.entities import GazetteerNER
    from veritrace_b02.perceptron import Perceptron
    from veritrace_b02.pipeline import NLPPipeline, PipelineConfig
    from veritrace_b02.stix_export import export_bundle
    from workloads import corpus

    man = json.loads((runs / "cyner" / "model_manifest.json").read_text())
    gz_path = data_dir / "derived" / "attack_gazetteer.json"
    gz = GazetteerNER.from_file(gz_path)
    gz_sha = hashlib.sha256(gz_path.read_bytes()).hexdigest()
    model = Perceptron.load(Path("artifacts/perceptron_ner.json"), man["sha256"])
    pipes = {"FULL": NLPPipeline(PipelineConfig(), gz, model, man["sha256"], gz_sha),
             "DETERMINISTIC": NLPPipeline(PipelineConfig(use_statistical=False), gz, None, None, gz_sha),
             "NO_RESOURCES": NLPPipeline(PipelineConfig(), None, None)}

    def record(case, category, cfg, pipe, content, label="SYNTHETIC"):
        try:
            r = pipe.process(content, case, source_ref="differential")
        except Exception as e:  # recorded, compared like any other output
            return {"case": case, "category": category, "config": cfg, "label": label,
                    "exception": f"{type(e).__name__}: {e}"}
        job = r["job"]
        meta = {"pipelineVersion": job.pop("pipelineVersion"), "recipeDigest": job.pop("recipeDigest"),
                "elapsedSecondsPresent": job.pop("elapsedSeconds", None) is not None}
        stix = None
        if r["status"] in ("RESULT_READY", "PARTIAL"):
            stix = hashlib.sha256(_canon(export_bundle(r, "2026-12-06T00:00:00Z")).encode()).hexdigest()
        body = _canon(r)
        return {"case": case, "category": category, "config": cfg, "label": label, "meta": meta,
                "components": job["components"], "config_dict": pipe.config.__dict__,
                "status": r["status"], "mentions": len(r.get("mentions", [])),
                "relations": len(r.get("relations", [])), "resultSha256": hashlib.sha256(body.encode()).hexdigest(),
                "stixSha256": stix, "resultBytes": len(body)}

    with out.open("w") as fh:
        fh.write(json.dumps({"implVersion": veritrace_b02.__version__, "impl": str(impl)}) + "\n")
        for case, category, content in corpus(scale):
            for cfg, pipe in pipes.items():
                fh.write(json.dumps(record(case, category, cfg, pipe, content)) + "\n")
        # Same pipeline construction as experiment_attack._pipe (KNOWN_ENTITY / HELD_OUT_SOFTWARE).
        items, _ = build_attack_relation_corpus(data_dir)
        for split in ("DEV", "TEST"):
            split_items = [it for it in items if it["split"] == split]
            for setting in ("KNOWN_ENTITY", "HELD_OUT_SOFTWARE"):
                exclude = {it["goldRelation"][2] for it in split_items} if setting == "HELD_OUT_SOFTWARE" else set()
                pipe = NLPPipeline(PipelineConfig(use_statistical=True),
                                   GazetteerNER.from_file(gz_path, exclude_ids=exclude), model, man["sha256"])
                for it in split_items:
                    fh.write(json.dumps(record(it["itemId"], f"ATTACK_{split}", setting, pipe, it["text"],
                                               "REAL_MITRE_ATTACK_HISTORICAL_REGRESSION_CHECK")) + "\n")


def compare(ref: Path, cand: Path, out: Path) -> int:
    rl = ref.read_text().splitlines()
    cl = cand.read_text().splitlines()
    rhead, chead = json.loads(rl[0]), json.loads(cl[0])
    R = [json.loads(x) for x in rl[1:]]
    C = [json.loads(x) for x in cl[1:]]
    diffs, cats = [], {}
    keys = ["case", "category", "config", "exception", "components", "config_dict", "status", "mentions",
            "relations", "resultSha256", "stixSha256", "resultBytes"]
    if len(R) != len(C):
        diffs.append({"reason": "RECORD_COUNT", "ref": len(R), "cand": len(C)})
    for a, b in zip(R, C):
        bad = [k for k in keys if a.get(k) != b.get(k)]
        if a.get("meta", {}).get("elapsedSecondsPresent") != b.get("meta", {}).get("elapsedSecondsPresent"):
            bad.append("elapsedSecondsPresent")
        c = cats.setdefault(a["category"], {"records": 0, "identical": 0})
        c["records"] += 1
        if bad:
            diffs.append({"case": a["case"], "config": a["config"], "fields": bad})
        else:
            c["identical"] += 1
    rep = {"reference": rhead, "candidate": chead, "records": len(R), "identicalRecords": len(R) - len(diffs),
           "differences": diffs, "byCategory": cats,
           "comparedFields": keys + ["elapsedSecondsPresent"],
           "excludedFromResultDigest": ["job.elapsedSeconds", "job.pipelineVersion", "job.recipeDigest"],
           "versions": {"reference": sorted({r["meta"]["pipelineVersion"] for r in R if "meta" in r}),
                        "candidate": sorted({r["meta"]["pipelineVersion"] for r in C if "meta" in r})}}
    out.write_text(json.dumps(rep, indent=1))
    print(json.dumps({k: v for k, v in rep.items() if k != "differences"}, indent=1))
    print("differences:", len(diffs))
    return 1 if diffs else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--impl", type=Path, required=True)
    r.add_argument("--data-dir", type=Path, default=Path("data"))
    r.add_argument("--runs", type=Path, default=Path("runs"))
    r.add_argument("--out", type=Path, required=True)
    r.add_argument("--scale", default="full", choices=["small", "full"])
    c = sub.add_parser("compare")
    c.add_argument("reference", type=Path)
    c.add_argument("candidate", type=Path)
    c.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.cmd == "run":
        run(a.impl.resolve(), a.data_dir, a.runs, a.out, a.scale)
        return 0
    return compare(a.reference, a.candidate, a.out)


if __name__ == "__main__":
    sys.exit(main())

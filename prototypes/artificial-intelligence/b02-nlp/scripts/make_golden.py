"""Record golden result digests from a reference implementation, normally the published original.

Usage: python scripts/make_golden.py --impl <reference src> --out tests/fixtures/golden_v0_1_0.json

Configurations need no external data: NO_RESOURCES (deterministic fallbacks) and SYNTH_GAZETTEER (the
synthetic test gazetteer from tests/conftest.py, without a model). The digest is SHA-256 over the canonical
JSON of the full result with ``job.elapsedSeconds``, ``job.pipelineVersion`` and ``job.recipeDigest``
removed. Those are the only fields allowed to differ between implementations.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def normalized_digest(result: dict) -> str:
    r = dict(result)
    r["job"] = {k: v for k, v in r["job"].items() if k not in ("elapsedSeconds", "pipelineVersion", "recipeDigest")}
    return hashlib.sha256(json.dumps(r, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def golden_cases():
    from workloads import HANDCRAFTED, INVALID, corpus
    yield from HANDCRAFTED
    yield from ((c, x) for c, x in INVALID if c != "oversize")
    for cid, cat, content in corpus("small"):
        if cat in ("SHORT_SYNTHETIC", "UNICODE_MULTIBYTE") and int(cid.rsplit("-", 1)[1]) < 40:
            yield cid, content
        elif cat.startswith("LARGE_") and cid.endswith("-2000"):
            yield cid, content


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--impl", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    sys.path[:0] = [str(a.impl.resolve()), str(HERE), str(HERE.parent / "tests")]
    import veritrace_b02
    from conftest import SYNTH_ENTRIES
    from veritrace_b02.entities import GazetteerNER
    from veritrace_b02.pipeline import NLPPipeline, PipelineConfig

    pipes = {"NO_RESOURCES": NLPPipeline(PipelineConfig(), None, None),
             "SYNTH_GAZETTEER": NLPPipeline(PipelineConfig(use_statistical=False),
                                            GazetteerNER(SYNTH_ENTRIES, release="SYNTHETIC-TEST"), None)}
    cases = {}
    for cid, content in golden_cases():
        for cfg, pipe in pipes.items():
            cases[f"{cid}|{cfg}"] = normalized_digest(pipe.process(content, cid, source_ref="golden"))
    out = {"generatedBy": f"veritrace_b02 {veritrace_b02.__version__}", "referenceImpl": "published original "
           "research commit f69b1ee8d139c56c257dabc931f84555b69e5ffd", "excludedFields":
           ["job.elapsedSeconds", "job.pipelineVersion", "job.recipeDigest"], "cases": cases}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print(len(cases), "golden digests")
    return 0


if __name__ == "__main__":
    sys.exit(main())

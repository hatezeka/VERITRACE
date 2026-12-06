"""Offline reference CLI.

  python -m veritrace_b02 extract FILE [--doc-id ID] [--gazetteer PATH] [--model PATH --model-sha256 HEX]
                                       [--stix-created RFC3339] [--out OUT.json]
  python -m veritrace_b02 validate FILE
  python -m veritrace_b02 demo

The input file is read as bytes and treated strictly as data. Nothing in it is executed, followed or
resolved. Exit codes: 0 RESULT_READY, 3 PARTIAL, 4 ABSTAINED, 2 FAILED / invalid input.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .document import DocumentRejected, load_document
from .pipeline import NLPPipeline, result_digest
from .stix_export import export_bundle, structural_check

EXIT = {"RESULT_READY": 0, "PARTIAL": 3, "ABSTAINED": 4, "FAILED": 2}
DEMO = Path(__file__).parent / "resources" / "demo_report.txt"


def _pipeline(a) -> NLPPipeline:
    return NLPPipeline.from_paths(a.gazetteer, a.model, a.model_sha256)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="veritrace_b02")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("extract", "demo"):
        p = sub.add_parser(name)
        if name == "extract":
            p.add_argument("file", type=Path)
            p.add_argument("--doc-id")
        p.add_argument("--gazetteer", type=Path, default=Path("data/derived/attack_gazetteer.json"))
        p.add_argument("--model", type=Path, default=Path("artifacts/perceptron_ner.json"))
        p.add_argument("--model-sha256")
        p.add_argument("--stix-created")
        p.add_argument("--out", type=Path)
    v = sub.add_parser("validate")
    v.add_argument("file", type=Path)
    a = ap.parse_args(argv)
    if a.cmd == "validate":
        try:
            d = load_document(a.file.read_bytes(), a.file.name)
        except DocumentRejected as e:
            print(json.dumps({"valid": False, "reason": e.reason, "detail": e.detail}))
            return 2
        print(json.dumps({"valid": True, "sha256": d.sha256, "bytes": len(d.raw), "chars": d.char_length,
                          "warnings": d.warnings}))
        return 0
    path = DEMO if a.cmd == "demo" else a.file
    if a.model_sha256 is None and a.model and a.model.with_suffix(".sha256").exists():
        a.model_sha256 = a.model.with_suffix(".sha256").read_text().split()[0]
    pipe = _pipeline(a)
    res = pipe.process(path.read_bytes(), getattr(a, "doc_id", None) or path.name, source_ref=str(path))
    res["resultDigest"] = result_digest(res)
    if a.stix_created and res["status"] in ("RESULT_READY", "PARTIAL"):
        b = export_bundle(res, a.stix_created)
        res["prototypeStixBundle"] = b
        res["prototypeStixStructuralErrors"] = structural_check(b)
    text = json.dumps(res, indent=1, ensure_ascii=False)
    if a.out:
        a.out.write_text(text, encoding="utf-8")
        print(json.dumps({"status": res["status"], "out": str(a.out), "mentions": len(res["mentions"]),
                          "relations": len(res["relations"]), "resultDigest": res["resultDigest"]}))
    else:
        print(text)
    return EXIT[res["status"]]


if __name__ == "__main__":
    sys.exit(main())

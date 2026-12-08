"""Out-of-process adapter to the candidate's published math library (veritrace_math).

Run as ``PYTHONPATH=<candidate>/product/src python3 -I libworker.py`` (script path only; no evaluator imports).
Reads JSON lines on stdin, writes one JSON line per request. Used only for two-implementation comparisons
(EXP-02 JCS, EXP-03 signatures, EXP-04 Merkle), labelled LAB_FIXTURE_LIBRARY_COMPARISON.
"""
import base64
import json
import sys


def b(s):
    return base64.b64decode(s) if s is not None else None


def handle(req):
    op = req["op"]
    if op == "jcs":
        from veritrace_math import jcs
        try:
            return {"ok": True, "out": base64.b64encode(jcs.canonicalize(b(req["data"]))).decode()}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": type(e).__name__}
    if op == "merkle_root":
        from veritrace_math import merkle
        leaves = [b(x) for x in req["leaves"]]
        try:
            return {"ok": True, "root": merkle.root_from_leaf_hashes([merkle.leaf_hash(x) for x in leaves]).hex()}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": type(e).__name__}
    if op == "merkle_inclusion":
        from veritrace_math import merkle
        r = merkle.verify_inclusion(leaf_hash_value=b(req["leaf_hash"]), leaf_index=req["index"], tree_size=req["size"],
                                    proof=[b(p) for p in req["proof"]], root=b(req["root"]) if req.get("root") else None)
        return {"ok": True, "outcome": r.outcome.value if hasattr(r.outcome, "value") else str(r.outcome)}
    if op == "merkle_consistency":
        from veritrace_math import merkle
        r = merkle.verify_consistency(first_size=req["size1"], second_size=req["size2"], first_root=b(req["root1"]),
                                      second_root=b(req["root2"]), proof=[b(p) for p in req["proof"]])
        return {"ok": True, "outcome": r.outcome.value if hasattr(r.outcome, "value") else str(r.outcome)}
    if op == "manifest_sig":
        from veritrace_math import signature
        try:
            r = signature.verify_manifest_signature(b(req["pub"]), b(req["digest"]), b(req["sig"]))
            return {"ok": True, "outcome": r.outcome.value if hasattr(r.outcome, "value") else str(r.outcome)}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": type(e).__name__}
    return {"ok": False, "error": "unknown op"}


for line in sys.stdin:
    try:
        resp = handle(json.loads(line))
    except Exception as e:  # noqa: BLE001
        resp = {"ok": False, "error": "worker:" + type(e).__name__}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()

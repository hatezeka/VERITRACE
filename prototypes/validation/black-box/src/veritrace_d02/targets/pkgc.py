"""Read-only drivers for the published Package C reference engines (research/veritrace-mathematics @ abc5b7a).

Loaded only in a worker whose path includes the ``git archive`` extraction. They map D02 scenario
operations onto the engines' public functions and return the engines' own outcomes unchanged.
Operations or fields an engine does not implement are reported as NOT_IMPLEMENTED_BY_ENGINE.
"""
from __future__ import annotations

import base64


def _b(s):
    return base64.b64decode(s) if s is not None else None


class PackageCEngines:
    TARGET_ID = "package-c-abc5b7a"

    def __init__(self, ctx):
        self.ctx = ctx

    def handle(self, op, p, meta):
        if op == "verify_content":  # Engine A
            from veritrace_math import raw  # noqa: PLC0415

            r = raw.verify_bytes(_b(p["contentB64"]), p["recordedSha256"])
            return {"checks": {"content": r.outcome.value}, "engineReason": getattr(r.reason, "value", str(r.reason))}
        if op == "verify_manifest":  # Engine B
            from veritrace_math import jcs  # noqa: PLC0415

            try:
                d = jcs.jcs_sha256(_b(p["manifestJsonB64"])).hex()
            except jcs.JCSError as exc:
                return {"result": "INVALID_INPUT", "engineReason": type(exc).__name__}
            return {"result": "VALID" if d == p["recordedManifestSha256"] else "INVALID", "engineDigest": d}
        if op == "verify_signature":  # Engine F (signature correctness only; trust is external by design)
            from veritrace_math import signature  # noqa: PLC0415

            pk = _b(p.get("publicKeyB64"))
            sig = _b(p.get("signatureB64"))
            if pk is None or sig is None or p.get("algorithm") != "ed25519":
                return {"signature": "NOT_IMPLEMENTED_BY_ENGINE"}
            r = signature.verify_manifest_signature(pk, p["manifestSha256"], sig)
            return {"signature": r.outcome.value}
        if op == "verify_package":  # Engine E inclusion only
            from veritrace_math import merkle  # noqa: PLC0415

            pkg, trust = p.get("package") or {}, (meta or {}).get("trust") or {}
            mk = pkg.get("merkle") or {}
            cps = [c for c in trust.get("trustedCheckpoints", []) if c.get("treeSize") == mk.get("treeSize")]
            if len(cps) != 1 or not mk:
                return {"checks": {"merkle_inclusion": "NOT_IMPLEMENTED_BY_ENGINE"}}
            leaf = merkle.veritrace_leaf_hash(pkg["manifestSha256"])
            r = merkle.verify_inclusion(leaf_hash_value=leaf, leaf_index=mk.get("leafIndex"), tree_size=mk.get("treeSize"),
                                        proof=[bytes.fromhex(x) for x in mk.get("proof", [])],
                                        root=bytes.fromhex(cps[0]["rootHex"]))
            return {"checks": {"merkle_inclusion": r.outcome.value}, "engineReason": getattr(r.reason, "value", str(r.reason))}
        return {"result": "UNSUPPORTED_OPERATION"}

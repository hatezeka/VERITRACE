"""Package C (research/veritrace-mathematics @ abc5b7a) drivers.

Executed only inside a worker whose PYTHONPATH points at the read-only ``git archive``
extraction of the pinned commit. Each driver maps a D01 case input to the engine's public
interface and returns the engine's own outcome vocabulary unchanged.
"""
from __future__ import annotations

import base64


def _b(s):
    return base64.b64decode(s) if s is not None else None


def raw_verify(inp: dict) -> dict:
    from veritrace_math import raw  # noqa: PLC0415

    r = raw.verify_bytes(_b(inp["presented"]), inp["recordedDigest"])
    return {"outcome": r.outcome.value, "reason": getattr(r.reason, "value", str(r.reason))}


def jcs_digest(inp: dict) -> dict:
    from veritrace_math import jcs  # noqa: PLC0415

    try:
        return {"accepted": True, "sha256": jcs.jcs_sha256(_b(inp["json"])).hex()}
    except jcs.JCSError as exc:
        return {"accepted": False, "reason": type(exc).__name__}


def merkle_inclusion(inp: dict) -> dict:
    from veritrace_math import merkle  # noqa: PLC0415

    roots = inp.get("trustedRoots") or []
    if len(roots) > 1:  # Package C accepts exactly one trusted root; caller must not pass conflicts
        return {"outcome": "NOT_SUPPORTED", "reason": "ENGINE_ACCEPTS_ONE_TRUSTED_ROOT"}
    r = merkle.verify_inclusion(leaf_hash_value=_b(inp["leafHash"]), leaf_index=inp["index"], tree_size=inp["size"],
                                proof=[_b(p) for p in inp["proof"]], root=_b(roots[0]) if roots else None)
    return {"outcome": r.outcome.value, "reason": getattr(r.reason, "value", str(r.reason))}


def ed25519_manifest(inp: dict) -> dict:
    from veritrace_math import signature  # noqa: PLC0415

    pk = _b(inp.get("publicKey"))
    sig = _b(inp.get("signature"))
    if pk is None or sig is None:
        return {"outcome": "MISSING", "reason": "ENGINE_REQUIRES_KEY_AND_SIGNATURE"}
    r = signature.verify_manifest_signature(pk, _b(inp["manifestDigest"]), sig)
    return {"outcome": r.outcome.value, "reason": getattr(r.reason, "value", str(r.reason))}

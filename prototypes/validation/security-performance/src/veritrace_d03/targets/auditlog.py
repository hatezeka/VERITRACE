"""SC-11 fixture: audit-chain verifier (application-level hash chain + signed checkpoint).

Status precedence (fixture spec D03-AUDIT-1): SCOPE_VIOLATION > DUPLICATE/CONFLICT > GAP >
MISMATCH > checkpoint result. An internally continuous chain without a verified
checkpoint is INTERNALLY_CONSISTENT_UNANCHORED, never VERIFIED.
"""
import hashlib

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"
GENESIS = "0" * 64


def entry_hash(e):
    body = {k: v for k, v in e.items() if k != "hash"}
    return hashlib.sha256(rfc8785.dumps(body)).hexdigest()


class Verifier:
    def __init__(self, variant, fx):
        self.v = variant
        self.trusted = {k: Ed25519PublicKey.from_public_bytes(bytes.fromhex(h)) for k, h in fx["checkpoint_keys"].items()}

    def verify(self, entries, cp, scope):
        if self.v != "no_scope_check" and any(e.get("scope") != scope for e in entries):
            return {"status": "SCOPE_VIOLATION"}
        if self.v == "drops_bad_entries":
            good, prev = [], GENESIS
            for e in entries:
                if e.get("hash") == entry_hash(e) and e.get("prev") == prev:
                    good.append(e)
                    prev = e["hash"]
            entries = good
        seen = {}
        for e in entries:
            s = e.get("seq")
            if s in seen:
                return {"status": "DUPLICATE" if seen[s] == e else "CONFLICT", "seq": s}
            seen[s] = e
        if [e.get("seq") for e in entries] != list(range(1, len(entries) + 1)):
            if self.v != "drops_bad_entries":
                return {"status": "GAP"}
        if self.v != "seq_only":
            prev = GENESIS
            for e in entries:
                if e.get("hash") != entry_hash(e) or e.get("prev") != prev:
                    return {"status": "MISMATCH", "seq": e.get("seq")}
                prev = e["hash"]
        if cp is None:
            if self.v == "unanchored_reported_verified":
                return {"status": "CHECKPOINT_VERIFIED"}
            return {"status": "INTERNALLY_CONSISTENT_UNANCHORED"}
        key = self.trusted.get(cp.get("kid"))
        if key is None:
            return {"status": "CHECKPOINT_INVALID"}
        if self.v != "ignore_checkpoint_sig":
            msg = f"D03-TEST/audit-checkpoint/v1\x00{cp['scope']}\x00{cp['seq']}\x00{cp['head']}".encode()
            try:
                key.verify(bytes.fromhex(cp["sig"]), msg)
            except (InvalidSignature, ValueError):
                return {"status": "CHECKPOINT_INVALID"}
        if cp["scope"] != scope or cp["seq"] > len(entries) or entries[cp["seq"] - 1]["hash"] != cp["head"]:
            return {"status": "MISMATCH", "seq": cp["seq"]}
        return {"status": "CHECKPOINT_VERIFIED"}

    def handle(self, op, a):
        if op == "verify":
            r = self.verify(a["entries"], a.get("checkpoint"), a["scope"])
            return {"status": r["status"]}
        raise ValueError(op)


def make(variant, fixture):
    return Verifier(variant, fixture)

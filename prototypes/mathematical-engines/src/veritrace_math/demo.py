"""Minimal end-to-end demonstration on SYNTHETIC data only.

    python -m veritrace_math.demo        (from prototypes/mathematical-engines, with PYTHONPATH=src)

Builds: raw evidence -> H_E; unsigned manifest -> JCS -> H_M; Ed25519 manifest
signature (disposable seed); epoch hash chain; RFC 9162 batch and inclusion
proof. Then applies controlled tampering and prints every per-check result.
No network, database, Docker, Compellio runtime or external chain is used.
Registry checksum checks are omitted: they need genuine external commitments.
"""

from __future__ import annotations

import hashlib
import json
import random
from typing import Any

from . import hashchain, jcs, merkle, raw, signature

DEMO_SEED = random.Random(0xC01).randbytes(32)  # synthetic, disposable


def _manifest(evidence: bytes, name: str, seq: int) -> bytes:
    m = {
        "schema": "synthetic-demo/0",  # NOT the approved manifest schema (unspecified)
        "source": "synthetic-collector",
        "sequence": seq,
        "evidence": {"name": name, "sha256": hashlib.sha256(evidence).hexdigest(), "size": len(evidence)},
    }
    return json.dumps(m, indent=2).encode("utf-8")  # deliberately non-canonical input text


def build_batch(n: int = 5) -> dict[str, Any]:
    evidence = [f"synthetic event {i}\r\n".encode() + bytes([i]) * i for i in range(n)]
    manifests = [_manifest(e, f"event-{i}.bin", i) for i, e in enumerate(evidence)]
    h_m = [jcs.jcs_sha256(m) for m in manifests]
    sigs = [signature.sign_manifest_digest_for_testing(DEMO_SEED, d) for d in h_m]
    chain = hashchain.build_chain(h_m)
    tree = merkle.MerkleTree.from_manifest_digests(h_m)
    return {"evidence": evidence, "manifests": manifests, "h_m": h_m, "sigs": sigs, "chain": chain,
            "tree": tree, "public_key": signature.public_key_from_seed(DEMO_SEED)}


def verify_item(b: dict[str, Any], i: int, *, evidence: bytes | None = None, manifest: bytes | None = None) -> list:
    """Run every local check for item i against the batch's trusted references."""
    evidence = b["evidence"][i] if evidence is None else evidence
    manifest = b["manifests"][i] if manifest is None else manifest
    trusted_raw = json.loads(b["manifests"][i])["evidence"]["sha256"]
    checks = [raw.verify_bytes(evidence, trusted_raw)]
    try:
        h_m = jcs.jcs_sha256(manifest)
    except jcs.JCSError:
        h_m = None
    checks.append(jcs.verify_jcs_digest(manifest, b["h_m"][i]))
    if h_m is not None:
        checks.append(signature.verify_manifest_signature(b["public_key"], h_m, b["sigs"][i]))
        checks.append(merkle.verify_manifest_inclusion(manifest_digest=h_m, leaf_index=i, tree_size=b["tree"].size,
                                                       proof=b["tree"].inclusion_proof(i), root=b["tree"].root))
    checks.append(signature.signer_trust(b["public_key"]))
    return checks


def run_demo() -> dict[str, Any]:
    b = build_batch()
    head = b["chain"][-1].head
    tampered_evidence = bytearray(b["evidence"][2])
    tampered_evidence[0] ^= 0x20
    tampered_manifest = b["manifests"][2].replace(b'"sequence": 2', b'"sequence": 3')
    reordered = [b["h_m"][0], b["h_m"][2], b["h_m"][1], *b["h_m"][3:]]
    scenarios = {
        "untampered": verify_item(b, 2),
        "raw_evidence_byte_flipped": verify_item(b, 2, evidence=bytes(tampered_evidence)),
        "manifest_field_changed": verify_item(b, 2, manifest=tampered_manifest),
        "manifest_reformatted_only": verify_item(b, 2, manifest=jcs.canonicalize(b["manifests"][2])),
        "chain_full": [hashchain.verify_chain(b["chain"], trusted_head=head, trusted_length=5).overall],
        "chain_reordered": [hashchain.verify_digest_sequence(reordered, trusted_head=head)],
        "chain_without_trusted_head": [hashchain.verify_chain(b["chain"]).overall],
    }
    return {
        "notice": "SYNTHETIC CLAUDE.C01 prototype demonstration; not phase, experiment or release evidence.",
        "merkle_root": b["tree"].root.hex(),
        "chain_head": head.hex(),
        "scenarios": {k: [c.to_dict() for c in v] for k, v in scenarios.items()},
    }


def main() -> None:
    out = run_demo()
    for name, checks in out["scenarios"].items():
        print(f"{name}:")
        for c in checks:
            print(f"  {c['check']:<28} {c['outcome']:<14} {c['reason']}")


if __name__ == "__main__":
    main()

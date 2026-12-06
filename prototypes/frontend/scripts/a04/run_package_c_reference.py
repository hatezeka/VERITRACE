"""Run the Package C (commit abc5b7a) Engine K reference verifier over the A04 synthetic fixtures.

The browser verifier is compared check-by-check (outcome + reason) and by disposition against this
output. Package C is used READ-ONLY from an extraction of the commit; nothing in Package C changes.

Usage (from prototypes/frontend):
    git -C ../.. archive abc5b7a4b4e5594502e04742524b4d075ae79ffb prototypes/mathematical-engines | tar -x -C <dir>
    <venv>/bin/python -I scripts/a04/run_package_c_reference.py <dir>/prototypes/mathematical-engines
"""
from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import platform
import sys

HERE = pathlib.Path(__file__).resolve().parent
FRONTEND = HERE.parent.parent
REPO = FRONTEND.parent.parent
FIXTURES = FRONTEND / "src/data/adapters/synthetic/a04/verificationFixtures.json"
OUT_TEST = FRONTEND / "src/test/a04/packageCReference.json"
OUT_DOC = REPO / "docs/cloud/package-a/a04/A04_VERIFICATION_REFERENCE_RESULTS.json"
PACKAGE_C_COMMIT = "abc5b7a4b4e5594502e04742524b4d075ae79ffb"

# Documented browser deviations (A04_INTEGRATION_HANDOFF.md OD-A04-*): these (fixture, check) pairs are
# expected to differ and are compared against the browser's documented value instead.
KNOWN_DIFFERENCES = {
    ("PKG-SYN-0016", "merkle_inclusion"): {
        "browser": ["INDETERMINATE", "BOUND_EXCEEDED"],
        "why": "OD-A04-03: the browser enforces a 64-node proof bound before hashing (resource limit); "
               "Package C hashes the 65-node proof and reports INVALID/INVALID_PROOF. Both are non-success; "
               "the disposition differs (UNRESOLVED vs FAILED_INVALID).",
    },
}
# Checks Package C cannot model for a fixture (it accepts ONE trusted external reference).
# Keyed by trust configuration: applies to every package evaluated under that configuration.
NOT_COMPARABLE = {
    ("TC-SYN-CONFLICT", "external_chain_identity"): "OD-A04-04: two disagreeing trusted external references are a browser-only extension; Package C receives only the first",
    ("TC-SYN-CONFLICT", "external_contract_binding"): "OD-A04-04: two disagreeing trusted external references are a browser-only extension; Package C receives only the first",
}


def main(pkgc_root: str) -> None:
    root = pathlib.Path(pkgc_root).resolve()
    for p in ("src", "c02/src", "c03/src"):
        sys.path.insert(0, str(root / p))
    from veritrace_c03 import verifier as V  # noqa: E402
    from veritrace_c03 import trustconfig as T  # noqa: E402
    from veritrace_math import hashchain  # noqa: E402

    fx = json.loads(FIXTURES.read_text(encoding="utf-8"))
    hx = bytes.fromhex

    def cfg(c: dict) -> "T.TrustConfiguration":
        keys = None
        if c["keys"]:
            keys = T.KeyTrustStore(tuple(T.TrustedKeyBinding(b["keyRef"], hx(b["publicKeyHex"]), b["tenant"],
                                                             frozenset(b["purposes"]), b["anchorId"])
                                         for b in c["keys"]["bindings"]), c["keys"]["basis"])
        ext = c["external"][0] if c["external"] else None
        return T.TrustConfiguration(
            config_id=c["configId"], keys=keys,
            merkle_checkpoints=tuple(T.TrustedMerkleCheckpoint(m["tenant"], m["batchRef"], m["treeSize"], hx(m["root"]), m["basis"])
                                     for m in c["merkleCheckpoints"]),
            chain_checkpoints=tuple(T.TrustedChainCheckpoint(m["tenant"], m["stream"], m["epoch"], m["length"], hx(m["head"]), m["basis"])
                                    for m in c["chainCheckpoints"]),
            external=None if ext is None else T.TrustedExternalReference(ext["chainId"], hx(ext["genesisHash"]), ext["contractAddress"], ext["basis"]),
        )

    def pol(p: dict) -> "V.VerificationPolicy":
        return V.VerificationPolicy(p["policyId"], p["version"], frozenset(p["requiredChecks"]), p["signingPurpose"],
                                    p["manifestRawDigestField"])

    def package(text: str) -> "V.VerificationPackage":
        p = json.loads(text)
        fmt = V.PACKAGE_FORMAT if p["format"] == fx["packageFormat"] else p["format"]
        ev = p["evidence"]
        sig = p["signature"]
        ch, mk, co, ex = p["chain"], p["merkle"], p["consistency"], p["external"]
        return V.VerificationPackage(
            format=fmt, tenant=p["tenant"], evidence_ref=ev["ref"], evidence_version=str(ev["version"]),
            evidence_bytes=None if ev["bytesBase64"] is None else base64.b64decode(ev["bytesBase64"], validate=True),
            manifest_bytes=None if p["manifest"]["text"] is None else p["manifest"]["text"].encode("utf-8"),
            claimed_manifest_digest=p["manifest"]["claimedDigest"],
            signature=None if sig is None else hx(sig["valueHex"]),
            key_ref=None if sig is None else sig["keyRef"],
            package_public_key=None if sig is None or sig["packagePublicKeyHex"] is None else hx(sig["packagePublicKeyHex"]),
            chain=None if ch is None else V.ChainClaim(ch["tenant"], ch["stream"], ch["epoch"], tuple(
                hashchain.ChainEntry(e["position"], hx(e["manifestDigest"]), hx(e["previousHead"]), hx(e["head"])) for e in ch["entries"]),
                ch["manifestPosition"]),
            merkle=None if mk is None else V.MerkleClaim(mk["batchRef"], mk["leafIndex"], mk["treeSize"], tuple(hx(n) for n in mk["proof"]), hx(mk["root"])),
            consistency=None if co is None else V.ConsistencyClaim(co["oldRef"], co["newRef"], co["oldSize"], hx(co["oldRoot"]), co["newSize"], hx(co["newRoot"]), tuple(hx(n) for n in co["proof"])),
            external=None if ex is None else V.ExternalClaim(
                source=V.ObservationSource.PACKAGE_ASSERTED, basis="package-asserted observation (browser prototype)",
                onchain_checksum=ex["onchainChecksum"], chain_id=ex["chainId"], genesis_hash=ex["genesisHash"],
                contract_address=ex["contractAddress"], version_index=ex["versionIndex"]),
            expected_version_index=p["expectedVersionIndex"],
            producer_assertions=p["producerAssertions"],
        )

    configs = {c["configId"]: cfg(c) for c in fx["trustConfigurations"]}
    policies = {p["policyId"]: pol(p) for p in fx["policies"]}
    runs = []
    for f in fx["packages"]:
        for pid in policies:
            for cid in configs:
                rep = V.verify_package(package(f["text"]), policies[pid], configs[cid])
                checks = [{"check": c.check, "outcome": c.outcome.value, "reason": c.reason} for c in rep.checks
                          if not c.check.startswith(V.INFORMATIONAL_PREFIX)]
                runs.append({"packageId": f["id"], "policy": pid, "trustConfig": cid, "runState": rep.run_state.value,
                             "disposition": rep.disposition, "computedManifestDigest": rep.computed_manifest_digest,
                             "checks": checks,
                             "informationalChecks": [{"check": c.check, "outcome": c.outcome.value, "reason": c.reason}
                                                     for c in rep.checks if c.check.startswith(V.INFORMATIONAL_PREFIX)]})
    out = {
        "title": "A04 verification reference results (Package C Engine K over A04 synthetic fixtures)",
        "label": "SYNTHETIC fixtures; Package C is a local research prototype, not a certified verifier. Not P24 evidence.",
        "referenceImplementation": {"package": "Package C veritrace_c03.verifier", "commit": PACKAGE_C_COMMIT,
                                    "verifier": V.VERIFIER_VERSION, "python": platform.python_version()},
        "fixturesFile": "prototypes/frontend/src/data/adapters/synthetic/a04/verificationFixtures.json",
        "fixturesSha256": hashlib.sha256(FIXTURES.read_bytes()).hexdigest(),
        "knownDifferences": [{"packageId": k[0], "check": k[1], **v} for k, v in KNOWN_DIFFERENCES.items()],
        "notComparable": [{"trustConfig": k[0], "check": k[1], "why": v} for k, v in NOT_COMPARABLE.items()],
        "packageModelMapping": "A04 JSON package fields map one-to-one onto Package C VerificationPackage; external "
                               "observations are PACKAGE_ASSERTED; Package C receives only the FIRST trusted external reference.",
        "runs": runs,
    }
    text = json.dumps(out, indent=1, ensure_ascii=False) + "\n"
    for path in (OUT_TEST, OUT_DOC):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    print(f"{len(runs)} reference runs written")
    for r in runs:
        if r["policy"] == "POL-SYN-LOCAL" and r["trustConfig"] == "TC-SYN-LAB-A" or r["packageId"] == "PKG-SYN-0013" and r["trustConfig"] == "TC-SYN-CONFLICT":
            bad = [f"{c['check']}={c['outcome']}/{c['reason']}" for c in r["checks"] if c["outcome"] not in ("VALID", "NOT_APPLICABLE")]
            print(r["packageId"], r["policy"], r["trustConfig"], r["disposition"], "|", ", ".join(bad))


if __name__ == "__main__":
    main(sys.argv[1])

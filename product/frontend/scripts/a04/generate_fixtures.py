"""Generate the A04 SYNTHETIC verification packages, trust configurations and policies.

Independence: expected digests and signatures are produced here with the Package C pinned
third-party libraries (`rfc8785` for RFC 8785 JCS, `cryptography` for Ed25519 / SHA-256 via
hashlib), NOT with the browser implementation under test.

Keys: deterministic SYNTHETIC Ed25519 test keys derived from public labelled strings. They are
NOT secret, NOT trust anchors and MUST NOT be used outside this prototype. Only public keys and
signatures are written to the fixture file.

Usage (from prototypes/frontend):
    <venv>/bin/python -I scripts/a04/generate_fixtures.py
where <venv> has Package C's hash-pinned requirements installed (see A04 engineering report).
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import pathlib
import re
import sys

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = pathlib.Path(__file__).resolve().parent
FRONTEND = HERE.parent.parent
OUT = FRONTEND / "src/data/adapters/synthetic/a04/verificationFixtures.json"
FORENSIC = FRONTEND / "src/data/adapters/synthetic/forensicFixtures.ts"

FORMAT = "veritrace-a04-prototype-package/0"
TENANT = "TEN-SYN-ALPHA"
STREAM = "edge-01.auth"
EPOCH = "E7"
BATCH = "MB-SYN-0741"
BATCH_OLD = "MB-SYN-0741-S5"
DOMAIN = b"VERITRACE/MANIFEST/v1"
CHAIN_ID = 990001  # obviously synthetic chain identifier (not a public network)
GENESIS = hashlib.sha256(b"VERITRACE A04 SYNTHETIC GENESIS - not a real chain").hexdigest()
CONTRACT = "0x" + hashlib.sha256(b"VERITRACE A04 SYNTHETIC CONTRACT").hexdigest()[:40]
ALT_CONTRACT = "0x" + hashlib.sha256(b"VERITRACE A04 SYNTHETIC CONTRACT ALT").hexdigest()[:40]


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def key(label: str) -> Ed25519PrivateKey:
    seed = sha(f"VERITRACE A04 SYNTHETIC TEST KEY / {label} / public test seed - NOT SECRET, NOT A TRUST ANCHOR".encode())
    return Ed25519PrivateKey.from_private_bytes(seed)


def pub_hex(k: Ed25519PrivateKey) -> str:
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def evidence_bytes() -> bytes:
    """Read PREVIEWS['EV-SYN-000310@3'] (a JS string literal) from the A02 forensic fixture."""
    src = FORENSIC.read_text(encoding="utf-8")
    m = re.search(r"'EV-SYN-000310@3':\s*\n\s*'((?:[^'\\]|\\.)*)'", src)
    if not m:
        sys.exit("cannot locate EV-SYN-000310@3 preview")
    text = json.loads('"' + m.group(1).replace('"', '\\"').replace("\\'", "'") + '"')
    data = text.encode("utf-8")
    want = "477e6fe7d13103f95c5a521b631aefe5d8e14938f1b43624f5c3c7a50b19e218"
    if hashlib.sha256(data).hexdigest() != want:
        sys.exit("EV-SYN-000310@3 bytes do not match the recorded A02 digest")
    return data


def manifest_text(raw_hex: str, size: int, note: str = "Synthetic fixture é — ünïcödé") -> str:
    # Deliberately NON-canonical layout: unsorted keys, whitespace, escapes and number spellings,
    # plus keys that sort differently by UTF-16 code units than by code points ("｡" vs "\U0001F600").
    return (
        "{\n"
        '  "schema" : "veritrace-a04-prototype-manifest/0",\n'
        '  "tenant": "TEN-SYN-ALPHA",\n'
        '  "evidenceRef": "EV-SYN-000310", "evidenceVersion": 3,\n'
        f'  "rawSha256": "{raw_hex}",\n'
        f'  "size": {size},\n'
        '  "mediaType": "text\\/plain",\n'
        '  "collector": "SVC-SYN-COLLECTOR-01",\n'
        '  "acquiredAt": "2026-12-05T21:20:00Z",\n'
        f'  "note": {json.dumps(note)},\n'
        '  "｡": "halfwidth ideographic full stop key",\n'
        '  "\\ud83d\\ude00": "astral key (escaped surrogate pair)",\n'
        '  "numbers": [1.0, 1e3, -0, 0.000001, 1E-7, 9007199254740991],\n'
        '  "nested": {"b": true, "a": null, "\\u0041": "escaped A"}\n'
        "}\n"
    )


def h_m(text: str) -> bytes:
    return sha(rfc8785.dumps(json.loads(text)))


# ---------------------------------------------------------------- RFC 9162 (independent here)
def leaf(d: bytes) -> bytes:
    return sha(b"\x00" + d)


def node(l: bytes, r: bytes) -> bytes:
    return sha(b"\x01" + l + r)


def split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves: list[bytes]) -> bytes:
    if len(leaves) == 1:
        return leaf(leaves[0])
    k = split(len(leaves))
    return node(mth(leaves[:k]), mth(leaves[k:]))


def path(m: int, leaves: list[bytes]) -> list[bytes]:
    if len(leaves) == 1:
        return []
    k = split(len(leaves))
    if m < k:
        return path(m, leaves[:k]) + [mth(leaves[k:])]
    return path(m - k, leaves[k:]) + [mth(leaves[:k])]


def subproof(m: int, d: list[bytes], b: bool) -> list[bytes]:
    if m == len(d):
        return [] if b else [mth(d)]
    k = split(len(d))
    if m <= k:
        return subproof(m, d[:k], b) + [mth(d[k:])]
    return subproof(m - k, d[k:], False) + [mth(d[:k])]


def build() -> dict:
    ev = evidence_bytes()
    raw_hex = sha(ev).hex()
    mtext = manifest_text(raw_hex, len(ev))
    hm = h_m(mtext)
    lab, rogue = key("KEY-SYN-LAB-01"), key("KEY-SYN-ROGUE-01")
    msg = DOMAIN + b"\x00" + hm
    sig_lab = lab.sign(msg).hex()
    sig_rogue = rogue.sign(msg).hex()

    # Hash chain: 6 entries, this manifest at position 4.
    others = [sha(f"VERITRACE A04 synthetic chain manifest {i}".encode()) for i in range(6)]
    chain_digests = others[:3] + [hm] + others[4:]
    prev = b"\x00" * 32
    entries = []
    for i, d in enumerate(chain_digests, start=1):
        head = sha(prev + d)
        entries.append({"position": i, "manifestDigest": d.hex(), "previousHead": prev.hex(), "head": head.hex()})
        prev = head
    chain_head = prev.hex()

    # Merkle batch of 8 leaves (leaf data = H_M of each manifest), ours at index 3.
    leaves = [sha(f"VERITRACE A04 synthetic batch leaf {i}".encode()) for i in range(8)]
    leaves[3] = hm
    root8 = mth(leaves)
    root5 = mth(leaves[:5])
    incl = [p.hex() for p in path(3, leaves)]
    cons = [p.hex() for p in subproof(5, leaves, True)]

    base = {
        "format": FORMAT,
        "packageId": "PKG-SYN-0001",
        "packageVersion": 1,
        "tenant": TENANT,
        "title": "Valid synthetic package",
        "evidence": {"ref": "EV-SYN-000310", "version": 3, "mediaType": "text/plain",
                     "bytesBase64": base64.b64encode(ev).decode(), "withheldReason": None},
        "manifest": {"text": mtext, "claimedDigest": hm.hex()},
        "signature": {"algorithm": "Ed25519", "keyRef": "KEY-SYN-LAB-01", "valueHex": sig_lab,
                      "packagePublicKeyHex": pub_hex(lab)},
        "chain": {"tenant": TENANT, "stream": STREAM, "epoch": EPOCH, "entries": entries, "manifestPosition": 4},
        "merkle": {"batchRef": BATCH, "leafIndex": 3, "treeSize": 8, "proof": incl, "root": root8.hex()},
        "consistency": {"oldRef": BATCH_OLD, "newRef": BATCH, "oldSize": 5, "oldRoot": root5.hex(),
                        "newSize": 8, "newRoot": root8.hex(), "proof": cons},
        "external": {"chainId": CHAIN_ID, "genesisHash": "0x" + GENESIS, "contractAddress": CONTRACT,
                     "versionIndex": 3, "onchainChecksum": "0x" + hm.hex()},
        "expectedVersionIndex": 3,
        "references": {"incidentIds": ["INC-SYN-0007"], "custodyKeys": ["EV-SYN-000310@3"],
                       "provenanceProjection": "incident:INC-SYN-0007", "registryCommitment": None,
                       "batch": "BAT-SYN-0003"},
        "producerAssertions": {"overall": "VERIFIED", "note": "producer verdicts are recorded and never consulted"},
    }

    def variant(n: int, title: str, scenario: str, mutate, policy="POL-SYN-LOCAL", config="TC-SYN-LAB-A", **extra):
        p = copy.deepcopy(base)
        p["packageId"] = f"PKG-SYN-{n:04d}"
        p["title"] = title
        mutate(p)
        return {"id": p["packageId"], "scenario": scenario, "title": title, "defaultPolicy": policy,
                "defaultTrustConfig": config, "tamper": extra.get("tamper"),
                "text": json.dumps(p, indent=2, ensure_ascii=False) + "\n"}

    def mod_bytes(p):
        b = bytearray(ev)
        i = ev.index(b"user=syn.user.17") + len("user=syn.user.1")
        b[i] = ord("8")  # one byte: 17 -> 18
        p["evidence"]["bytesBase64"] = base64.b64encode(bytes(b)).decode()

    def mod_manifest(p):
        p["manifest"]["text"] = p["manifest"]["text"].replace('"acquiredAt": "2026-12-05T21:20:00Z"', '"acquiredAt": "2026-12-05T21:21:00Z"')

    def bad_sig(p):
        s = bytearray.fromhex(p["signature"]["valueHex"])
        s[10] ^= 0x01
        p["signature"]["valueHex"] = s.hex()

    def wrong_pub(p):
        # Signed by an unrelated key, but the reference names the configured lab key.
        p["signature"]["valueHex"] = sig_rogue
        p["signature"]["packagePublicKeyHex"] = pub_hex(rogue)

    def untrusted(p):
        p["signature"] = {"algorithm": "Ed25519", "keyRef": "KEY-SYN-ROGUE-01", "valueHex": sig_rogue,
                          "packagePublicKeyHex": pub_hex(rogue)}

    def bad_link(p):
        e = p["chain"]["entries"][1]
        h = bytearray.fromhex(e["head"])
        h[0] ^= 0x80
        e["head"] = h.hex()

    def bad_sibling(p):
        n = bytearray.fromhex(p["merkle"]["proof"][1])
        n[31] ^= 0x01
        p["merkle"]["proof"][1] = n.hex()

    def bad_root(p):
        r = bytearray.fromhex(p["merkle"]["root"])
        r[5] ^= 0x10
        p["merkle"]["root"] = r.hex()

    def bad_index(p):
        p["merkle"]["leafIndex"] = 2

    def bad_len(p):
        p["merkle"]["proof"] = p["merkle"]["proof"][:2]

    def missing_commit(p):
        p["merkle"]["batchRef"] = "MB-SYN-0999"
        p["consistency"]["oldRef"] = "MB-SYN-0998"
        p["consistency"]["newRef"] = "MB-SYN-0999"
        p["chain"]["epoch"] = "E9"

    def no_evidence(p):
        p["evidence"]["bytesBase64"] = None
        p["evidence"]["withheldReason"] = "Original bytes withheld from this package by disclosure policy (synthetic)."

    def unsupported(p):
        p["format"] = "veritrace-p24-package/1"

    def resource(p):
        p["merkle"]["proof"] = [sha(f"VERITRACE A04 oversize node {i}".encode()).hex() for i in range(65)]

    fixtures = [
        variant(1, "Valid synthetic package", "VALID", lambda p: None),
        variant(2, "Modified evidence bytes", "MODIFIED_BYTES", mod_bytes),
        variant(3, "Modified manifest", "MODIFIED_MANIFEST", mod_manifest),
        variant(4, "Invalid signature", "INVALID_SIGNATURE", bad_sig),
        variant(5, "Incorrect public key", "INCORRECT_PUBLIC_KEY", wrong_pub),
        variant(6, "Untrusted signing key", "UNTRUSTED_KEY", untrusted),
        variant(7, "Invalid hash-chain link", "INVALID_CHAIN_LINK", bad_link),
        variant(8, "Incorrect Merkle sibling", "INCORRECT_MERKLE_SIBLING", bad_sibling),
        variant(9, "Incorrect Merkle root", "INCORRECT_ROOT", bad_root),
        variant(10, "Incorrect leaf index", "INCORRECT_INDEX", bad_index),
        variant(11, "Invalid proof length", "INVALID_PROOF_LENGTH", bad_len),
        variant(12, "Missing trusted commitment", "MISSING_TRUSTED_COMMITMENT", missing_commit),
        variant(13, "Conflicting external references", "CONFLICTING_EXTERNAL_REFERENCES", lambda p: None,
                policy="POL-SYN-ANCHORED", config="TC-SYN-CONFLICT"),
        variant(14, "Missing evidence", "MISSING_EVIDENCE", no_evidence),
        variant(15, "Unsupported format", "UNSUPPORTED_FORMAT", unsupported),
        variant(16, "Resource-limited proof", "RESOURCE_LIMITED", resource),
    ]
    # Plain bytes of each fixture file, for identity in reports.
    for f in fixtures:
        f["fileSha256"] = hashlib.sha256(f["text"].encode("utf-8")).hexdigest()

    lab_binding = {"keyRef": "KEY-SYN-LAB-01", "publicKeyHex": pub_hex(lab), "tenant": TENANT,
                   "purposes": ["evidence-manifest"], "anchorId": "ANCHOR-SYN-LAB"}
    mk8 = {"tenant": TENANT, "batchRef": BATCH, "treeSize": 8, "root": root8.hex(),
           "basis": "synthetic lab checkpoint recorded in this prototype fixture (not a production commitment)"}
    mk5 = {"tenant": TENANT, "batchRef": BATCH_OLD, "treeSize": 5, "root": root5.hex(),
           "basis": "synthetic lab checkpoint recorded in this prototype fixture (not a production commitment)"}
    ch = {"tenant": TENANT, "stream": STREAM, "epoch": EPOCH, "length": 6, "head": chain_head,
          "basis": "synthetic lab chain head recorded in this prototype fixture (not a signed checkpoint)"}
    ext = {"chainId": CHAIN_ID, "genesisHash": GENESIS, "contractAddress": CONTRACT,
           "basis": "synthetic chain identity for UI demonstration; no blockchain exists behind it"}
    keys = {"basis": "synthetic lab key binding for prototype demonstration (PD-04 unresolved)", "bindings": [lab_binding]}
    configs = [
        {"configId": "TC-SYN-LAB-A", "label": "Synthetic lab trust configuration A",
         "basis": "SYNTHETIC test configuration selected independently of the package; not a production trust anchor",
         "keys": keys, "merkleCheckpoints": [mk8, mk5], "chainCheckpoints": [ch], "external": [ext]},
        {"configId": "TC-NONE", "label": "No trust configuration",
         "basis": "nothing is trusted: demonstrates that package-supplied keys, roots and heads are never trusted",
         "keys": None, "merkleCheckpoints": [], "chainCheckpoints": [], "external": []},
        {"configId": "TC-SYN-CONFLICT", "label": "Synthetic conflicting references",
         "basis": "SYNTHETIC configuration with two independent sources that disagree",
         "keys": keys,
         "merkleCheckpoints": [mk8, mk5, {**mk8, "root": sha(b"VERITRACE A04 conflicting root").hex(),
                                          "basis": "second synthetic source disagreeing with the first"}],
         "chainCheckpoints": [ch],
         "external": [ext, {**ext, "contractAddress": ALT_CONTRACT, "basis": "second synthetic external reference disagreeing with the first"}]},
    ]
    local = ["package_format", "raw_sha256", "manifest_digest", "ed25519_signature", "signer_trust", "hash_chain",
             "chain_membership", "merkle_inclusion", "merkle_consistency"]
    policies = [
        {"policyId": "POL-SYN-LOCAL", "version": "0.1-prototype", "label": "Local integrity (synthetic policy)",
         "requiredChecks": local, "signingPurpose": "evidence-manifest", "manifestRawDigestField": "rawSha256",
         "approvedRegistryRepresentation": None},
        {"policyId": "POL-SYN-ANCHORED", "version": "0.1-prototype", "label": "Local + external commitment (synthetic policy)",
         "requiredChecks": local + ["external_chain_identity", "external_contract_binding", "registry_contract", "external_live_read"],
         "signingPurpose": "evidence-manifest", "manifestRawDigestField": "rawSha256", "approvedRegistryRepresentation": None},
    ]
    return {
        "generatedBy": "scripts/a04/generate_fixtures.py",
        "label": "SYNTHETIC A04 verification fixtures. Test keys are derived from public strings and are not secret. Not P24 packages.",
        "packageFormat": FORMAT,
        "expected": {"manifestDigest": hm.hex(), "rawSha256": raw_hex, "chainHead": chain_head,
                     "merkleRoot8": root8.hex(), "merkleRoot5": root5.hex(),
                     "labPublicKey": pub_hex(lab), "roguePublicKey": pub_hex(rogue),
                     "jcsManifest": rfc8785.dumps(json.loads(mtext)).decode("utf-8")},
        "packages": fixtures,
        "trustConfigurations": configs,
        "productionTrustConfiguration": {"configId": "TC-PRODUCTION", "status": "NOT_CONFIGURED",
                                         "note": "No production trust anchors exist in this prototype (PD-04, P24)."},
        "policies": policies,
    }


if __name__ == "__main__":
    data = build()
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT.relative_to(FRONTEND)}: {len(data['packages'])} packages, H_M={data['expected']['manifestDigest']}")

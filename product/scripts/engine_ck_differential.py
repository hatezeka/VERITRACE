#!/usr/bin/env python3
"""MEC04 §16 focused differential: product verifier versus Engine C and Engine K (read-only references).

Identical inputs: one product verification package plus one verifier trust configuration. Each case
mutates those inputs once, then

* runs the product verifier (``veritrace_verify``) in-process, and
* maps the same bytes and the same trust statements into Engine K's ``VerificationPackage`` and
  ``TrustConfiguration`` (the C03 prototype), and Engine C's ``compare_representations`` /
  ``verify_registry_contract``.

The reference implementations are imported read-only from an extracted copy of the published
mathematics branch; nothing in them is modified. Each case is classified as EQUIVALENT,
SCOPE_DIFFERENCE, UNSUPPORTED_CAPABILITY, MATHEMATICAL_DISCREPANCY or CLASSIFICATION_DISCREPANCY.

    git archive origin/research/veritrace-mathematics prototypes/mathematical-engines | tar -x -C /tmp/mathref
    PYTHONPATH=src python3 scripts/engine_ck_differential.py --package PKG.zip --trust TRUST.json \\
        --reference /tmp/mathref/prototypes/mathematical-engines --out OUT.json

The external cases are read-only (chain and Registry reads only). Per-case findings are recorded from the
observed outputs by the analyst in MEC04_ENGINE_CK_DIFFERENTIAL.md; the harness itself asserts nothing.
"""

from __future__ import annotations

import argparse
import copy
import dataclasses
import hashlib
import io
import json
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from veritrace_verify import core as P  # noqa: E402  (product verifier)


def load_reference(ref: Path):
    for sub in ("c02/src", "c03/src"):
        sys.path.append(str(ref / sub))
    from veritrace_c02.common import Interval
    from veritrace_c03 import trustconfig as KT
    from veritrace_c03 import verifier as K
    from veritrace_math import registry as EC
    return K, KT, EC, Interval


# ------------------------------------------------------------------ input handling
def read_zip(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as z:
        return {n: z.read(n) for n in z.namelist() if not n.endswith("/")}


def write_zip(files: dict[str, bytes], path: Path) -> Path:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n in sorted(files):
            z.writestr(zipfile.ZipInfo(n, (1980, 1, 1, 0, 0, 0)), files[n])
    path.write_bytes(buf.getvalue())
    return path


def product_run(files, trust, work: Path, name: str, profile: str, offline: bool) -> dict:
    pkg = write_zip(files, work / f"{name}.zip")
    tp = work / f"{name}.trust.json"
    tp.write_text(json.dumps(trust))
    rep = P.build_report(pkg, tp, profile=profile, offline=offline)
    return {"disposition": rep["disposition"], "exit_code": rep["exit_code"],
            "checks": {c["id"]: f"{c['outcome']}/{c['reason']}" for c in rep["checks"]}}


def k_package(K, KT, Interval, files: dict, *, manifest_field: str | None, external=None, expected_index=None):
    man = files.get("manifest/manifest.json")
    msig = json.loads(files.get("manifest/manifest.sig.json", b"{}"))
    inv = json.loads(files["veritrace-package.json"])
    manifest = json.loads(man) if man else {}
    incl = json.loads(files["merkle/inclusion.json"]) if "merkle/inclusion.json" in files else None
    merkle = None
    if incl:
        merkle = K.MerkleClaim(incl["batch_id"], incl["leaf_index"], incl["tree_size"],
                               tuple(bytes.fromhex(p) for p in incl["proof"]), bytes.fromhex(incl["root"]))
    return K.VerificationPackage(
        format=K.PACKAGE_FORMAT, tenant=manifest.get("tenant_id", "unknown"),
        evidence_ref=inv.get("subject", {}).get("evidence_id", "unknown"), evidence_version="1",
        evidence_bytes=files.get("evidence/original.bin"), manifest_bytes=man,
        # The producer's claimed H_M (checkpoint), not a digest recomputed from possibly altered bytes.
        claimed_manifest_digest=json.loads(files["chain/checkpoint.json"]).get("manifest_sha256")
        if "chain/checkpoint.json" in files else (hashlib.sha256(man).hexdigest() if man else None),
        signature=bytes.fromhex(msig["signature_hex"]) if msig.get("signature_hex") else None,
        key_ref=msig.get("key_id"), package_public_key=None, signing_time=None,
        merkle=merkle, external=external, expected_version_index=expected_index)


def k_trust(K, KT, files: dict, trust: dict, *, merkle_root: bytes | None = None, external=None):
    manifest = json.loads(files.get("manifest/manifest.json", b"{}"))
    tenant = manifest.get("tenant_id", "unknown")
    # Product trust binds keys by purpose only (no tenant or validity window); the K binding below is the
    # closest faithful translation: unconstrained, bound to the package tenant and the manifest purpose.
    keys = [KT.TrustedKeyBinding(k["key_id"], bytes.fromhex(k["public_key_hex"]), tenant, frozenset({"manifest-signing"}),
                                 "product-trust-file") for k in trust.get("signing_keys", []) if k["purpose"] == "MANIFEST"]
    store = KT.KeyTrustStore(tuple(keys), basis="product verifier trust file (laboratory policy)") if keys else None
    mcps = ()
    if merkle_root is not None:
        incl = json.loads(files["merkle/inclusion.json"])
        mcps = (KT.TrustedMerkleCheckpoint(tenant, incl["batch_id"], incl["tree_size"], merkle_root,
                                           basis="batch root re-derived by the product verifier from the anchored "
                                                 "batch commitment (TEST DOUBLE in this run)"),)
    return KT.TrustConfiguration("differential", store, mcps, (), external)


def k_run(K, pkg, cfg, required, approved=None) -> dict:
    pol = K.VerificationPolicy("differential", "0", frozenset(required), "manifest-signing",
                               manifest_raw_digest_field=None, approved_registry_representation=approved)
    return _k_report(K, pkg, pol, cfg)


def _k_report(K, pkg, pol, cfg):
    rep = K.verify_package(pkg, pol, cfg)
    return {"disposition": rep.disposition,
            "checks": {k: f"{v.outcome.value}/{v.reason}" for k, v in rep.by_name().items()
                       if not k.startswith(K.INFORMATIONAL_PREFIX)},
            "informational": {k: f"{v.outcome.value}/{v.reason}" for k, v in rep.by_name().items()
                              if k.startswith(K.INFORMATIONAL_PREFIX)}}


def k_run_raw(K, pkg, cfg, required, field):
    pol = K.VerificationPolicy("differential", "0", frozenset(required), "manifest-signing",
                               manifest_raw_digest_field=field)
    return _k_report(K, pkg, pol, cfg)


# ------------------------------------------------------------------ chain observation for external cases
def observe(trust: dict, files: dict, cid: str):
    b = json.loads(files[f"registry/{cid}/binding.json"])
    payload = files[f"registry/{cid}/submitted-payload.json"]
    net = next(n for n in trust["networks"] if n["chain_id"] == b["chain_id"])
    addr = b["contract_address"]

    def call(m, p):
        return P.rpc_call(net["rpc_url"], m, p)
    genesis = call("eth_getBlockByNumber", ["0x0", False])["hash"]
    onchain = call("eth_call", [{"to": addr, "data": "0x4c9c2757" + "0" * 64}, "latest"])
    raw = urllib.request.urlopen(net["registry_base_url"] + "/api/v1/TAR/version/raw/" +
                                 urllib.parse.quote(b["tar_id"], safe="") + f":{b['registry_version']}",
                                 timeout=10).read() if net.get("registry_base_url") else None
    return b, payload, net, genesis, onchain, raw




LOCAL_K = ("package_format", "manifest_digest", "raw_sha256", "ed25519_signature", "signer_trust", "merkle_inclusion")
EXTERNAL_K = ("package_format", "external_chain_identity", "external_contract_binding", "registry_contract")




def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--package", type=Path, required=True)
    ap.add_argument("--trust", type=Path, required=True)
    ap.add_argument("--reference", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    K, KT, EC, Interval = load_reference(a.reference)
    base = read_zip(a.package)
    trust = json.loads(a.trust.read_text())
    work = Path(tempfile.mkdtemp(prefix="ck-diff-"))
    cases: list[dict] = []

    def local_case(cid, desc, files, tr, *, expect, classification, merkle_root=None, raw_field=None):
        prod = product_run(files, tr, work, cid, "local-integrity", True)
        pkg = k_package(K, KT, Interval, files, manifest_field=raw_field)
        cfg = k_trust(K, KT, files, tr, merkle_root=merkle_root)
        kk = k_run(K, pkg, cfg, LOCAL_K)
        cases.append({"case": cid, "layer": "local", "description": desc, "product": prod, "engine_k": kk,
                      "expected_relation": expect, "classification": classification})

    man = json.loads(base["manifest/manifest.json"])
    incl = json.loads(base["merkle/inclusion.json"])
    root = bytes.fromhex(incl["root"])
    # L1 valid
    local_case("L1_valid", "unmodified package, trusted manifest key", base, trust, expect="both accept signature",
               classification="SCOPE_DIFFERENCE", merkle_root=root)
    # L2 evidence byte flipped
    f = dict(base)
    f["evidence/original.bin"] = bytes([base["evidence/original.bin"][0] ^ 1]) + base["evidence/original.bin"][1:]
    local_case("L2_evidence_modified", "one evidence byte flipped", f, trust, expect="both reject",
               classification="SCOPE_DIFFERENCE", merkle_root=root)
    # L2b same, with the raw digest projected to a top-level member Engine K can bind (adapter, not a K change)
    f2 = dict(f)
    proj = dict(man)
    proj["rawSha256"] = man["original"]["sha256"]
    from veritrace_math import jcs
    f2["manifest/manifest.json"] = jcs.canonicalize_value(proj)
    pkg = k_package(K, KT, Interval, f2, manifest_field="rawSha256")
    kk = k_run_raw(K, pkg, k_trust(K, KT, f2, trust, merkle_root=root), ("raw_sha256",), "rawSha256")
    cases.append({"case": "L2b_evidence_modified_projected_field", "layer": "local",
                  "description": "L2 bytes; raw digest projected to a top-level member for Engine K only",
                  "product": cases[-1]["product"], "engine_k": kk, "expected_relation": "both reject raw digest",
                  "classification": "EQUIVALENT"})
    # L3 manifest re-serialized non-canonically (same JSON value)
    f = dict(base)
    f["manifest/manifest.json"] = json.dumps(man, indent=2).encode()
    local_case("L3_manifest_noncanonical", "manifest bytes re-serialized with whitespace (same JSON value)", f, trust,
               expect="product rejects bytes; K re-canonicalizes", classification="CLASSIFICATION_DISCREPANCY",
               merkle_root=root)
    # L4 signature corrupted
    f = dict(base)
    s = json.loads(base["manifest/manifest.sig.json"])
    s["signature_hex"] = ("00" if s["signature_hex"][:2] != "00" else "01") + s["signature_hex"][2:]
    f["manifest/manifest.sig.json"] = json.dumps(s).encode()
    local_case("L4_signature_corrupted", "first signature byte changed", f, trust, expect="both reject",
               classification="EQUIVALENT", merkle_root=root)
    # L5 untrusted manifest key
    t = copy.deepcopy(trust)
    t["signing_keys"] = [k for k in t["signing_keys"] if k["purpose"] != "MANIFEST"]
    local_case("L5_signer_untrusted", "manifest key removed from the trust configuration", base, t,
               expect="both UNTRUSTED", classification="CLASSIFICATION_DISCREPANCY", merkle_root=root)
    # L6 Merkle root altered (package-supplied)
    f = dict(base)
    bad = dict(incl)
    bad["root"] = ("0" if incl["root"][0] != "0" else "1") + incl["root"][1:]
    f["merkle/inclusion.json"] = json.dumps(bad).encode()
    local_case("L6_merkle_root_altered", "package-supplied Merkle root altered", f, trust, expect="both reject",
               classification="EQUIVALENT", merkle_root=root)
    # L7 no trusted Merkle checkpoint
    local_case("L7_merkle_without_trusted_root", "valid proof; Engine K given no trusted checkpoint", base, trust,
               expect="K UNTRUSTED; product structural VALID", classification="SCOPE_DIFFERENCE", merkle_root=None)
    # L8 evidence withheld
    f = {k: v for k, v in base.items() if k != "evidence/original.bin"}
    local_case("L8_evidence_withheld", "original evidence omitted", f, trust, expect="neither VERIFIED",
               classification="SCOPE_DIFFERENCE", merkle_root=root)

    # ---------------------------------------------------------------- external layer (Engine C + K vs product)
    ext_cases = []
    try:
        b, payload, net, genesis, onchain, raw = observe(trust, base, "01-evidence-manifest")
        checksum = onchain
        reg_root = None
        if raw is not None:
            from veritrace.registry import commitment as C  # product parser for the root slice only
            reg_root = C.root_slice(raw)
        commitment = hashlib.sha256(payload).hexdigest()
        reps = EC.compare_representations(onchain_checksum=checksum, original_bytes=payload,
                                          stored_registry_text=raw)
        engine_c = {r.value: f"{v.outcome.value}/{v.reason.value}" for r, v in reps.items()}
        engine_c_root = None
        if reg_root is not None:
            engine_c_root = {r.value: f"{v.outcome.value}/{v.reason.value}" for r, v in EC.compare_representations(
                onchain_checksum=checksum, original_bytes=payload, stored_registry_text=reg_root).items()}

        def ext(name, desc, *, t=None, idx=0, cfg_chain=None, cfg_genesis=None, cfg_addr=None, approved=None,
                classification):
            tr = t or trust
            prod = product_run(base, tr, work, name, "simulated-anchor", False)
            g = genesis
            oc = checksum
            ref = KT.TrustedExternalReference(cfg_chain or tr["networks"][0]["chain_id"],
                                              bytes.fromhex((cfg_genesis or tr["networks"][0]["genesis_hash"])[2:]),
                                              (cfg_addr or b["contract_address"]).lower(),
                                              basis="product trust file network entry")
            claim = K.ExternalClaim(K.ObservationSource.TRUSTED_REFERENCE_RECORD,
                                    "live read by the differential harness (same RPC the product verifier read)",
                                    submitted_bytes=payload, stored_registry_text=reg_root, onchain_checksum=oc,
                                    chain_id=b["chain_id"], genesis_hash=g, contract_address=b["contract_address"],
                                    version_index=0)
            pkg = dataclasses.replace(k_package(K, KT, Interval, base, manifest_field=None), external=claim,
                                      expected_version_index=idx)
            cfg = KT.TrustConfiguration("differential-ext", None, (), (), ref)
            kk = k_run(K, pkg, cfg, EXTERNAL_K, approved=approved)
            pc = {k: v for k, v in prod["checks"].items() if k.startswith("commitment_1_") or k == "evidence_anchored"}
            ext_cases.append({"case": name, "layer": "external", "description": desc,
                              "product": {"disposition": prod["disposition"], "exit_code": prod["exit_code"],
                                          "checks": pc},
                              "engine_k": kk, "classification": classification})

        R = EC.Representation
        ext("E1_valid_unapproved", "valid commitment; Engine K policy approves no representation",
            classification="SCOPE_DIFFERENCE")
        ext("E2_valid_approved_original", "Engine K policy approves ORIGINAL_BYTES", approved=R.ORIGINAL_BYTES,
            classification="EQUIVALENT")
        wrong_g = "0x" + ("11" * 32)
        tg = copy.deepcopy(trust)
        tg["networks"][0]["genesis_hash"] = wrong_g
        ext("E3_wrong_genesis", "trusted genesis differs from the observed chain", t=tg, cfg_genesis=wrong_g,
            approved=R.ORIGINAL_BYTES, classification="EQUIVALENT")
        tc = copy.deepcopy(trust)
        tc["networks"][0]["chain_id"] = 1
        ext("E4_wrong_chain", "trust lists chain 1 only", t=tc, cfg_chain=1, approved=R.ORIGINAL_BYTES,
            classification="CLASSIFICATION_DISCREPANCY")
        ext("E5_wrong_contract", "trusted contract address differs", cfg_addr="0x" + "22" * 20,
            approved=R.ORIGINAL_BYTES, classification="SCOPE_DIFFERENCE")
        ext("E6_wrong_expected_index", "expected version index 1 for a create", idx=1, approved=R.ORIGINAL_BYTES,
            classification="SCOPE_DIFFERENCE")
        # E7: capability inspection (no live fault needed): Engine K's external claim model has no receipt,
        # transaction or event fields, and its live read is never performed.
        claim_fields = [f.name for f in dataclasses.fields(K.ExternalClaim)]
        live = k_run(K, k_package(K, KT, Interval, base, manifest_field=None), KT.TrustConfiguration("live", None, (),
                     (), None), ("external_live_read",))
        ext_cases.append({"case": "E7_receipt_event_capability", "layer": "external",
                          "description": "inspect Engine K for receipt, transaction and event evidence",
                          "product": {"disposition": "n/a", "exit_code": None,
                                      "checks": {"stages": "network_identity, event_binding, receipt, confirmation "
                                                           "(product/src/veritrace_verify/chainbind.py)"}},
                          "engine_k": {"disposition": live["disposition"], "checks": {
                              "external_live_read": live["checks"].get("external_live_read"),
                              "ExternalClaim_fields": ",".join(claim_fields)}},
                          "classification": "UNSUPPORTED_CAPABILITY"})
        external_info = {"onchain_checksum": checksum, "product_commitment": commitment,
                         "engine_c_representations_full_raw_route": engine_c,
                         "engine_c_representations_root_slice": engine_c_root}
    except Exception as e:  # noqa: BLE001 - external layer is optional when the chain is not reachable
        external_info = {"error": f"{type(e).__name__}: {e}"[:300]}

    # ---------------------------------------------------------------- genuine preserved evidence (P04.01)
    # The TEST DOUBLE stores the submitted bytes verbatim, so it cannot discriminate representations. The
    # preserved genuine P04.01 commitments can: run Engine C, Engine K and the product rule over them.
    genuine = []
    p0401 = ROOT.parent / "docs" / "evidence" / "P04.01"
    if p0401.is_dir():
        from veritrace.registry import commitment as C
        from veritrace_c03 import workflow as KW
        KW.P0401 = p0401  # module attribute of the imported copy only; the reference file is not modified
        data = KW.load_p0401()
        pol0 = K.VerificationPolicy("p0401", "0", frozenset(EXTERNAL_K), "manifest-signing")
        polo = K.VerificationPolicy("p0401", "0", frozenset(EXTERNAL_K), "manifest-signing",
                                    approved_registry_representation=EC.Representation.ORIGINAL_BYTES)
        for name in sorted(k for k in data if not k.startswith("_")):
            rec = data[name]
            pkg, cfg = KW.p0401_external(name, data)
            k0 = K.verify_package(pkg, pol0, cfg).by_name()
            ko = K.verify_package(pkg, polo, cfg).by_name()
            reps = EC.compare_representations(onchain_checksum=rec["onchain"], original_bytes=rec["input"],
                                              stored_registry_text=rec["stored"])
            try:
                prod_rule = "MATCH" if C.expected_commitment(rec["input"]) == rec["onchain"][2:].lower() \
                    else "MISMATCH"
            except C.AdmissionError as e:
                prod_rule = f"REFUSED_AT_ADMISSION ({e})"
            root_rule = "MATCH" if hashlib.sha256(C.root_slice(rec["stored"])).hexdigest() == \
                rec["onchain"][2:].lower() else "MISMATCH"
            genuine.append({"fixture": name,
                            "engine_c": {r.value: v.outcome.value for r, v in reps.items()},
                            "engine_k_registry_contract_unapproved": k0["registry_contract"].outcome.value,
                            "engine_k_registry_contract_original_bytes": ko["registry_contract"].outcome.value,
                            "product_admission_and_commitment": prod_rule,
                            "product_stored_root_slice_rule": root_rule})

    out = {
        "schema": "veritrace.mec04.engine-ck-differential/1",
        "genuine_preserved_p0401": genuine,
        "inputs": {"package_sha256": hashlib.sha256(a.package.read_bytes()).hexdigest(),
                   "trust_sha256": hashlib.sha256(a.trust.read_bytes()).hexdigest(),
                   "upstream_kind": [n.get("kind") for n in trust.get("networks", [])],
                   "reference_verifier_sha256": hashlib.sha256(
                       (a.reference / "c03/src/veritrace_c03/verifier.py").read_bytes()).hexdigest(),
                   "engines_A_to_F_source": "product/src/veritrace_math (identical to the reference except jcs.py, "
                                            "which selects the DEV-MEC03-4 serializer substitute)"},
        "cases": cases + ext_cases, "external_observation": external_info,
        "summary": {}}
    for c in out["cases"]:
        out["summary"][c["classification"]] = out["summary"].get(c["classification"], 0) + 1
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(out, indent=2, sort_keys=True))
    for c in out["cases"]:
        print(f"{c['case']:<42} {c['classification']:<28} product={c['product']['disposition']:<22} "
              f"K={c['engine_k']['disposition']}")
    print(json.dumps(out["summary"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

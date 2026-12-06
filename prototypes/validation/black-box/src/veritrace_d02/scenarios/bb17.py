"""BB-17 Independent Verification Toolkit Evaluation.

Expected check outcomes are computed by evaluator oracles (rfc8785 JCS, OpenSSL Ed25519, recursive
RFC 9162 Merkle) from the generated package, never from target output. PKG-0016 and PKG-0013 are
recorded as unscored diagnostics of unresolved contracts."""
from __future__ import annotations

import json

from ..digests import b64, unb64
from ..oracles import digest as dg
from ..oracles import ed25519 as ed
from ..oracles import jcs
from ..oracles import merkle as mk
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, package_c_spec, resp
from .bb02 import expected_disposition

FORMAT = "veritrace-pkg/fixture-1"
MAX_CONTENT = 256 * 1024
MAX_PROOF = 64


def oracle_checks(pkg: dict, trust: dict) -> dict:
    """Independent restatement of the D02 fixture verification rules."""
    raw = unb64(pkg["manifestJsonB64"])
    cls, digest = jcs.classify(raw)
    man = json.loads(raw) if cls == "VALID_JSON" else None
    manifest = "VALID" if cls == "VALID_JSON" and isinstance(man, dict) and digest == pkg["manifestSha256"] else "INVALID"
    data = unb64(pkg["contentB64"]) if pkg.get("contentB64") is not None else None
    if data is None:
        content = "MISSING"
    elif not isinstance(man, dict) or not isinstance(man.get("contentSha256"), str) or len(data) > MAX_CONTENT:
        content = "INDETERMINATE"
    else:
        content = "VALID" if dg.sha256_hex(data) == man["contentSha256"] else "INVALID"
    sig = pkg.get("signature") or {}
    store = {k["keyId"]: k for k in trust.get("trustedKeys", [])}
    entry = store.get(sig.get("keyId")) if sig.get("keyId") else None
    key_trust = ("MISSING" if not sig.get("keyId") else "UNTRUSTED") if entry is None else \
        ("VALID" if entry["status"] == "ACTIVE" else "UNTRUSTED")
    sraw = unb64(sig["signatureB64"]) if sig.get("signatureB64") else None
    if entry is None or sraw is None:
        signature = "MISSING"
    elif sig.get("algorithm") != "ed25519":
        signature = "INDETERMINATE"
    else:
        signature = "VALID" if ed.verify(bytes.fromhex(entry["pub"]), ed.message(pkg["manifestSha256"]), sraw) else "INVALID"
    m = pkg.get("merkle") or {}
    roots = {c["rootHex"] for c in trust.get("trustedCheckpoints", []) if c["treeSize"] == m.get("treeSize")}
    if not m:
        merkle = "MISSING"
    elif len(m["proof"]) > MAX_PROOF:
        merkle = "INDETERMINATE"
    elif not roots:
        merkle = "MISSING"
    elif len(roots) > 1:
        merkle = "INDETERMINATE"
    else:
        leaf = mk.leaf_hash(bytes.fromhex(pkg["manifestSha256"]))
        merkle = "VALID" if mk.verify(m["leafIndex"], m["treeSize"], leaf, [bytes.fromhex(x) for x in m["proof"]],
                                      bytes.fromhex(roots.pop())) else "INVALID"
    return {"manifest": manifest, "content": content, "signature": signature, "key_trust": key_trust,
            "merkle_inclusion": merkle}


def flip_hex(h: str) -> str:
    return ("0" if h[0] != "0" else "1") + h[1:]


class BB17(Scenario):
    ID = "BB-17"
    TARGET_MODULE = "veritrace_d02.targets.bb17"
    FAULTS = [
        FaultDef("ContentNotChecked", "content-not-checked", "Content digest never compared."),
        FaultDef("ManifestRawBytes", "manifest-raw-bytes", "Manifest digest over raw bytes instead of JCS form."),
        FaultDef("TrustsPackageKey", "trusts-package-key", "Package-embedded key establishes its own trust."),
        FaultDef("RootFromProofAccepted", "no-trusted-root-accepted", "Missing trusted checkpoint treated as VALID."),
        FaultDef("FirstCheckpointWins", "conflicting-references-first-wins", "Conflicting trusted references resolved silently."),
        FaultDef("AnyFormat", "unsupported-format-processed", "Unsupported package format verified anyway."),
        FaultDef("NoContentBound", "resource-bound-not-enforced", "Oversize content processed past the declared bound."),
        FaultDef("ReportDisagrees", "report-inconsistent", "Generated report disagrees with computed checks."),
        FaultDef("IndexUnchecked", "leaf-index-unchecked", "Inclusion accepted at any index that reproduces the root."),
    ]
    HISTORICAL = [{"source": "Package A @ 25e2f4cb1f4e", "finding": "PKG-0016 (browser UNRESOLVED/BOUND_EXCEEDED vs Package C "
                   "FAILED_INVALID) and PKG-0013 (different trusted-reference inputs) preserved; recorded here as diagnostics",
                   "rerunHere": False}]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE verification-toolkit contract (format veritrace-pkg/fixture-1). Not the P24 package "
                           "format; signature envelope follows Package C engine F prototype (PD-04/OD-ED-1).",
        "operations": {"verify_package": {
            "in": ["package{formatVersion,contentB64,manifestJsonB64,manifestSha256,signature{algorithm,keyId,signatureB64},"
                   "merkle{leafIndex,treeSize,proof[]}}", "meta.trust{trustedKeys[],trustedCheckpoints[]} (out of band)"],
            "out": ["checks{manifest,content,signature,key_trust,merkle_inclusion}", "disposition", "report"]}},
        "bounds": {"maxContentBytes": MAX_CONTENT, "maxProofNodes": MAX_PROOF},
        "observable": "Each check reported separately; trust only from the out-of-band trust input; bounded inputs reported "
                      "INDETERMINATE; report consistent with checks.",
    }
    FORMAL_PREREQUISITES = [
        "Independent verifier build (M22, P24) with approved package format, report format and exit codes",
        "Approved resource-bound policy (PKG-0016 BOUND_EXCEEDED vs INVALID unresolved)",
        "Packages exported by the integrated product and trusted references obtained independently",
    ]

    SCOPE_LIMITS = ["Offline package verification only. The Registry receipt and blockchain anchoring checks in the canonical "
                    "BB-17 title are BLOCKED: no genuine Compellio/blockchain service or approved sandbox; no RPC contacted."]

    def generate(self, gen, ctx):
        cases = []

        def build(n=None, content=None, noncanonical=True):
            sk = ed.lab_key(gen.token())
            kid = gen.ident("key")
            data = content if content is not None else gen.blob(gen.randint(16, 4096))
            man = {"evidenceId": gen.ident("evd"), "contentSha256": dg.sha256_hex(data), "tenant": gen.tenant(),
                   "createdAt": gen.timestamp(), "note": gen.unicode_text(6)}
            if noncanonical:
                items = gen.shuffle(list(man.items()))
                raw = json.dumps(dict(items), indent=gen.choice([None, 1, 2]), ensure_ascii=gen.choice([True, False])).encode()
            else:
                raw = json.dumps(man, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
            hm = jcs.canonical_digest(man)
            n = n or gen.randint(2, 33)
            m = gen.randint(0, n - 1)
            leaves = [mk.leaf_hash(gen.blob(32)) for _ in range(n)]
            leaves[m] = mk.leaf_hash(bytes.fromhex(hm))
            pkg = {"formatVersion": FORMAT, "contentB64": b64(data), "manifestJsonB64": b64(raw), "manifestSha256": hm,
                   "signature": {"algorithm": "ed25519", "keyId": kid, "signatureB64": b64(sk.sign(ed.message(hm)))},
                   "merkle": {"leafIndex": m, "treeSize": n, "proof": [x.hex() for x in mk.path(m, leaves)]}}
            trust = {"trustedKeys": [{"keyId": kid, "pub": ed.pub_bytes(sk).hex(), "status": "ACTIVE"}],
                     "trustedCheckpoints": [{"treeSize": n, "rootHex": mk.mth(leaves).hex()}]}
            return pkg, trust, sk

        def add(cat, pkg, trust, *, result=None, scored=True):
            ref = {"category": cat}
            if result:
                ref["result"] = result
            else:
                ref["checks"] = oracle_checks(pkg, trust)
                ref["disposition"] = expected_disposition(ref["checks"])
            ref["engineComparable"] = scored and result is None and len(pkg["merkle"]["proof"]) <= MAX_PROOF and \
                len({c["rootHex"] for c in trust["trustedCheckpoints"]}) == 1
            cases.append(self.make_case(gen, [Step("request", "verify_package", {"package": pkg, "__meta__": {"trust": trust}})],
                                        ref, scored=scored))

        for _ in range(ctx.variants):
            pkg, trust, sk = build()
            add("valid-package-noncanonical-manifest", pkg, trust)
            p2, t2, _ = build(noncanonical=False)
            add("valid-package-canonical-manifest", p2, t2)
            data = bytearray(unb64(pkg["contentB64"]))
            data[gen.randint(0, len(data) - 1)] ^= 0x01
            add("invalid-content-digest", {**pkg, "contentB64": b64(bytes(data))}, trust)
            add("invalid-manifest-digest", {**pkg, "manifestSha256": flip_hex(pkg["manifestSha256"])}, trust)
            man = json.loads(unb64(pkg["manifestJsonB64"]))
            man["tenant"] = gen.tenant()
            add("manifest-field-modified", {**pkg, "manifestJsonB64": b64(json.dumps(man).encode())}, trust)
            sig = bytearray(unb64(pkg["signature"]["signatureB64"]))
            sig[gen.randint(0, 63)] ^= 0x80
            add("invalid-signature", {**pkg, "signature": {**pkg["signature"], "signatureB64": b64(bytes(sig))}}, trust)
            proof = list(pkg["merkle"]["proof"])
            j = gen.randint(0, len(proof) - 1)
            proof[j] = flip_hex(proof[j])
            add("incorrect-proof-node", {**pkg, "merkle": {**pkg["merkle"], "proof": proof}}, trust)
            mrk = pkg["merkle"]
            add("wrong-leaf-index", {**pkg, "merkle": {**mrk, "leafIndex": (mrk["leafIndex"] + 1) % mrk["treeSize"]}}, trust)
            add("missing-trusted-key", pkg, {**trust, "trustedKeys": []})
            add("missing-trusted-checkpoint", pkg, {**trust, "trustedCheckpoints": []})
            other = {"treeSize": mrk["treeSize"], "rootHex": gen.blob(32).hex()}
            add("conflicting-trusted-checkpoints", pkg, {**trust, "trustedCheckpoints": gen.shuffle(trust["trustedCheckpoints"] + [other])})
            add("revoked-key", pkg, {**trust, "trustedKeys": [{**trust["trustedKeys"][0], "status": "REVOKED"}]})
            add("package-embedded-key-not-trusted",
                {**pkg, "signature": {**pkg["signature"], "keyId": gen.ident("key"), "publicKeyHex": ed.pub_bytes(sk).hex()}}, trust)
            add("unsupported-format", {**pkg, "formatVersion": "veritrace-pkg/fixture-9"}, trust, result="UNSUPPORTED_VERSION")
        big, bt, _ = build(content=gen.blob(MAX_CONTENT + gen.randint(1, 4096)))
        add("resource-limited-content", big, bt)
        # Diagnostics (unscored): unresolved contracts preserved from Package A.
        d16, t16, _ = build(n=8)
        d16 = {**d16, "merkle": {**d16["merkle"], "proof": [gen.blob(32).hex() for _ in range(65)]}}
        add("diagnostic-PKG-0016-65-node-proof-size-8", d16, t16, scored=False)
        d13, t13, _ = build()
        alt = {**t13, "trustedCheckpoints": [{"treeSize": d13["merkle"]["treeSize"], "rootHex": gen.blob(32).hex()}]}
        ref = {"category": "diagnostic-PKG-0013-different-trusted-references",
               "checksA": oracle_checks(d13, t13), "checksB": oracle_checks(d13, alt), "engineComparable": False}
        cases.append(self.make_case(gen, [Step("request", "verify_package", {"package": d13, "__meta__": {"trust": t13}}),
                                          Step("request", "verify_package", {"package": d13, "__meta__": {"trust": alt}})],
                                    ref, scored=False))
        return cases

    def oracle_selfcheck(self):
        return jcs.selfcheck() + ed.selfcheck() + mk.selfcheck() + [
            {"name": "path-length-size-8", "ok": mk.expected_path_length(0, 8) == 3}]

    def check(self, case, ref, obs, extra):
        reasons = []
        cat = ref["category"]
        if cat.startswith("diagnostic-PKG-0016"):
            r = resp(obs, 0)
            return [f"target checks.merkle_inclusion={(r.get('checks') or {}).get('merkle_inclusion')} disposition="
                    f"{r.get('disposition')}; evaluator oracle merkle_inclusion={ref['checks']['merkle_inclusion']} "
                    f"(bound {MAX_PROOF}); RFC 9162 path length for size 8 is 3; bound-vs-invalid policy unresolved"]
        if cat.startswith("diagnostic-PKG-0013"):
            a, b = resp(obs, 0), resp(obs, 1)
            return [f"trust input A -> {a.get('disposition')}, trust input B -> {b.get('disposition')}; outcomes depend on "
                    f"trusted-reference input; cross-tool comparisons require equivalent trusted inputs"]
        r = resp(obs, 0)
        if "result" in ref:
            expect_eq(reasons, "result", r.get("result"), ref["result"])
            return reasons
        got = r.get("checks") or {}
        for k, v in ref["checks"].items():
            expect_eq(reasons, f"checks.{k}", got.get(k), v)
        expect_eq(reasons, "disposition", r.get("disposition"), ref["disposition"])
        rep = r.get("report") or {}
        expect_eq(reasons, "report.disposition", rep.get("disposition"), r.get("disposition"))
        expect_eq(reasons, "report.checks", {c.get("check"): c.get("outcome") for c in rep.get("checks") or []}, got)
        expect_eq(reasons, "report.manifestSha256", rep.get("manifestSha256"), case.steps[0].payload["package"]["manifestSha256"])
        return reasons

    def metamorphic(self, cases, correct_obs):
        # MR: canonical and non-canonical serialisations of a valid manifest both verify (JCS invariance).
        n, ok = 0, True
        for c in cases:
            if c.reference["category"].startswith("valid-package"):
                n += 1
                ok &= (correct_obs[c.case.token][0].get("response") or {}).get("disposition") == "VERIFIED"
        return [{"name": "manifest-serialisation-invariance", "ok": ok and n > 0, "n": n}]

    def reference_engine_targets(self, config):
        return [(package_c_spec(config), lambda c: c.reference.get("engineComparable") or
                 c.reference["category"].startswith("diagnostic-PKG-0016"))]

    def check_reference(self, case, ref, obs):
        got = ((obs[0].get("response") or {}).get("checks") or {}).get("merkle_inclusion")
        if ref["category"].startswith("diagnostic-PKG-0016"):
            return "DIAGNOSTIC", [f"Package C engine E merkle_inclusion={got} for a 65-node proof (D02 fixture bound -> "
                                  "INDETERMINATE); preserved disagreement class of PKG-0016"]
        exp = ref["checks"]["merkle_inclusion"]
        if exp == "MISSING":
            return "NOT_APPLICABLE", ["engine driver requires exactly one checkpoint"]
        return ("AGREE" if got == exp else "DISAGREE"), [f"engine E merkle_inclusion={got}, oracle={exp}"]

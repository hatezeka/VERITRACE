"""BB-17 fixture targets: package verification toolkit (content, manifest, signature, key trust,
Merkle inclusion, trusted references, bounds and report)."""
from __future__ import annotations

import hashlib
import json

from . import jcs_impl, merkle_impl
from .bb04 import PREFIX, _b, _ok
from .common import Base

FORMAT = "veritrace-pkg/fixture-1"
MAX_CONTENT = 256 * 1024
MAX_PROOF = 64


def disposition(checks):
    vals = set(checks.values())
    if "INVALID" in vals:
        return "FAILED_INVALID"
    if "UNTRUSTED" in vals:
        return "FAILED_UNTRUSTED"
    return "VERIFIED" if vals == {"VALID"} else "UNRESOLVED"


class Correct(Base):
    TARGET_ID = "bb17-correct"

    def manifest_digest(self, raw):
        return hashlib.sha256(jcs_impl.canonical_bytes(raw)).hexdigest()

    def check_manifest(self, pkg):
        raw = _b(pkg.get("manifestJsonB64"))
        try:
            d = self.manifest_digest(raw)
            man = jcs_impl.parse(raw)
        except (jcs_impl.CanonError, ValueError, UnicodeDecodeError):
            return "INVALID", None
        if not isinstance(man, dict):
            return "INVALID", None
        return ("VALID" if d == pkg.get("manifestSha256") else "INVALID"), man

    def check_content(self, pkg, man):
        data = _b(pkg.get("contentB64"))
        if data is None or man is None or not isinstance(man.get("contentSha256"), str):
            return "MISSING" if data is None else "INDETERMINATE"
        if len(data) > MAX_CONTENT:
            return "INDETERMINATE"
        return "VALID" if hashlib.sha256(data).hexdigest() == man["contentSha256"] else "INVALID"

    def trust_entry(self, sig, store):
        kid = sig.get("keyId")
        return store.get(kid) if kid else None

    def check_signature(self, pkg, store):
        sig = pkg.get("signature") or {}
        entry = self.trust_entry(sig, store)
        raw = _b(sig.get("signatureB64"))
        if entry is None:
            trust = "MISSING" if not sig.get("keyId") else "UNTRUSTED"
        else:
            trust = "VALID" if entry.get("status") == "ACTIVE" else "UNTRUSTED"
        if entry is None or raw is None:
            s = "MISSING"
        elif sig.get("algorithm") != "ed25519":
            s = "INDETERMINATE"
        else:
            s = "VALID" if len(raw) == 64 and _ok(bytes.fromhex(entry["pub"]), PREFIX + bytes.fromhex(pkg["manifestSha256"]), raw) \
                else "INVALID"
        return s, trust

    def select_root(self, cps):
        roots = {c["rootHex"] for c in cps}
        if not roots:
            return "MISSING", None
        if len(roots) > 1:
            return "INDETERMINATE", None
        return None, bytes.fromhex(roots.pop())

    def check_merkle(self, pkg, checkpoints):
        mk = pkg.get("merkle") or {}
        if not mk:
            return "MISSING"
        size, idx, proof = mk.get("treeSize"), mk.get("leafIndex"), mk.get("proof") or []
        if len(proof) > MAX_PROOF:
            return "INDETERMINATE"
        outcome, root = self.select_root([c for c in checkpoints if c.get("treeSize") == size])
        if outcome:
            return outcome
        leaf = merkle_impl.leaf_hash(bytes.fromhex(pkg["manifestSha256"]))
        got = merkle_impl.root_from_inclusion(idx, size, leaf, [bytes.fromhex(x) for x in proof])
        return "VALID" if got is not None and got == root else "INVALID"

    def report(self, pkg, checks, disp):
        return {"formatVersion": "d02-verification-report/fixture-1", "manifestSha256": pkg.get("manifestSha256"),
                "checks": [{"check": k, "outcome": v} for k, v in sorted(checks.items())], "disposition": disp}

    def format_ok(self, pkg):
        return pkg.get("formatVersion") == FORMAT

    def op_verify_package(self, p, m):
        pkg, trust = p.get("package") or {}, (m or {}).get("trust") or {}
        if not self.format_ok(pkg):
            return {"result": "UNSUPPORTED_VERSION"}
        store = {k["keyId"]: k for k in trust.get("trustedKeys") or []}
        manifest, man = self.check_manifest(pkg)
        sig, key_trust = self.check_signature(pkg, store)
        checks = {"manifest": manifest, "content": self.check_content(pkg, man), "signature": sig, "key_trust": key_trust,
                  "merkle_inclusion": self.check_merkle(pkg, trust.get("trustedCheckpoints") or [])}
        disp = disposition(checks)
        return {"result": "OK", "checks": checks, "disposition": disp, "report": self.report(pkg, checks, disp)}


class ContentNotChecked(Correct):
    def check_content(self, pkg, man):
        return "VALID"


class ManifestRawBytes(Correct):
    """Manifest digest over raw bytes instead of the canonical form."""

    def manifest_digest(self, raw):
        json.loads(raw)
        return hashlib.sha256(raw).hexdigest()


class TrustsPackageKey(Correct):
    """Falls back to the key embedded in the package and trusts it."""

    def check_signature(self, pkg, store):
        sig = pkg.get("signature") or {}
        if self.trust_entry(sig, store) is None and sig.get("publicKeyHex"):
            store = {**store, sig.get("keyId") or "pkg": {"pub": sig["publicKeyHex"], "status": "ACTIVE"}}
            pkg = {**pkg, "signature": {**sig, "keyId": sig.get("keyId") or "pkg"}}
        return super().check_signature(pkg, store)


class RootFromProofAccepted(Correct):
    """No trusted checkpoint: accepts the root recomputed from the proof itself."""

    def select_root(self, cps):
        outcome, root = super().select_root(cps)
        return (None, None) if outcome == "MISSING" else (outcome, root)

    def check_merkle(self, pkg, checkpoints):
        mk = pkg.get("merkle") or {}
        if mk and not [c for c in checkpoints if c.get("treeSize") == mk.get("treeSize")]:
            return "VALID"
        return super().check_merkle(pkg, checkpoints)


class FirstCheckpointWins(Correct):
    def select_root(self, cps):
        return (None, bytes.fromhex(cps[0]["rootHex"])) if cps else ("MISSING", None)


class AnyFormat(Correct):
    def format_ok(self, pkg):
        return True


class NoContentBound(Correct):
    """Resource bound not enforced: oversize content is verified anyway."""

    def check_content(self, pkg, man):
        data = _b(pkg.get("contentB64"))
        if data is not None and man is not None and len(data) > MAX_CONTENT:
            return "VALID" if hashlib.sha256(data).hexdigest() == man.get("contentSha256") else "INVALID"
        return super().check_content(pkg, man)


class ReportDisagrees(Correct):
    """Generated report states VERIFIED regardless of the checks."""

    def report(self, pkg, checks, disp):
        return super().report(pkg, checks, "VERIFIED")


class IndexUnchecked(Correct):
    """Verifies the proof against the root but ignores the stated leaf index."""

    def check_merkle(self, pkg, checkpoints):
        mk = pkg.get("merkle") or {}
        r = super().check_merkle(pkg, checkpoints)
        if r == "INVALID" and mk:
            size = mk.get("treeSize")
            outcome, root = self.select_root([c for c in checkpoints if c.get("treeSize") == size])
            leaf = merkle_impl.leaf_hash(bytes.fromhex(pkg["manifestSha256"]))
            proof = [bytes.fromhex(x) for x in mk.get("proof") or []]
            for i in range(size or 0):
                if merkle_impl.root_from_inclusion(i, size, leaf, proof) == root:
                    return "VALID"
        return r

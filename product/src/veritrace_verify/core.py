"""Deterministic verification of a VERITRACE laboratory package.

Independence: this module imports only the standard library, ``cryptography`` and the
Package C reference engines (``veritrace_math``). It does not import ``veritrace`` (the
producer), does not trust any status recorded by the producer, and reads the chain
through its own JSON-RPC client using the network named in the verifier's trust file.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import http.client
import io
import json
import re
import ssl
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from veritrace_math import hashchain, jcs, merkle, raw, signature
from veritrace_math.outcomes import Outcome

from . import __version__, keccak

PACKAGE_V0 = "veritrace-lab.verification-package/v0"
PACKAGE_V1 = "veritrace-lab.verification-package/v1"
SUPPORTED_SCHEMAS = (PACKAGE_V0, PACKAGE_V1)
TRUST_SCHEMAS = ("veritrace.verifier-trust/v0", "veritrace.verifier-trust/v1")
MAX_PACKAGE_BYTES = 1 << 30
MAX_ENTRIES = 256
MAX_TOTAL_UNCOMPRESSED = 2 << 30
_SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$")
DOMAIN_CHECKPOINT = b"VERITRACE-LAB/CHECKPOINT/v0"
DOMAIN_PACKAGE = b"VERITRACE-LAB/PACKAGE/v0"
SEL_TOTAL = keccak.selector("totalVersions()")
SEL_CHECKSUM = keccak.selector("getChecksum(uint256)")
PROFILES = ("anchored", "simulated-anchor", "legacy-v0", "local-integrity")
NETWORK_KINDS = ("GENUINE", "TEST_DOUBLE")


@dataclass
class Check:
    id: str
    outcome: str
    reason: str
    required: bool = True
    detail: str = ""
    observed: dict = field(default_factory=dict)


class Report:
    def __init__(self, profile: str):
        self.profile = profile
        self.checks: list[Check] = []
        self.network: list[dict] = []
        self.simulated_anchor = False  # PUB-01: an anchoring check relied on a TEST DOUBLE network
        self.legacy_scope = profile == "legacy-v0"  # MEC04: MEC03 v0 scope, no receipt/event/genesis binding
        self.package_schema = None

    def add(self, id: str, outcome: str, reason: str, /, detail: str = "", *, required: bool = True, **observed):
        self.checks.append(Check(id, outcome, reason, required, detail, observed))
        return outcome

    def get(self, id: str) -> Check | None:
        return next((c for c in self.checks if c.id == id), None)

    def disposition(self) -> tuple[str, int]:
        req = [c for c in self.checks if c.required]
        if any(c.outcome in ("INVALID", "UNTRUSTED") for c in req):
            return "FAILED", 1
        if not req or any(c.outcome in ("MISSING", "UNAVAILABLE", "INDETERMINATE") for c in req):
            return "INCONCLUSIVE", 2
        if self.legacy_scope:
            return "VERIFIED_LEGACY_SCOPE", 5
        if self.simulated_anchor:
            return "VERIFIED_SIMULATED", 4
        return "VERIFIED", 0


class TrustError(ValueError):
    pass


def _hex_bytes(value: object, size: int) -> bytes | None:
    if not isinstance(value, str) or len(value) != size * 2 or not re.fullmatch(r"[0-9A-Fa-f]+", value):
        return None
    return bytes.fromhex(value)


def load_trust(path: Path) -> tuple[dict, str]:
    data = Path(path).read_bytes()
    try:
        trust = json.loads(data)
    except ValueError as e:
        raise TrustError("trust file is not JSON") from e
    if not isinstance(trust, dict) or trust.get("schema") not in TRUST_SCHEMAS:
        raise TrustError("unsupported trust schema")
    keys, networks = trust.get("signing_keys", []), trust.get("networks", [])
    if not isinstance(keys, list) or not isinstance(networks, list):
        raise TrustError("signing keys and networks must be lists")
    for k in keys:
        if not isinstance(k, dict) or k.get("algorithm") != "Ed25519" or \
                _hex_bytes(k.get("public_key_hex"), signature.PUBLIC_KEY_SIZE) is None:
            raise TrustError("malformed trusted key")
        scope = k.get("tenant_scope")
        if scope is not None and (not isinstance(scope, list) or not scope or
                                  not all(isinstance(x, str) and x for x in scope)):
            raise TrustError("tenant_scope must be a non-empty list of tenant identifiers")
        if k.get("key_state") is not None and k["key_state"] not in KEY_STATES:
            raise TrustError("key_state must be ACTIVE, RETIRED or REVOKED")
        for f in VALIDITY_FIELDS:
            if k.get(f) is not None and not isinstance(k[f], (str, int)):
                raise TrustError(f"{f} must be a string or an integer")
    for n in networks:
        if not isinstance(n, dict) or (n.get("kind") is not None and n["kind"] not in NETWORK_KINDS):
            raise TrustError("network kind must be GENUINE or TEST_DOUBLE")
    return trust, hashlib.sha256(data).hexdigest()


# ----------------------------------------------------------------------------- package reading
def read_package(path: Path, rep: Report) -> dict[str, bytes] | None:
    size = Path(path).stat().st_size
    if size > MAX_PACKAGE_BYTES:
        rep.add("package_structure", "INVALID", "BOUND_EXCEEDED", "package exceeds size bound")
        return None
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        rep.add("package_structure", "INVALID", "MALFORMED_INPUT", "not a ZIP archive")
        return None
    with zf:
        infos = zf.infolist()
        names = [i.filename for i in infos]
        problems = []
        if len(infos) > MAX_ENTRIES:
            problems.append("too many entries")
        if len(set(names)) != len(names):
            problems.append("duplicate entry names")
        for n in names:
            if not _SAFE_NAME.match(n) or ".." in n.split("/"):
                problems.append(f"unsafe entry name {n!r}")
        if sum(i.file_size for i in infos) > MAX_TOTAL_UNCOMPRESSED:
            problems.append("uncompressed size bound exceeded")
        if any(i.flag_bits & 0x1 for i in infos):
            problems.append("encrypted entries are not supported")
        if problems:
            rep.add("package_structure", "INVALID", "MALFORMED_INPUT", "; ".join(problems[:5]))
            return None
        files = {}
        for i in infos:
            with zf.open(i) as fh:
                data = fh.read(i.file_size + 1)
            if len(data) != i.file_size:
                rep.add("package_structure", "INVALID", "MALFORMED_INPUT", f"size mismatch for {i.filename}")
                return None
            files[i.filename] = data
    rep.add("package_structure", "VALID", "MATCH", "safe paths, no duplicates, within bounds", entries=len(files))
    return files


def _strict_canonical(b: bytes) -> tuple[Any, bool]:
    value = jcs.parse_strict(b)
    return value, jcs.canonicalize_value(value) == b


KEY_STATES = ("ACTIVE", "RETIRED", "REVOKED")
VALIDITY_FIELDS = ("valid_from", "valid_until", "revoked_at")


def _trusted_key(trust: dict, key_id: str, purpose: str, tenant_id, profile: str) -> tuple[bytes | None, str | None]:
    """Resolve a trusted key for one purpose, one tenant and one lifecycle state (fail closed).

    Returns (public key, problem); problem is None only when the key may be relied on. Problems:
    UNTRUSTED_KEY (not listed), KEY_PURPOSE_MISMATCH (listed for another purpose only),
    CONFLICTING_KEY_METADATA (several entries for this key and purpose disagree),
    KEY_SCOPE_NOT_DECLARED / KEY_OUT_OF_SCOPE (tenant scope, MEC04.PUBLICATION),
    KEY_STATE_NOT_DECLARED / KEY_NOT_ACTIVE (lifecycle state, MEC04.01), and
    TRUSTED_TIME_UNAVAILABLE when an entry is bounded in time (valid_from, valid_until, revoked_at). The
    verifier has no independently trusted signing time, and a package-supplied timestamp is never trusted,
    so a time-bounded key is INDETERMINATE, not VALID. Only the documented legacy-v0 profile with a v0 trust
    file accepts an unscoped, stateless key. No production key lifecycle policy is implied (PD-04 open).
    """
    listed = [k for k in trust.get("signing_keys", []) if k["key_id"] == key_id]
    if not listed:
        return None, "UNTRUSTED_KEY"
    found = [k for k in listed if k["purpose"] == purpose]
    if not found:
        return None, "KEY_PURPOSE_MISMATCH"
    fingerprint = {(k["public_key_hex"].lower(), tuple(k.get("tenant_scope") or ()), k.get("key_state"),
                    tuple(k.get(f) for f in VALIDITY_FIELDS)) for k in found}
    if len(fingerprint) > 1:
        return None, "CONFLICTING_KEY_METADATA"
    k = found[0]
    pub = bytes.fromhex(k["public_key_hex"])
    legacy = trust.get("schema") == "veritrace.verifier-trust/v0" and profile == "legacy-v0"
    scope = k.get("tenant_scope")
    if scope is None and not legacy:
        return pub, "KEY_SCOPE_NOT_DECLARED"
    if scope is not None and (not isinstance(tenant_id, str) or tenant_id not in scope):
        return pub, "KEY_OUT_OF_SCOPE"
    state = k.get("key_state")
    if state is None and not legacy:
        return pub, "KEY_STATE_NOT_DECLARED"
    if state is not None and state != "ACTIVE":
        return pub, "KEY_NOT_ACTIVE"
    if any(k.get(f) is not None for f in VALIDITY_FIELDS):
        return pub, "TRUSTED_TIME_UNAVAILABLE"
    return pub, None


_SCOPE_OUTCOME = {"UNTRUSTED_KEY": "UNTRUSTED", "KEY_PURPOSE_MISMATCH": "UNTRUSTED", "KEY_OUT_OF_SCOPE": "UNTRUSTED",
                  "KEY_NOT_ACTIVE": "UNTRUSTED", "KEY_SCOPE_NOT_DECLARED": "INDETERMINATE",
                  "KEY_STATE_NOT_DECLARED": "INDETERMINATE", "CONFLICTING_KEY_METADATA": "INDETERMINATE",
                  "TRUSTED_TIME_UNAVAILABLE": "INDETERMINATE"}
_SCOPE_DETAIL = {
    "UNTRUSTED_KEY": "key not in the verifier's independent trust configuration",
    "KEY_PURPOSE_MISMATCH": "key is trusted only for a different signing purpose",
    "KEY_OUT_OF_SCOPE": "trusted key is not scoped to this package's tenant (cross-tenant use refused)",
    "KEY_SCOPE_NOT_DECLARED": "trust entry declares no tenant scope; it cannot authorize any tenant",
    "KEY_STATE_NOT_DECLARED": "trust entry declares no key state; its lifecycle is unknown",
    "KEY_NOT_ACTIVE": "key is retired or revoked; no trusted time proves the signature preceded that state",
    "CONFLICTING_KEY_METADATA": "several trust entries for this key and purpose disagree",
    "TRUSTED_TIME_UNAVAILABLE": "key is time-bounded but no independently trusted signing time is available "
                                "(package timestamps are not trusted; PD-04 open)"}


def _verify_domain(pub: bytes, domain: bytes, payload: bytes, sig_hex: object) -> bool:
    sig = _hex_bytes(sig_hex, signature.SIGNATURE_SIZE)
    if sig is None:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, domain + b"\x00" + hashlib.sha256(payload).digest())
        return True
    except (InvalidSignature, ValueError):
        return False


# ----------------------------------------------------------------------------- chain access
class RpcError(RuntimeError):
    pass


def rpc_call(url: str, method: str, params: list, timeout: float = 10.0, seen: dict | None = None):
    u = urlsplit(url)
    if u.scheme == "https":  # e.g. a public testnet node; certificate and host name are verified
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout,
                                           context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    try:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        conn.request("POST", u.path or "/", body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        data = resp.read(4 << 20)
        if seen is not None and resp.getheader("X-Test-Double"):
            seen["test_double"] = True
        if resp.status != 200:
            raise RpcError(f"HTTP {resp.status}")
        doc = json.loads(data)
    except (OSError, ValueError, http.client.HTTPException) as e:
        raise RpcError(f"{type(e).__name__}: {e}") from e
    finally:
        conn.close()
    if "error" in doc:
        raise RpcError(str(doc["error"])[:200])
    return doc.get("result")


def read_chain(net: dict, address: str) -> dict:
    url, seen = net["rpc_url"], {"test_double": False}

    def call(method, params):
        return rpc_call(url, method, params, seen=seen)
    chain_id = int(call("eth_chainId", []), 16)
    block = int(call("eth_blockNumber", []), 16)
    blk = call("eth_getBlockByNumber", [hex(block), False])
    code = bytes.fromhex(call("eth_getCode", [address, hex(block)])[2:])
    out = {"chain_id": chain_id, "block": block, "block_hash": blk["hash"],
           "code_sha256": hashlib.sha256(code).hexdigest(), "code_size": len(code), "checksums": None}
    if code:
        total = int(call("eth_call", [{"to": address, "data": "0x" + SEL_TOTAL}, hex(block)]), 16)
        if total <= 4096:
            out["checksums"] = [call("eth_call", [{"to": address, "data": "0x" + SEL_CHECKSUM + f"{i:064x}"},
                                                  hex(block)])[2:].lower() for i in range(total)]
    out["test_double_observed"] = seen["test_double"]
    return out


def _http_get(base_url: str, path: str, timeout: float = 10.0) -> tuple[int, bytes]:
    """Legacy (v0) raw-route read: explicit text/plain; any other representation is reported as status 415."""
    u = urlsplit(base_url)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Accept": "text/plain"})
        r = conn.getresponse()
        body = r.read(8 << 20)
        media = (r.getheader("Content-Type") or "").split(";")[0].strip().lower()
        if r.status == 200 and media != "text/plain":
            return 415, body
        return r.status, body
    finally:
        conn.close()


# ----------------------------------------------------------------------------- verification
def verify_package(path: Path, trust: dict, *, profile: str = "anchored", offline: bool = False) -> Report:
    rep = Report(profile)
    files = read_package(path, rep)
    if files is None:
        return rep
    # 1. inventory and its signature
    inv_bytes = files.get("veritrace-package.json")
    sig_doc = files.get("veritrace-package.sig.json")
    if inv_bytes is None or sig_doc is None:
        rep.add("inventory", "MISSING", "MISSING_EVIDENCE", "inventory or inventory signature absent")
        return rep
    try:
        inv, canonical = _strict_canonical(inv_bytes)
        sig = json.loads(sig_doc)
    except (jcs.JCSError, ValueError) as e:
        rep.add("inventory", "INVALID", "MALFORMED_INPUT", str(e)[:200])
        return rep
    rep.package_schema = inv.get("schema")
    if inv.get("schema") not in SUPPORTED_SCHEMAS:
        rep.add("inventory", "INDETERMINATE", "UNSUPPORTED_REPRESENTATION", f"schema {inv.get('schema')!r}")
        return rep
    rep.add("inventory", "VALID" if canonical else "INVALID", "MATCH" if canonical else "MALFORMED_INPUT",
            "inventory is canonical RFC 8785 JSON" if canonical else "inventory bytes are not canonical")
    subject_tenant = (inv.get("subject") or {}).get("tenant_id")
    pub, problem = _trusted_key(trust, sig.get("key_id", ""), "PACKAGE", subject_tenant, profile)
    if problem:
        rep.add("inventory_signature", _SCOPE_OUTCOME[problem], problem, "package key: " + _SCOPE_DETAIL[problem],
                key_id=sig.get("key_id"), tenant_id=subject_tenant)
    else:
        ok = _verify_domain(pub, DOMAIN_PACKAGE, inv_bytes, sig.get("signature_hex", ""))
        rep.add("inventory_signature", "VALID" if ok else "INVALID", "MATCH" if ok else "INVALID_SIGNATURE",
                "Ed25519 over VERITRACE-LAB/PACKAGE/v0", key_id=sig.get("key_id"))
    # 2. component inventory
    listed = {c["path"]: c for c in inv.get("components", [])}
    problems, missing = [], []
    for p, c in listed.items():
        if p not in files:
            missing.append(p)
        elif hashlib.sha256(files[p]).hexdigest() != c["sha256"] or len(files[p]) != c["size"]:
            problems.append(f"digest/size mismatch: {p}")
    extra = set(files) - set(listed) - {"veritrace-package.json", "veritrace-package.sig.json"}
    if extra:
        problems.append(f"unlisted entries: {sorted(extra)[:3]}")
    if problems:
        rep.add("component_inventory", "INVALID", "CONTENT_MISMATCH", "; ".join(problems[:5]))
    elif missing:
        rep.add("component_inventory", "MISSING", "MISSING_EVIDENCE", f"missing: {missing[:5]}")
    else:
        rep.add("component_inventory", "VALID", "MATCH", f"{len(listed)} components match inventory digests")
    # 3. manifest, raw evidence, signature, signer trust
    man_bytes, original = files.get("manifest/manifest.json"), files.get("evidence/original.bin")
    if man_bytes is None:
        rep.add("manifest_integrity", "MISSING", "MISSING_EVIDENCE", "manifest absent")
        return rep
    try:
        manifest, canonical = _strict_canonical(man_bytes)
    except jcs.JCSError as e:
        rep.add("manifest_integrity", "INVALID", "MALFORMED_INPUT", str(e)[:200])
        return rep
    # CR-07 option (a), BB-03 objective: H_M = SHA-256(JCS(M)) over the re-canonicalized value, so an equivalent
    # rendering (member order, whitespace, escapes) of the same strictly parsed value verifies. Strict parsing still
    # rejects duplicate members, non-finite numbers, lone surrogates and invalid UTF-8 before this point; any change
    # of value (including Unicode normalization) changes JCS(M) and fails the signature and commitment checks.
    h_m = hashlib.sha256(jcs.canonicalize_value(manifest)).digest()
    subject_ok = manifest.get("evidence_id") == inv.get("subject", {}).get("evidence_id") and \
        manifest.get("tenant_id") == subject_tenant
    if not isinstance(manifest, dict) or manifest.get("schema") != "veritrace.evidence-manifest/v1" or not subject_ok:
        rep.add("manifest_integrity", "INVALID", "MALFORMED_INPUT",
                "manifest unsupported or bound to a different evidence identifier")
        if not isinstance(manifest, dict):
            return rep
    else:
        rep.add("manifest_integrity", "VALID", "MATCH",
                "H_M = SHA-256(JCS(M))" + ("" if canonical else "; presented bytes were a non-canonical but "
                                           "equivalent rendering and were re-canonicalized"),
                manifest_sha256=h_m.hex(), presented_canonical=canonical)
    orig = manifest.get("original", {})
    if original is None:
        rep.add("raw_evidence_integrity", "MISSING", "MISSING_EVIDENCE", "original bytes not in package")
    else:
        r = raw.verify_bytes(original, orig.get("sha256"), expected_size=orig.get("size"))
        rep.add("raw_evidence_integrity", r.outcome.value, r.reason.value, r.detail, sha256=r.observed.get("sha256"))
    try:
        msig = jcs.parse_strict(files.get("manifest/manifest.sig.json", b"{}"))
        if not isinstance(msig, dict):
            raise ValueError("signature envelope must be an object")
    except (jcs.JCSError, ValueError):
        rep.add("manifest_signature", "INVALID", "MALFORMED_INPUT", "signature envelope is malformed")
        msig = {}
    key_id = msig.get("key_id", "")
    mpub, mproblem = _trusted_key(trust, key_id, "MANIFEST", manifest.get("tenant_id"), profile)
    if rep.get("manifest_signature") is None:
        sig = _hex_bytes(msig.get("signature_hex"), signature.SIGNATURE_SIZE)
        if "signature_hex" in msig and sig is None:
            rep.add("manifest_signature", "INVALID", "MALFORMED_INPUT", "expected 64 hexadecimal signature bytes")
        else:
            check_key = mpub
            if sig is not None and check_key is None:
                try:
                    hints = json.loads(files.get("keys/public-key-hints.json", b"{}")).get("keys", [])
                    hint = next((k for k in hints if isinstance(k, dict) and k.get("key_id") == key_id), {})
                    check_key = _hex_bytes(hint.get("public_key_hex"), signature.PUBLIC_KEY_SIZE)
                except (AttributeError, TypeError, ValueError):
                    pass
            if sig is None or check_key is None:
                rep.add("manifest_signature", "MISSING", "MISSING_REFERENCE", "signature or key material absent")
            else:
                r = signature.verify_manifest_signature(check_key, h_m, sig)
                rep.add("manifest_signature", r.outcome.value, r.reason.value, r.detail, key_id=key_id,
                        key_source="trust configuration" if mpub else "package hint (untrusted)")
    if mproblem:
        rep.add("manifest_signer_trust", _SCOPE_OUTCOME[mproblem], mproblem, "signing key: " + _SCOPE_DETAIL[mproblem],
                key_id=msig.get("key_id"), tenant_id=manifest.get("tenant_id"))
    else:
        rep.add("manifest_signer_trust", "VALID", "MATCH",
                "key listed in independent trust configuration (laboratory policy; PD-04 unresolved)",
                key_id=msig.get("key_id"), policy=next(k.get("policy") for k in trust["signing_keys"]
                                                      if k["key_id"] == msig.get("key_id")))
    # 4. hash-chain link and signed checkpoint
    ck_bytes = files.get("chain/checkpoint.json")
    if ck_bytes is None:
        rep.add("chain_checkpoint", "MISSING", "MISSING_EVIDENCE", "checkpoint absent")
    else:
        try:
            ck, ck_canon = _strict_canonical(ck_bytes)
            ck_sig = json.loads(files.get("chain/checkpoint.sig.json", b"{}"))
            link_ok = (ck_canon and ck.get("manifest_sha256") == h_m.hex() and
                       hashchain.link(bytes.fromhex(ck["prev_head"]), h_m).hex() == ck.get("head") and
                       ck.get("tenant_id") == manifest.get("tenant_id"))
            rep.add("chain_link", "VALID" if link_ok else "INVALID", "MATCH" if link_ok else "INVALID_PROOF",
                    "C_i = SHA-256(C_{i-1} || H_M) and checkpoint binds this manifest",
                    position=ck.get("position"), head=ck.get("head"))
            cpub, cproblem = _trusted_key(trust, ck_sig.get("key_id", ""), "CHECKPOINT", ck.get("tenant_id"), profile)
            if cproblem:
                rep.add("chain_checkpoint_signature", _SCOPE_OUTCOME[cproblem], cproblem,
                        "checkpoint key: " + _SCOPE_DETAIL[cproblem])
            else:
                ok = _verify_domain(cpub, DOMAIN_CHECKPOINT, ck_bytes, ck_sig.get("signature_hex", ""))
                rep.add("chain_checkpoint_signature", "VALID" if ok else "INVALID",
                        "MATCH" if ok else "INVALID_SIGNATURE", "Ed25519 over VERITRACE-LAB/CHECKPOINT/v0")
        except (jcs.JCSError, ValueError, KeyError) as e:
            rep.add("chain_link", "INVALID", "MALFORMED_INPUT", str(e)[:200])
        rep.add("chain_predecessor_history", "NOT_APPLICABLE", "MATCH", required=False,
                detail="package discloses one chain entry; predecessor history is withheld by scope")
    # 5. Merkle inclusion
    incl = None
    if "merkle/inclusion.json" in files:
        try:
            incl = json.loads(files["merkle/inclusion.json"])
            r = merkle.verify_manifest_inclusion(manifest_digest=h_m, leaf_index=incl["leaf_index"],
                                                 tree_size=incl["tree_size"], proof=incl["proof"], root=incl["root"])
            rep.add("merkle_inclusion", r.outcome.value, r.reason.value, r.detail,
                    root=incl["root"], tree_size=incl["tree_size"], leaf_index=incl["leaf_index"])
        except (ValueError, KeyError, TypeError) as e:
            rep.add("merkle_inclusion", "INVALID", "MALFORMED_INPUT", str(e)[:200])
    # 6. external commitments
    if profile in ("anchored", "simulated-anchor"):
        if inv.get("schema") == PACKAGE_V0:
            rep.add("package_format", "INDETERMINATE", "LEGACY_PACKAGE_MISSING_MANDATORY_EVIDENCE",
                    "v0 packages carry no receipt, event or genesis references; they cannot satisfy the MEC04 anchored "
                    "profile (use --profile legacy-v0 for their documented MEC03 scope)")
            return rep
        from .mec04 import verify_commitments_v1
        verify_commitments_v1(files, inv, trust, manifest, h_m, incl, rep, profile=profile, offline=offline)
        return rep
    _verify_commitments(files, inv, trust, manifest, h_m, incl, rep, profile=profile, offline=offline)
    return rep


def _verify_commitments(files, inv, trust, manifest, h_m, incl, rep: Report, *, profile: str, offline: bool):
    if profile == "local-integrity":
        rep.add("external_commitment", "NOT_APPLICABLE", "MATCH", required=False,
                detail="profile local-integrity: external commitment not evaluated")
        return
    anchored_by = []
    commitments = inv.get("commitments", [])
    for n, c in enumerate(commitments, start=1):
        base, stype, cid = c["path"], c["subject_type"], f"commitment_{n}_{c['subject_type'].lower()}"
        payload = files.get(f"{base}/submitted-payload.json")
        try:
            binding = json.loads(files.get(f"{base}/binding.json", b"{}"))
        except ValueError:
            binding = {}
        if payload is None or not binding.get("tar_id"):
            rep.add(f"{cid}_payload_binding", "MISSING", "MISSING_EVIDENCE", "payload or binding absent")
            continue
        # Payload admission and binding to the internal subject (domains kept separate).
        try:
            pv, canon = _strict_canonical(payload)
            if not isinstance(pv, dict) or payload != payload.strip(b" \t\r\n") or not canon:
                raise ValueError("payload is not an admitted canonical object")
            if stype == "EVIDENCE_MANIFEST":
                bound = pv.get("manifest_sha256") == h_m.hex() and pv.get("size") == manifest["original"]["size"]
            else:
                bound = incl is not None and pv.get("root") == incl["root"] and pv.get("leaf_count") == incl["tree_size"]
            rep.add(f"{cid}_payload_binding", "VALID" if bound else "INVALID", "MATCH" if bound else "CONTENT_MISMATCH",
                    "submitted Registry payload binds the internal subject digest", profile=pv.get("profile"))
        except (jcs.JCSError, ValueError) as e:
            rep.add(f"{cid}_payload_binding", "INVALID", "MALFORMED_INPUT", str(e)[:200])
            continue
        commitment = hashlib.sha256(payload).hexdigest()
        resp = files.get(f"{base}/registry-response.json")
        if resp is None:
            rep.add(f"{cid}_registry_reported_checksum", "MISSING", "MISSING_EVIDENCE", "Registry response not retained")
        else:
            try:
                env = {k.lower(): v for k, v in json.loads(resp).items()}
                reported = str(env.get("checksum", "")).lower().removeprefix("0x")
                same_id = env.get("id") == binding["tar_id"] and int(env.get("version")) == binding["registry_version"]
                ok = reported == commitment and same_id
                rep.add(f"{cid}_registry_reported_checksum", "VALID" if ok else "INVALID",
                        "MATCH" if ok else "CONTENT_MISMATCH",
                        "Registry-reported checksum equals SHA-256 of the exact submitted bytes (REGISTRY_MISMATCH "
                        "otherwise)", reported=reported, expected=commitment)
            except (ValueError, TypeError, AttributeError) as e:
                rep.add(f"{cid}_registry_reported_checksum", "INVALID", "MALFORMED_INPUT", str(e)[:200])
        # Independent on-chain verification.
        try:
            parts = binding["tar_id"].split(":")
            tar_chain, address = int(parts[2].removeprefix("eip155.")), parts[3].lower()
        except (IndexError, ValueError):
            rep.add(f"{cid}_on_chain", "INVALID", "INVALID_REFERENCE", "malformed TAR identifier")
            continue
        net = next((x for x in trust.get("networks", []) if x.get("chain_id") == tar_chain), None)
        if net is None:
            rep.add(f"{cid}_on_chain", "UNTRUSTED", "UNTRUSTED_NETWORK",
                    f"chain {tar_chain} is not a trusted network in the verifier configuration")
            continue
        if offline:
            rep.add(f"{cid}_on_chain", "UNAVAILABLE", "OFFLINE", "offline mode: chain not read")
            continue
        try:
            obs = read_chain(net, address)
        except RpcError as e:
            rep.add(f"{cid}_on_chain", "UNAVAILABLE", "BLOCKCHAIN_UNAVAILABLE",
                    "RPC unavailable; an outage does not establish tampering", error=str(e)[:200])
            continue
        declared = net.get("kind")
        observed_double = obs["test_double_observed"]
        effective = "TEST_DOUBLE" if (observed_double or declared == "TEST_DOUBLE") else (declared or "UNDECLARED")
        rep.network.append({"chain_id": obs["chain_id"], "block": obs["block"], "block_hash": obs["block_hash"],
                            "address": address, "declared_kind": declared, "test_double_observed": observed_double,
                            "effective_kind": effective})
        if declared == "GENUINE" and observed_double:
            rep.add(f"{cid}_on_chain", "UNTRUSTED", "SIMULATED_NETWORK_DECLARED_GENUINE",
                    "trust configuration declares this network GENUINE but the RPC identifies itself as a TEST DOUBLE")
            continue
        if obs["chain_id"] != tar_chain:
            rep.add(f"{cid}_on_chain", "INVALID", "WRONG_CHAIN", "RPC chain id differs from the TAR chain",
                    observed=obs["chain_id"])
            continue
        expected_code = net.get("expected_code_sha256")
        if obs["code_size"] == 0:
            rep.add(f"{cid}_on_chain", "INVALID", "WRONG_CONTRACT", "no contract code at the TAR address")
            continue
        if not expected_code:
            rep.add(f"{cid}_on_chain", "INDETERMINATE", "CONTRACT_UNRESOLVED",
                    "contract code identity is not pinned in the trust configuration", code_sha256=obs["code_sha256"])
            continue
        if obs["code_sha256"] != expected_code.lower():
            rep.add(f"{cid}_on_chain", "INVALID", "WRONG_CONTRACT", "contract code differs from the pinned identity",
                    code_sha256=obs["code_sha256"])
            continue
        checksums = obs["checksums"] or []
        idx = [i for i, cs in enumerate(checksums) if cs == commitment]
        version = binding["registry_version"]
        if not idx:
            rep.add(f"{cid}_on_chain", "INVALID", "ON_CHAIN_MISMATCH",
                    "the exact submitted bytes are not committed at this contract", total_versions=len(checksums),
                    block=obs["block"])
        elif len(idx) > 1:
            rep.add(f"{cid}_on_chain", "INDETERMINATE", "CONTRACT_UNRESOLVED",
                    "digest repeats on chain; no unique version binding", indices=idx)
        elif idx[0] != version - 1:
            rep.add(f"{cid}_on_chain", "INVALID", "WRONG_VERSION",
                    "unique on-chain index does not correspond to the claimed Registry version",
                    index=idx[0], registry_version=version)
        elif effective == "GENUINE":
            rep.add(f"{cid}_on_chain", "VALID", "MATCH", "exact submitted bytes committed on chain at a unique index",
                    index=idx[0], block=obs["block"], block_hash=obs["block_hash"], chain_id=obs["chain_id"],
                    network_kind=effective)
            anchored_by.append(stype)
        elif effective == "TEST_DOUBLE" and profile in ("simulated-anchor", "legacy-v0"):
            rep.add(f"{cid}_on_chain", "VALID", "MATCH",
                    "SIMULATED: committed at a unique index on a TEST DOUBLE network (not a genuine blockchain)",
                    index=idx[0], block=obs["block"], chain_id=obs["chain_id"], network_kind=effective)
            rep.simulated_anchor = True
            anchored_by.append(stype)
        else:
            rep.add(f"{cid}_on_chain", "INDETERMINATE", "SIMULATED_OR_UNDECLARED_NETWORK",
                    f"the commitment was observed on a {effective} network; it cannot satisfy genuine anchoring "
                    "(declare kind GENUINE only for the genuine laboratory, or use --profile simulated-anchor)",
                    index=idx[0], network_kind=effective)
        reg = trust.get("registry")
        if reg and reg.get("base_url"):
            try:
                st, body = _http_get(reg["base_url"],
                                     f"/api/v1/TAR/version/raw/{quote(binding['tar_id'], safe='')}:{version}")
                ok = st == 200 and body == payload  # exact bytes (MEC04.02)
                rep.add(f"{cid}_registry_retrieval", "VALID" if ok else ("INVALID" if st == 200 else "UNAVAILABLE"),
                        "MATCH" if ok else ("CONTENT_MISMATCH" if st == 200 else "REGISTRY_UNAVAILABLE"),
                        "Registry raw version bytes equal the submitted payload", http_status=st)
            except OSError as e:
                rep.add(f"{cid}_registry_retrieval", "UNAVAILABLE", "REGISTRY_UNAVAILABLE", str(e)[:200])
        else:
            rep.add(f"{cid}_registry_retrieval", "NOT_APPLICABLE", "MATCH", required=False,
                    detail="no Registry access configured; on-chain commitment verified directly")
    if "MERKLE_BATCH" in anchored_by and incl is None:
        anchored_by.remove("MERKLE_BATCH")
    if anchored_by:
        rep.add("evidence_anchored", "VALID", "MATCH",
                "manifest committed on chain directly or through an anchored Merkle batch", via=sorted(anchored_by))
    else:
        rep.add("evidence_anchored", "MISSING" if not commitments else "INDETERMINATE",
                "MISSING_EVIDENCE" if not commitments else "CONTRACT_UNRESOLVED",
                "no independently verified on-chain commitment covers this manifest")


def build_report(path: Path, trust_path: Path, *, profile: str, offline: bool) -> dict:
    started = dt.datetime.now(dt.timezone.utc)
    trust, trust_sha = load_trust(trust_path)
    rep = verify_package(path, trust, profile=profile, offline=offline)
    disposition, code = rep.disposition()
    genuine = disposition == "VERIFIED" and rep.profile == "anchored" and rep.package_schema == PACKAGE_V1
    src = Path(__file__).resolve().parent
    build = hashlib.sha256(b"".join(p.read_bytes() for p in sorted(src.glob("*.py")))).hexdigest()
    return {
        "schema": "veritrace-lab.verification-report/v0",
        "verifier": {"name": "veritrace_verify", "version": __version__, "source_sha256": build,
                     "independent_of_producer": True},
        "package": {"path": str(path), "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest()},
        "trust_configuration_sha256": trust_sha,
        "profile": rep.profile,
        "offline": offline,
        "checks": [c.__dict__ for c in rep.checks],
        "network_observations": rep.network,
        "disposition": disposition,
        "exit_code": code,
        "genuine_anchoring": genuine,
        "package_schema": rep.package_schema,
        "scope": (("VERIFIED_SIMULATED: every required check passed, but anchoring was observed on a TEST DOUBLE "
                   "network. This is NOT a genuine Compellio or blockchain commitment. ") if disposition ==
                  "VERIFIED_SIMULATED" else "") +
                 (("VERIFIED_LEGACY_SCOPE: MEC03 v0 scope only; no transaction-receipt, event, genesis or Registry "
                   "receipt-route binding was evaluated, so this is not a genuine anchoring result. ")
                  if disposition == "VERIFIED_LEGACY_SCOPE" else "") +
                 ("VERIFIED means every required check passed under the stated trust configuration: exact-byte "
                  "integrity, signatures, and commitment. It does not establish source authenticity, completeness "
                  "or factual correctness."),
        "started_at": started.isoformat(),
        "completed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def build_commitment_report(trust_path: Path, *, tar_id: str, version: int, payload: bytes, write_response: dict,
                            profile: str) -> dict:
    """MEC04.02 standalone commitment verification report (no package; same verdict rules)."""
    from .mec04 import verify_commitment_standalone
    started = dt.datetime.now(dt.timezone.utc)
    trust, trust_sha = load_trust(trust_path)
    if trust.get("schema") != "veritrace.verifier-trust/v1":
        raise TrustError("standalone commitment verification requires trust v1")
    rep = verify_commitment_standalone(trust, tar_id=tar_id, version=version, payload=payload,
                                       write_response=write_response, profile=profile)
    disposition, code = rep.disposition()
    src = Path(__file__).resolve().parent
    build = hashlib.sha256(b"".join(p.read_bytes() for p in sorted(src.glob("*.py")))).hexdigest()
    return {
        "schema": "veritrace-lab.commitment-verification-report/v1",
        "verifier": {"name": "veritrace_verify", "version": __version__, "source_sha256": build,
                     "independent_of_producer": True},
        "package": {"path": "(standalone commitment)", "sha256": hashlib.sha256(payload).hexdigest()},
        "subject": {"tar_id": tar_id, "registry_version": version, "payload_sha256": hashlib.sha256(payload).hexdigest(),
                    "write_response_sha256": hashlib.sha256(json.dumps(write_response, sort_keys=True).encode())
                    .hexdigest()},
        "trust_configuration_sha256": trust_sha,
        "profile": profile,
        "offline": False,
        "checks": [c.__dict__ for c in rep.checks],
        "network_observations": rep.network,
        "disposition": disposition,
        "exit_code": code,
        "genuine_anchoring": disposition == "VERIFIED" and profile == "anchored",
        "package_schema": rep.package_schema,
        "scope": ("VERIFIED_SIMULATED: observed on a TEST DOUBLE network; not a genuine commitment. "
                  if disposition == "VERIFIED_SIMULATED" else "") +
                 "This verifies one Registry CREATE and its chain commitment only; it does not verify evidence, "
                 "manifests or signatures.",
        "started_at": started.isoformat(),
        "completed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def render_text(report: dict) -> str:
    lines = [f"VERITRACE independent verification ({report['verifier']['version']})",
             f"package sha256: {report['package']['sha256']}", f"profile: {report['profile']}", ""]
    for c in report["checks"]:
        flag = "" if c["required"] else " (informational)"
        lines.append(f"  {c['outcome']:<14} {c['id']}{flag}: {c['detail']}")
    lines += ["", f"DISPOSITION: {report['disposition']} (exit {report['exit_code']})",
              f"GENUINE ANCHORING: {'YES' if report['genuine_anchoring'] else 'NO'}", report["scope"]]
    return "\n".join(lines)


def _unused():
    return io, Outcome

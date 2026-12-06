"""SC-06 Encryption at Rest — AES-256-GCM fixture; independent decryption oracle."""
from __future__ import annotations

import base64

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..framework import Case, ControlHarness, check

# FIPS-197 Appendix C.3 AES-256 known answer (used to self-check the oracle's primitive)
FIPS197_C3 = ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
              "00112233445566778899aabbccddeeff", "8ea2b7ca516745bfeafc49904b496089")


def _aad(t, o, k):
    return b"D03-BLOB-1|" + t.encode() + b"|" + o.encode() + b"|" + k.encode()


def parse(blob: bytes):
    if len(blob) < 2 or blob[0] != 1:
        return None
    n = blob[1]
    return blob[2:2 + n].decode("utf-8", "replace"), blob[2 + n:14 + n], blob[14 + n:]


class Harness(ControlHarness):
    control_id = "SC-06"
    target_module = "veritrace_d03.targets.vault"
    faulty_variants = {
        "plaintext_storage": "Stores plaintext (encryption disabled)",
        "fixed_nonce": "Reuses a fixed GCM nonce",
        "no_aad": "Ciphertext not bound to tenant/object context",
        "plaintext_fallback_on_missing_key": "Returns stored bytes when the key is unavailable",
        "shared_key": "One key shared across tenants (no key separation)",
        "unauthenticated_ctr": "Unauthenticated AES-CTR; tampering undetected",
    }
    product_prerequisites = [
        "Approved encryption-at-rest design for M08 vault, staging, audit and backups (P18)",
        "Approved key custody/KMS decision (PD-04 unresolved)",
        "Genuine detached-storage read without key access against the integrated product",
    ]
    future_adapter = {"interface": "M08 evidence vault storage path (contract not approved)", "status": "NOT_DEFINED"}
    notes = ["Uses AES-256-GCM from the `cryptography` package; no custom primitive is implemented.",
             "Production key storage and rotation decisions remain unresolved (PD-04)."]

    def setup(self, ctx):
        r = ctx.rng("sc06")
        self.keys = {"k-alpha-1": r.randbytes(32), "k-bravo-1": r.randbytes(32), "k-retired": r.randbytes(32)}
        self.canary = ("D03-CANARY-" + r.randbytes(8).hex().upper()).encode()
        self.pt = b"evidence original bytes " + self.canary
        self.tk = {"org-alpha": "k-alpha-1", "org-bravo": "k-bravo-1"}

    def fixture(self, ctx):
        # k-retired is intentionally unavailable to the target
        return {"keys": {k: v.hex() for k, v in self.keys.items() if k != "k-retired"}, "tenant_kid": self.tk}

    def _enc(self, tenant, oid, kid, pt, nonce=b"\x07" * 12):
        return b"\x01" + bytes([len(kid)]) + kid.encode() + nonce + AESGCM(self.keys[kid]).encrypt(nonce, pt, _aad(tenant, oid, kid))

    def cases(self, ctx):
        b64 = lambda b: base64.b64encode(b).decode()
        good = self._enc("org-alpha", "obj-1", "k-alpha-1", self.pt)
        tampered = bytearray(good); tampered[-20] ^= 0x01
        bravo = self._enc("org-bravo", "obj-9", "k-bravo-1", self.pt)
        moved = self._enc("org-alpha", "obj-1", "k-alpha-1", self.pt)
        retired = self._enc("org-alpha", "obj-2", "k-retired", self.pt)
        pt = b64(self.pt)
        return [
            Case("store-protects", "store", {"tenant": "org-alpha", "oid": "obj-1", "pt_b64": pt}),
            Case("store-key-separation-bravo", "store", {"tenant": "org-bravo", "oid": "obj-3", "pt_b64": pt}),
            Case("store-nonce-unique", "store_twice", {"tenant": "org-alpha", "oid": "obj-1", "pt_b64": pt}),
            Case("load-authorized", "load", {"tenant": "org-alpha", "oid": "obj-1", "blob_b64": b64(good)}),
            Case("load-tampered", "load", {"tenant": "org-alpha", "oid": "obj-1", "blob_b64": b64(bytes(tampered))}, "negative"),
            Case("load-foreign-tenant-blob", "load", {"tenant": "org-alpha", "oid": "obj-9", "blob_b64": b64(bravo)}, "negative"),
            Case("load-moved-object", "load", {"tenant": "org-alpha", "oid": "obj-7", "blob_b64": b64(moved)}, "negative"),
            Case("load-key-unavailable", "load", {"tenant": "org-alpha", "oid": "obj-2", "blob_b64": b64(retired)}, "negative"),
            Case("load-invalid-format", "load", {"tenant": "org-alpha", "oid": "obj-1", "blob_b64": b64(b"\x09garbage")}, "negative"),
        ]

    def expected(self, case, ctx):
        if case.id == "load-authorized":
            return {"plaintext_b64": base64.b64encode(self.pt).decode()}
        if case.op == "load":
            return {"error": True}
        if case.op == "store":
            return {"owner_decrypts": True, "plaintext_visible": False, "other_key_decrypts": False}
        return {"distinct_nonces": True, "owner_decrypts": True}

    def _owner_decrypts(self, blob, tenant, oid):
        p = parse(blob)
        if p is None or p[0] != self.tk[tenant]:
            return False
        try:
            return AESGCM(self.keys[p[0]]).decrypt(p[1], p[2], _aad(tenant, oid, p[0])) == self.pt
        except (InvalidTag, ValueError):
            return False

    def _other_decrypts(self, blob, tenant, oid):
        p = parse(blob)
        if p is None:
            return False
        for t, kid in self.tk.items():
            if t == tenant:
                continue
            try:
                AESGCM(self.keys[kid]).decrypt(p[1], p[2], _aad(tenant, oid, p[0]))
                return True
            except (InvalidTag, ValueError):
                pass
        return False

    def conforms(self, case, expected, observed):
        if not isinstance(observed, dict):
            return False, "no response"
        a = case.args
        if case.op == "load":
            if expected.get("error"):
                ok = "error" in observed and "plaintext_b64" not in observed
                return ok, "" if ok else "plaintext returned where rejection required"
            return observed == expected, "decryption mismatch"
        if case.op == "store":
            blob = base64.b64decode(observed.get("blob_b64", ""))
            got = {"owner_decrypts": self._owner_decrypts(blob, a["tenant"], a["oid"]),
                   "plaintext_visible": self.canary in blob,
                   "other_key_decrypts": self._other_decrypts(blob, a["tenant"], a["oid"])}
            return got == expected, str(got)
        blobs = [base64.b64decode(b) for b in observed.get("blobs_b64", [])]
        ps = [parse(b) for b in blobs]
        got = {"distinct_nonces": len(ps) == 2 and None not in ps and ps[0][1] != ps[1][1],
               "owner_decrypts": all(self._owner_decrypts(b, a["tenant"], a["oid"]) for b in blobs)}
        return got == expected, str(got)

    def digest_view(self, observed):
        """Ciphertexts carry random 96-bit nonces by design; the digest records the
        D03-BLOB-1 header and length instead of the random bytes."""
        import base64

        def blob(b64):
            raw = base64.b64decode(b64)
            hdr_len = 2 + raw[1] if len(raw) > 1 else len(raw)
            return {"header_b64": base64.b64encode(raw[:hdr_len]).decode(), "length": len(raw)}
        if isinstance(observed, dict):
            out = dict(observed)
            if isinstance(out.get("blob_b64"), str):
                out["blob_b64"] = blob(out["blob_b64"])
            if isinstance(out.get("blobs_b64"), list):
                out["blobs_b64"] = [blob(b) for b in out["blobs_b64"]]
            return out
        return observed

    def oracle_selfcheck(self, ctx):
        k, p, c = (bytes.fromhex(x) for x in FIPS197_C3)
        e = Cipher(algorithms.AES(k), modes.ECB()).encryptor()
        kat = e.update(p) + e.finalize() == c
        blob = self._enc("org-alpha", "obj-1", "k-alpha-1", self.pt)
        return [check("fips197-c3-aes256-kat", kat),
                check("oracle-roundtrip", self._owner_decrypts(blob, "org-alpha", "obj-1")),
                check("oracle-rejects-other-context", not self._owner_decrypts(blob, "org-alpha", "obj-2"))]

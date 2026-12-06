"""SC-06 fixture: encrypt-at-rest vault using AES-256-GCM from `cryptography` (no custom primitives).

Blob format D03-BLOB-1 (fixture-only): 0x01 | len(kid) | kid | nonce(12) | ciphertext||tag
AAD = b"D03-BLOB-1|" + tenant + b"|" + object_id + b"|" + kid
"""
import base64
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"


def aad(tenant, oid, kid):
    return b"D03-BLOB-1|" + tenant.encode() + b"|" + oid.encode() + b"|" + kid.encode()


class Vault:
    def __init__(self, variant, fx):
        self.v = variant
        self.keys = {k: bytes.fromhex(v) for k, v in fx["keys"].items()}  # kid -> key (missing = unavailable)
        self.tenant_kid = fx["tenant_kid"]
        self.counter = 0

    def store(self, tenant, oid, pt):
        if self.v == "plaintext_storage":
            return pt
        kid = self.tenant_kid[tenant] if self.v != "shared_key" else self.tenant_kid["org-alpha"]
        key = self.keys[kid]
        nonce = b"\x00" * 12 if self.v == "fixed_nonce" else os.urandom(12)
        if self.v == "unauthenticated_ctr":
            enc = Cipher(algorithms.AES(key), modes.CTR(nonce + b"\x00\x00\x00\x02")).encryptor()
            ct = enc.update(pt) + enc.finalize() + b"\x00" * 16
        else:
            a = b"" if self.v == "no_aad" else aad(tenant, oid, kid)
            ct = AESGCM(key).encrypt(nonce, pt, a)
        return b"\x01" + bytes([len(kid)]) + kid.encode() + nonce + ct

    def load(self, tenant, oid, blob):
        if self.v == "plaintext_storage":
            return {"plaintext_b64": base64.b64encode(blob).decode()}
        if len(blob) < 2 or blob[0] != 1:
            return {"error": "FORMAT"}
        n = blob[1]
        kid = blob[2:2 + n].decode()
        nonce, ct = blob[2 + n:14 + n], blob[14 + n:]
        key = self.keys.get(kid)
        if key is None:
            if self.v == "plaintext_fallback_on_missing_key":
                return {"plaintext_b64": base64.b64encode(ct).decode()}
            return {"error": "KEY_UNAVAILABLE"}
        if self.v != "shared_key" and self.tenant_kid.get(tenant) != kid:
            return {"error": "KEY_SCOPE"}
        try:
            if self.v == "unauthenticated_ctr":
                dec = Cipher(algorithms.AES(key), modes.CTR(nonce + b"\x00\x00\x00\x02")).decryptor()
                pt = dec.update(ct[:-16]) + dec.finalize()
            else:
                a = b"" if self.v == "no_aad" else aad(tenant, oid, kid)
                pt = AESGCM(key).decrypt(nonce, ct, a)
        except InvalidTag:
            return {"error": "INTEGRITY"}
        return {"plaintext_b64": base64.b64encode(pt).decode()}

    def handle(self, op, a):
        if op == "store":
            return {"blob_b64": base64.b64encode(self.store(a["tenant"], a["oid"], base64.b64decode(a["pt_b64"]))).decode()}
        if op == "store_twice":
            pt = base64.b64decode(a["pt_b64"])
            return {"blobs_b64": [base64.b64encode(self.store(a["tenant"], a["oid"], pt)).decode() for _ in range(2)]}
        if op == "load":
            return self.load(a["tenant"], a["oid"], base64.b64decode(a["blob_b64"]))
        raise ValueError(op)


def make(variant, fixture):
    return Vault(variant, fixture)

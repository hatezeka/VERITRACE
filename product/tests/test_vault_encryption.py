"""SC-06 laboratory encryption at rest (vt_mec06.vault_crypt, policy LAB_ONLY_NOT_PD04).

Unit tests need no database. The canary test drives the real ObjectStore; the full product suite is also run
with ``VT_TEST_VAULT_ENCRYPTION=1`` so every workflow reads and writes encrypted objects.
"""

from __future__ import annotations

import hashlib
import io
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from vt_mec06 import vault_crypt as vc  # noqa: E402
from vt_mec06 import vault_io  # noqa: E402

T1, T2 = "6a031953-92e3-4139-97ac-dc189484a83b", "0b8f4f7e-1111-4222-8333-944455556666"
SHA = "ab" * 32
PARTS = ("objects", T1, SHA[:2], SHA)


@pytest.fixture()
def cipher():
    c = vc.VaultCipher(os.urandom(32))
    vc.configure(c)
    yield c
    vc.configure(None)


def roundtrip(c, data, parts=PARTS):
    blob = c.encrypt_bytes(data, parts)
    r, size = vc.open_plain(io.BytesIO(blob), parts)
    return blob, r.read(), size


@pytest.mark.parametrize("size", [0, 1, vc.SEGMENT - 1, vc.SEGMENT, vc.SEGMENT + 1, 3 * vc.SEGMENT + 7])
def test_roundtrip_across_segment_boundaries(cipher, size):
    data = os.urandom(size)
    blob, out, declared = roundtrip(cipher, data)
    assert out == data and declared == size
    assert blob.startswith(vc.MAGIC)
    if size >= 16:  # PRB-CL-07: a 1-byte plaintext can occur in random ciphertext by chance; test 16+ bytes only
        assert data[:64] not in blob[vc.HEADER_SIZE:]


def test_streaming_reads_return_the_same_bytes(cipher):
    data = os.urandom(2 * vc.SEGMENT + 123)
    r, _ = vc.open_plain(io.BytesIO(cipher.encrypt_bytes(data, PARTS)), PARTS)
    got = b"".join(iter(lambda: r.read(77_777), b""))
    assert got == data


@pytest.mark.parametrize("mutate,reason", [
    (lambda b: b[:-1] + bytes([b[-1] ^ 1]), "AUTHENTICATION_FAILED"),                # flipped tag bit
    (lambda b: b[:vc.HEADER_SIZE + 5] + bytes([b[vc.HEADER_SIZE + 5] ^ 1]) + b[vc.HEADER_SIZE + 6:],
     "AUTHENTICATION_FAILED"),                                                       # flipped ciphertext bit
    (lambda b: b[:-5], "TRUNCATED_SEGMENT"),                                         # truncated
    (lambda b: b + b"\0", "TRAILING_BYTES"),                                         # appended
    (lambda b: b[:24] + (999).to_bytes(8, "big") + b[32:], "TRUNCATED_SEGMENT"),     # size field changed
])
def test_any_change_to_the_stored_object_fails_authentication(cipher, mutate, reason):
    blob = cipher.encrypt_bytes(b"evidence " * 1000, PARTS)
    with pytest.raises(vc.VaultCryptoError) as e:
        r, _ = vc.open_plain(io.BytesIO(mutate(blob)), PARTS)
        r.read()
    assert e.value.reason in (reason, "AUTHENTICATION_FAILED")


def test_ciphertext_is_bound_to_tenant_and_address(cipher):
    blob = cipher.encrypt_bytes(b"secret", PARTS)
    for other in (("objects", T2, SHA[:2], SHA), ("objects", T1, "cd", "cd" * 32), ("packages", T1, "x.zip")):
        with pytest.raises(vc.VaultCryptoError):
            r, _ = vc.open_plain(io.BytesIO(blob), other)
            r.read()


def test_wrong_or_missing_key_is_unavailable_not_plaintext():
    blob = vc.VaultCipher(os.urandom(32)).encrypt_bytes(b"x", PARTS)
    vc.configure(vc.VaultCipher(os.urandom(32)))
    try:
        with pytest.raises(vc.VaultCryptoError) as e:
            vc.open_plain(io.BytesIO(blob), PARTS)
        assert e.value.reason == "ENCRYPTION_KEY_UNAVAILABLE"
    finally:
        vc.configure(None)
    with pytest.raises(vc.VaultCryptoError) as e:
        vc.open_plain(io.BytesIO(blob), PARTS)
    assert e.value.reason == "ENCRYPTION_KEY_UNAVAILABLE"


def test_legacy_plaintext_object_is_still_readable(cipher, tmp_path):
    p = tmp_path / "legacy"
    p.write_bytes(b"legacy plaintext")
    r, size = vc.open_plain(open(p, "rb"), PARTS)
    assert (r.read(), size) == (b"legacy plaintext", 16)
    r.close()


def test_key_file_must_be_private(tmp_path):
    k = tmp_path / "vault.key"
    vc.VaultCipher.create_key_file(k)
    assert oct(k.stat().st_mode & 0o777) == "0o600"
    vc.VaultCipher.from_file(k)
    os.chmod(k, 0o644)
    with pytest.raises(ValueError):
        vc.VaultCipher.from_file(k)


def test_settings_refuse_a_key_inside_the_data_directory(tmp_path):
    from veritrace.config import Settings
    with pytest.raises(ValueError):
        Settings(db_app_password="x", data_dir=tmp_path, vault_key_file=tmp_path / "vault.key")


def test_object_store_keeps_no_plaintext_canary_and_detects_tampering(cipher, tmp_path):
    """The F05 SC-06 probe: a unique canary must not be readable anywhere in the vault after commit."""
    from veritrace.storage import ObjectStore, StorageIntegrityError
    store = ObjectStore(tmp_path / "data")
    canary = b"F05-CANARY-" + os.urandom(8).hex().encode() + b" original evidence bytes"
    w = store.writer(1 << 20)
    w.write(canary)
    staged = w.finish()
    ref = store.commit(T1, staged)
    digest = hashlib.sha256(canary).digest()
    assert store.read_verified(ref, T1, digest, expected_size=len(canary)) == canary
    with store.open_original(ref, T1) as fh:
        assert fh.read() == canary
    assert store.verify(ref, T1, digest, len(canary))
    for f in (tmp_path / "data").rglob("*"):
        if f.is_file():
            assert canary not in f.read_bytes(), f
    pref = store.put_package(T1, "11111111-2222-4333-8444-555555555555", b"PK" + canary)
    assert store.read_package_verified(pref, T1, hashlib.sha256(b"PK" + canary).digest(), len(canary) + 2) \
        == b"PK" + canary
    assert all(canary not in f.read_bytes() for f in (tmp_path / "data").rglob("*") if f.is_file())
    # tamper with the stored ciphertext: the read fails closed, verify() reports False
    obj = store.resolve(ref, T1)
    os.chmod(obj, 0o600)
    b = bytearray(obj.read_bytes())
    b[-3] ^= 1
    obj.write_bytes(bytes(b))
    with pytest.raises(StorageIntegrityError):
        store.read_verified(ref, T1, digest, expected_size=len(canary))
    assert store.verify(ref, T1, digest, len(canary)) is False


def test_vault_io_publish_and_read_beneath_encrypt(cipher, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    w = vault_io.BoundedWriter(root, ("derived-staging",), max_bytes=1 << 20)
    w.write(b"derived artifact canary")
    staged = w.finish()
    dest = ("derived", T1, "aa", "aa" * 32)
    assert vault_io.publish_immutable(root, staged, dest) == "CREATED"
    assert b"derived artifact canary" not in (root.joinpath(*dest)).read_bytes()
    assert vault_io.read_beneath(root, dest, max_bytes=1 << 20) == b"derived artifact canary"
    assert vault_io.hash_beneath(root, dest) == (hashlib.sha256(b"derived artifact canary").digest(), 23)
    assert not list((root / "derived-staging").iterdir())

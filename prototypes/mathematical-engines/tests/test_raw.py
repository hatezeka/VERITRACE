"""Engine A — raw evidence SHA-256 (C01-03, C01-11)."""

from __future__ import annotations

import io
import random
import shutil
import subprocess
import unicodedata

import pytest
from conftest import VECTORS, load_json
from hypothesis import given
from hypothesis import strategies as st

from veritrace_math import raw
from veritrace_math.outcomes import Outcome, Reason

KAT = load_json(VECTORS / "sha256_kat.json")["vectors"]


def _message(v: dict) -> bytes:
    if "message_hex" in v:
        return bytes.fromhex(v["message_hex"])
    if "message_ascii" in v:
        return v["message_ascii"].encode("ascii")
    rep = v["message_repeat"]
    return rep["ascii"].encode("ascii") * rep["count"]


@pytest.mark.parametrize("vector", KAT, ids=[v["id"] for v in KAT])
def test_fips_known_answers(vector):
    assert raw.sha256_bytes(_message(vector)).hex() == vector["sha256"]
    assert raw.verify_bytes(_message(vector), vector["sha256"]).outcome is Outcome.VALID


@pytest.mark.oracle
@pytest.mark.skipif(shutil.which("sha256sum") is None, reason="coreutils sha256sum unavailable")
def test_kats_against_coreutils_independent_implementation():
    for v in KAT:
        out = subprocess.run(["sha256sum"], input=_message(v), capture_output=True, check=True).stdout
        assert out.split()[0].decode() == v["sha256"], v["id"]


@pytest.mark.oracle
@pytest.mark.skipif(shutil.which("sha256sum") is None, reason="coreutils sha256sum unavailable")
def test_large_bounded_file_against_coreutils(tmp_path):
    rng = random.Random(0xC01)
    path = tmp_path / "evidence.bin"
    data = rng.randbytes(24 * 1024 * 1024 + 7)  # 24 MiB + 7, not chunk aligned
    path.write_bytes(data)
    expected = subprocess.run(["sha256sum", str(path)], capture_output=True, check=True).stdout.split()[0].decode()
    digest, size = raw.sha256_file(path, chunk_size=65536)
    assert (digest.hex(), size) == (expected, len(data))
    assert raw.verify_file(path, expected, expected_size=len(data)).outcome is Outcome.VALID


def test_binary_every_byte_value():
    data = bytes(range(256)) * 3
    assert raw.verify_bytes(data, raw.sha256_bytes(data)).is_valid


def test_no_text_normalization_is_applied():
    nfc = unicodedata.normalize("NFC", "é").encode("utf-8")
    nfd = unicodedata.normalize("NFD", "é").encode("utf-8")
    pairs = [(b"line\n", b"line\r\n"), (b"a b", b"a  b"), (nfc, nfd), (b"\xef\xbb\xbfx", b"x"),
             ("x".encode("utf-16-le"), "x".encode("utf-8"))]
    for a, b in pairs:
        assert raw.sha256_bytes(a) != raw.sha256_bytes(b)
        assert raw.verify_bytes(b, raw.sha256_bytes(a)).reason is Reason.CONTENT_MISMATCH


def test_text_is_never_implicitly_encoded():
    with pytest.raises(TypeError):
        raw.sha256_bytes("abc")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        raw.verify_bytes("abc", "00" * 32)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        raw.sha256_stream(io.StringIO("abc"))  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        raw.sha256_bytes(123)  # type: ignore[arg-type]


def test_every_single_bit_flip_detected():
    data = bytes(range(64))
    ref = raw.sha256_bytes(data)
    for i in range(len(data) * 8):
        mutated = bytearray(data)
        mutated[i // 8] ^= 1 << (i % 8)
        r = raw.verify_bytes(bytes(mutated), ref)
        assert (r.outcome, r.reason) == (Outcome.INVALID, Reason.CONTENT_MISMATCH)


def test_appended_and_truncated_bytes_detected():
    data = b"evidence"
    ref = raw.sha256_bytes(data)
    for variant in (data + b"\x00", data[:-1], b"", b"\x00" + data):
        assert raw.verify_bytes(variant, ref).outcome is Outcome.INVALID


@pytest.mark.parametrize(
    "bad",
    ["", "00" * 31, "00" * 33, "0x" + "00" * 32, " " + "00" * 32, "00" * 32 + "\n", "g" * 64,
     b"\x00" * 31, b"\x00" * 33, 12345, ["00"] * 32],
)
def test_invalid_digest_representations_are_indeterminate(bad):
    r = raw.verify_bytes(b"x", bad)
    assert (r.outcome, r.reason) == (Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE)


def test_uppercase_hex_and_binary_reference_accepted():
    d = raw.sha256_bytes(b"x")
    assert raw.verify_bytes(b"x", d).is_valid
    assert raw.verify_bytes(b"x", d.hex().upper()).is_valid


def test_missing_reference_is_never_valid():
    r = raw.verify_bytes(b"x", None)
    assert (r.outcome, r.reason) == (Outcome.MISSING, Reason.MISSING_REFERENCE)


def test_missing_file_and_bound(tmp_path):
    r = raw.verify_file(tmp_path / "absent.bin", "00" * 32)
    assert (r.outcome, r.reason) == (Outcome.MISSING, Reason.MISSING_EVIDENCE)
    p = tmp_path / "big.bin"
    p.write_bytes(b"a" * 1000)
    r = raw.verify_file(p, raw.sha256_bytes(b"a" * 1000), max_bytes=999)
    assert (r.outcome, r.reason) == (Outcome.INDETERMINATE, Reason.BOUND_EXCEEDED)
    assert raw.verify_file(p, raw.sha256_bytes(b"a" * 1000), max_bytes=1000).is_valid


def test_size_mismatch_reported_separately():
    r = raw.verify_bytes(b"abc", raw.sha256_bytes(b"abc"), expected_size=4)
    assert (r.outcome, r.reason) == (Outcome.INVALID, Reason.SIZE_MISMATCH)


def test_empty_input():
    assert raw.verify_bytes(b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855").is_valid
    d, n = raw.sha256_stream(io.BytesIO(b""))
    assert n == 0 and d.hex().startswith("e3b0c442")


def test_invalid_chunk_size():
    with pytest.raises(ValueError):
        raw.sha256_stream(io.BytesIO(b"x"), chunk_size=0)


@given(data=st.binary(max_size=5000), chunk=st.integers(min_value=1, max_value=700))
def test_property_stream_equals_one_shot_for_any_chunking(data, chunk):
    digest, n = raw.sha256_stream(io.BytesIO(data), chunk_size=chunk)
    assert (digest, n) == (raw.sha256_bytes(data), len(data))

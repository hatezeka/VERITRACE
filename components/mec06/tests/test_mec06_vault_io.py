"""Vault filesystem primitives: links at any component, special files, bounds, no-overwrite publication."""
from __future__ import annotations

import hashlib
import os
import threading

import pytest

from vt_mec06 import vault_io as V


def _put(root, data: bytes, dest=("objects", "t", "ab", "obj")):
    w = V.BoundedWriter(root, ("staging",), max_bytes=1 << 20)
    w.write(data)
    staged = w.finish()
    return staged, V.publish_immutable(root, staged, dest)


def test_write_publish_read_and_modes(tmp_path):
    staged, outcome = _put(tmp_path, b"hello")
    assert outcome == "CREATED"
    p = tmp_path / "objects/t/ab/obj"
    assert oct(p.stat().st_mode & 0o777) == "0o400"
    assert oct((tmp_path / "objects/t").stat().st_mode & 0o777) == "0o700"
    assert not (tmp_path / "staging" / staged.staging_parts[-1]).exists()
    assert V.read_beneath(tmp_path, ("objects", "t", "ab", "obj"), max_bytes=5,
                          expected_sha256=hashlib.sha256(b"hello").digest(), expected_size=5) == b"hello"


def test_publish_never_overwrites_different_bytes(tmp_path):
    _put(tmp_path, b"original")
    with pytest.raises(V.VaultIntegrityError, match="PUBLISHED_BYTES_DIFFER"):
        _put(tmp_path, b"impostor")
    assert (tmp_path / "objects/t/ab/obj").read_bytes() == b"original"
    _staged, outcome = _put(tmp_path, b"original")
    assert outcome == "ALREADY_PRESENT"


def test_symlink_final_and_intermediate_components_refused(tmp_path):
    secret = tmp_path / "outside"
    secret.write_bytes(b"secret")
    (tmp_path / "objects" / "t" / "ab").mkdir(parents=True)
    os.symlink(secret, tmp_path / "objects/t/ab/obj")
    with pytest.raises(V.VaultIntegrityError, match="SYMBOLIC_LINK"):
        V.read_beneath(tmp_path, ("objects", "t", "ab", "obj"), max_bytes=100)
    # intermediate directory replaced by a link to an attacker-controlled tree
    evil = tmp_path / "evil"
    (evil / "ab").mkdir(parents=True)
    (evil / "ab" / "obj").write_bytes(b"planted")
    os.rename(tmp_path / "objects/t", tmp_path / "objects/t.bak")
    os.symlink(evil, tmp_path / "objects/t")
    with pytest.raises(V.VaultIntegrityError, match="LINK_OR_NON_DIRECTORY_IN_PATH"):
        V.read_beneath(tmp_path, ("objects", "t", "ab", "obj"), max_bytes=100)
    with pytest.raises(V.VaultIntegrityError):
        V.hash_beneath(tmp_path, ("objects", "t", "ab", "obj"))


def test_root_link_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    os.symlink(real, tmp_path / "root")
    with pytest.raises(V.VaultIntegrityError, match="ROOT_NOT_A_DIRECTORY"):
        V.open_root(tmp_path / "root")


def test_fifo_and_directory_refused_without_blocking(tmp_path):
    d = tmp_path / "objects"
    d.mkdir()
    os.mkfifo(d / "fifo")
    (d / "dir").mkdir()
    done = []

    def attempt():
        try:
            V.read_beneath(tmp_path, ("objects", "fifo"), max_bytes=10)
        except V.VaultIntegrityError as e:
            done.append(e.reason)
    th = threading.Thread(target=attempt)
    th.start()
    th.join(timeout=5)
    assert done == ["NOT_A_REGULAR_FILE"]
    with pytest.raises(V.VaultIntegrityError):
        V.read_beneath(tmp_path, ("objects", "dir"), max_bytes=10)


def test_bounded_read_and_size_digest_checks(tmp_path):
    _put(tmp_path, b"x" * 100)
    parts = ("objects", "t", "ab", "obj")
    with pytest.raises(V.VaultBoundExceeded):
        V.read_beneath(tmp_path, parts, max_bytes=99)
    with pytest.raises(V.VaultIntegrityError, match="SIZE_MISMATCH"):
        V.read_beneath(tmp_path, parts, max_bytes=1000, expected_size=101)
    with pytest.raises(V.VaultIntegrityError, match="DIGEST_MISMATCH"):
        V.read_beneath(tmp_path, parts, max_bytes=1000, expected_sha256=b"\0" * 32)
    with pytest.raises(V.VaultMissing):
        V.read_beneath(tmp_path, ("objects", "t", "ab", "nope"), max_bytes=10)


@pytest.mark.parametrize("parts", [("..", "x"), ("objects", "a/b"), ("objects", ""), ("objects", "."), (),
                                   ("objects", "x" * 200), ("objects", "na\x00me")])
def test_unsafe_components(tmp_path, parts):
    with pytest.raises(V.VaultIntegrityError):
        V.read_beneath(tmp_path, parts, max_bytes=10)


def test_write_bound_aborts_and_removes_staging(tmp_path):
    w = V.BoundedWriter(tmp_path, ("staging",), max_bytes=4)
    w.write(b"abcd")
    with pytest.raises(V.VaultBoundExceeded):
        w.write(b"e")
    assert list((tmp_path / "staging").iterdir()) == []


def test_staging_replaced_by_link_is_not_published(tmp_path):
    w = V.BoundedWriter(tmp_path, ("staging",), max_bytes=100)
    w.write(b"data")
    staged = w.finish()
    sp = tmp_path / "staging" / staged.staging_parts[-1]
    sp.unlink()
    target = tmp_path / "elsewhere"
    target.write_bytes(b"data")
    os.symlink(target, sp)
    with pytest.raises(V.VaultIntegrityError, match="STAGING_NOT_A_REGULAR_FILE"):
        V.publish_immutable(tmp_path, staged, ("objects", "t", "ab", "obj"))
    assert not (tmp_path / "objects/t/ab/obj").exists()


def test_planted_link_at_destination_is_detected_and_untouched(tmp_path):
    (tmp_path / "objects" / "t" / "ab").mkdir(parents=True)
    target = tmp_path / "elsewhere"
    target.write_bytes(b"data")
    os.symlink(target, tmp_path / "objects/t/ab/obj")
    w = V.BoundedWriter(tmp_path, ("staging",), max_bytes=100)
    w.write(b"data")
    with pytest.raises(V.VaultIntegrityError, match="SYMBOLIC_LINK"):
        V.publish_immutable(tmp_path, w.finish(), ("objects", "t", "ab", "obj"))
    assert os.path.islink(tmp_path / "objects/t/ab/obj")


def test_rename_refuses_overwrite(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "f").write_bytes(b"1")
    (tmp_path / "b" / "f").write_bytes(b"2")
    with pytest.raises(FileExistsError):
        V.rename_beneath(tmp_path, ("a", "f"), ("b", "f"))
    assert (tmp_path / "b" / "f").read_bytes() == b"2"


def test_open_regular_f04_contract(tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"ok")
    os.symlink(f, tmp_path / "l")
    with V.open_regular(f) as fh:
        assert fh.read() == b"ok"
    with pytest.raises(V.VaultIntegrityError, match="SYMBOLIC_LINK"):
        V.open_regular(tmp_path / "l")

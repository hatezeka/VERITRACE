import hashlib
import io
import tarfile
import zipfile

import pytest

from veritrace_b01 import acquire
from veritrace_b01.acquire import AcquisitionError, check_member_name, file_digests, safe_extract
from veritrace_b01.sources import DOWNLOAD_BUDGET_BYTES, SOURCES, planned_download_bytes


@pytest.mark.parametrize("name", ["/etc/passwd", "../x", "a/../../x", "C:/x", "", "a\x00b", "..\\x"])
def test_unsafe_member_names(name):
    with pytest.raises(AcquisitionError):
        check_member_name(name)


def test_safe_member_names():
    check_member_name("HDFS_v1/preprocessed/anomaly_label.csv")


def test_zip_extract_and_budget(tmp_path):
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("d/x.txt", "hello")
    assert safe_extract(z, tmp_path / "out", "zip") == [{"name": "d/x.txt", "bytes": 5}]
    assert (tmp_path / "out/d/x.txt").read_text() == "hello"
    with pytest.raises(AcquisitionError, match="budget"):
        safe_extract(z, tmp_path / "o2", "zip", budget=4)
    bad = tmp_path / "b.zip"
    with zipfile.ZipFile(bad, "w") as zf:
        zf.writestr("../evil", "x")
    with pytest.raises(AcquisitionError, match="unsafe"):
        safe_extract(bad, tmp_path / "o3", "zip")
    assert not (tmp_path / "evil").exists()


def test_zip_symlink_refused(tmp_path):
    z = tmp_path / "s.zip"
    info = zipfile.ZipInfo("link")
    info.external_attr = (0o120777 << 16)
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(AcquisitionError, match="symlink"):
        safe_extract(z, tmp_path / "o", "zip")


def test_tar_symlink_refused(tmp_path):
    t = tmp_path / "a.tar.gz"
    with tarfile.open(t, "w:gz") as tf:
        ti = tarfile.TarInfo("l")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc"
        tf.addfile(ti)
    with pytest.raises(AcquisitionError, match="non-regular"):
        safe_extract(t, tmp_path / "o", "tar.gz")
    ok = tmp_path / "ok.tar.gz"
    with tarfile.open(ok, "w:gz") as tf:
        ti = tarfile.TarInfo("f.txt")
        ti.size = 2
        tf.addfile(ti, io.BytesIO(b"hi"))
    assert safe_extract(ok, tmp_path / "o2", "tar.gz") == [{"name": "f.txt", "bytes": 2}]
    with pytest.raises(AcquisitionError, match="unsupported"):
        safe_extract(ok, tmp_path / "o3", "rar")


def test_budget_and_source_checks(tmp_path):
    assert planned_download_bytes(["HDFS_v1", "BGL"]) < DOWNLOAD_BUDGET_BYTES
    with pytest.raises(AcquisitionError, match="budget"):
        acquire.acquire(["HDFS_v1"], tmp_path, budget=10)
    with pytest.raises(AcquisitionError, match="not a qualified"):
        acquire.acquire(["Thunderbird"], tmp_path)


def test_integrity_mismatch_detected_without_network(tmp_path, monkeypatch):
    src = SOURCES["BGL"]
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / src.filename).write_bytes(b"\x00" * src.size_bytes)  # right size, wrong content -> no download
    with pytest.raises(AcquisitionError, match="integrity"):
        acquire.acquire(["BGL"], tmp_path)


def test_download_size_cap(tmp_path, monkeypatch):
    class R(io.BytesIO):
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
    monkeypatch.setattr(acquire.urllib.request, "urlopen", lambda req, timeout: R(b"x" * 100))
    with pytest.raises(AcquisitionError, match="exceeded"):
        acquire.download("https://example.invalid/f", tmp_path / "f.zip", 10)
    assert not (tmp_path / "f.zip.part").exists()
    assert acquire.download("https://example.invalid/f", tmp_path / "f.zip", 1000) == 100


def test_file_digests(tmp_path):
    p = tmp_path / "f"
    p.write_bytes(b"abc")
    assert file_digests(p) == (hashlib.md5(b"abc").hexdigest(), hashlib.sha256(b"abc").hexdigest())

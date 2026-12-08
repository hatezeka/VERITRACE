"""Bounded, verified acquisition of qualified datasets.

Guarantees:
* the aggregate planned size is checked against DOWNLOAD_BUDGET_BYTES before any request;
* a download that exceeds the declared size is aborted;
* the Zenodo-published MD5 must match, and a SHA-256 is recorded;
* archives are extracted only after every member path is checked (no absolute paths, no "..",
  no links, no devices) and the total uncompressed size is bounded;
* raw data lives under ``data/`` which is excluded from Git by the package .gitignore.

Usage: python -m veritrace_b01.acquire --data-dir data HDFS_v1 BGL
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tarfile
import time
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

from .sources import DOWNLOAD_BUDGET_BYTES, EXTRACTION_BUDGET_BYTES, SOURCES, planned_download_bytes


class AcquisitionError(RuntimeError):
    pass


def file_digests(path: Path) -> tuple[str, str]:
    md5, sha = hashlib.md5(usedforsecurity=False), hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            md5.update(chunk)
            sha.update(chunk)
    return md5.hexdigest(), sha.hexdigest()


def check_member_name(name: str) -> None:
    norm = name.replace("\\", "/")
    p = PurePosixPath(norm)
    if not norm or p.is_absolute() or ".." in p.parts or (p.parts and ":" in p.parts[0]) or "\x00" in norm:
        raise AcquisitionError(f"unsafe archive member path: {name!r}")


def safe_extract(archive: Path, dest: Path, kind: str, budget: int = EXTRACTION_BUDGET_BYTES) -> list[dict]:
    dest.mkdir(parents=True, exist_ok=True)
    members: list[dict] = []
    if kind == "zip":
        with zipfile.ZipFile(archive) as zf:
            infos = zf.infolist()
            total = 0
            for info in infos:
                check_member_name(info.filename)
                mode = (info.external_attr >> 16) & 0o170000
                if mode in (0o120000,):  # symlink
                    raise AcquisitionError(f"symlink member refused: {info.filename}")
                total += info.file_size
            if total > budget:
                raise AcquisitionError(f"uncompressed size {total} exceeds extraction budget {budget}")
            for info in infos:
                if info.is_dir():
                    continue
                target = dest / info.filename
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, target.open("wb") as out:
                    shutil.copyfileobj(src, out, 1 << 20)
                members.append({"name": info.filename, "bytes": info.file_size})
    elif kind == "tar.gz":
        with tarfile.open(archive, "r:gz") as tf:
            infos = tf.getmembers()
            total = 0
            for m in infos:
                check_member_name(m.name)
                if not (m.isfile() or m.isdir()):
                    raise AcquisitionError(f"non-regular member refused: {m.name}")
                total += m.size
            if total > budget:
                raise AcquisitionError(f"uncompressed size {total} exceeds extraction budget {budget}")
            tf.extractall(dest, members=infos, filter="data")
            members = [{"name": m.name, "bytes": m.size} for m in infos if m.isfile()]
    else:
        raise AcquisitionError(f"unsupported archive kind {kind}")
    return members


def download(url: str, target: Path, max_bytes: int) -> int:
    tmp = target.with_suffix(target.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "veritrace-b01-research-client"})
    got = 0
    with urllib.request.urlopen(req, timeout=120) as resp, tmp.open("wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            got += len(chunk)
            if got > max_bytes:
                out.close()
                tmp.unlink(missing_ok=True)
                raise AcquisitionError(f"download exceeded declared size {max_bytes}")
            out.write(chunk)
    os.replace(tmp, target)
    return got


def acquire(names: list[str], data_dir: Path, budget: int = DOWNLOAD_BUDGET_BYTES) -> dict:
    for n in names:
        if n not in SOURCES:
            raise AcquisitionError(f"{n} is not a qualified source")
    planned = planned_download_bytes(names)
    if planned > budget:
        raise AcquisitionError(f"planned download {planned} exceeds budget {budget}")
    raw_dir, ext_dir = data_dir / "raw", data_dir / "extracted"
    raw_dir.mkdir(parents=True, exist_ok=True)
    manifest = {"budgetBytes": budget, "plannedBytes": planned, "datasets": []}
    for n in names:
        src = SOURCES[n]
        target = raw_dir / src.filename
        t0 = time.time()
        reused = target.exists() and target.stat().st_size == src.size_bytes
        if not reused:
            download(src.url, target, src.size_bytes)
        md5, sha = file_digests(target)
        if md5 != src.md5 or target.stat().st_size != src.size_bytes:
            raise AcquisitionError(f"{n}: integrity mismatch md5={md5} size={target.stat().st_size}")
        dest = ext_dir / n
        if dest.exists():
            shutil.rmtree(dest)
        members = safe_extract(target, dest, src.archive)
        manifest["datasets"].append(
            {
                "name": n,
                "datasetId": src.dataset_id,
                "url": src.url,
                "bytes": target.stat().st_size,
                "md5Published": src.md5,
                "md5Observed": md5,
                "sha256Observed": sha,
                "reusedExistingDownload": reused,
                "seconds": round(time.time() - t0, 3),
                "members": members,
            }
        )
    (data_dir / "ACQUISITION_MANIFEST.json").write_text(json.dumps(manifest, indent=2))
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default="data")
    ap.add_argument("names", nargs="+")
    a = ap.parse_args(argv)
    m = acquire(a.names, Path(a.data_dir))
    json.dump(m, sys.stdout, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

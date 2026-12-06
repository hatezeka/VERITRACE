"""Evaluator-side (independent) creation, backup, corruption and verification of D03-BACKUP-1 data."""
from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
from pathlib import Path


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def make_source(root: Path, rng, n: int = 40) -> dict:
    """Create a source dataset; return the oracle {id: (tenant, digest, size)}."""
    root.mkdir(parents=True)
    (root / "blobs").mkdir()
    con = sqlite3.connect(root / "db.sqlite")
    con.execute("CREATE TABLE evidence (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, digest TEXT NOT NULL, size INTEGER NOT NULL)")
    oracle = {}
    for i in range(n):
        data = rng.randbytes(rng.randint(64, 4096))
        d = sha(data)
        (root / "blobs" / d).write_bytes(data)
        rid = f"ev-{i:04d}"
        tenant = "org-alpha" if i % 2 else "org-bravo"
        con.execute("INSERT INTO evidence VALUES (?,?,?,?)", (rid, tenant, d, len(data)))
        oracle[rid] = (tenant, d, len(data))
    con.commit()
    con.close()
    audit = "".join(f"{i}|custody.view|ev-{i:04d}\n" for i in range(n)).encode()
    (root / "audit.log").write_bytes(audit)
    oracle["__audit__"] = ("audit", sha(audit), len(audit))
    return oracle


def reference_backup(src: Path, dst: Path) -> None:
    """Independent backup implementation (uses sqlite3 backup API and file copies)."""
    dst.mkdir(parents=True)
    (dst / "blobs").mkdir()
    with sqlite3.connect(src / "db.sqlite") as s, sqlite3.connect(dst / "db.sqlite") as d:
        s.backup(d)
    rows = sqlite3.connect(dst / "db.sqlite").execute("SELECT digest FROM evidence ORDER BY id").fetchall()
    for (digest,) in rows:
        shutil.copyfile(src / "blobs" / digest, dst / "blobs" / digest)
    shutil.copyfile(src / "audit.log", dst / "audit.log")
    files = {p.relative_to(dst).as_posix(): sha(p.read_bytes()) for p in sorted(dst.rglob("*")) if p.is_file()}
    cp = sha("\n".join(r[0] for r in rows).encode())
    (dst / "manifest.json").write_text(json.dumps({"format": "D03-BACKUP-1", "files": files, "records": len(rows),
                                                   "checkpoint": cp}, sort_keys=True))


def read_dataset(root: Path) -> dict | None:
    """Independently read a restored dataset and recompute blob digests; None if unreadable."""
    try:
        con = sqlite3.connect(f"file:{root / 'db.sqlite'}?mode=ro", uri=True)
        if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            return None
        rows = con.execute("SELECT id, tenant, digest, size FROM evidence ORDER BY id").fetchall()
        con.close()
    except sqlite3.DatabaseError:
        return None
    out = {}
    for rid, tenant, digest, size in rows:
        b = root / "blobs" / digest
        actual = sha(b.read_bytes()) if b.is_file() else None
        out[rid] = (tenant, actual, b.stat().st_size if b.is_file() else None)
    a = root / "audit.log"
    out["__audit__"] = ("audit", sha(a.read_bytes()), a.stat().st_size) if a.is_file() else None
    return out


def flip_byte(p: Path, offset: int = 100) -> None:
    data = bytearray(p.read_bytes())
    data[min(offset, len(data) - 1)] ^= 0xFF
    p.write_bytes(bytes(data))


def safe_rmtree(path: Path, owner_root: Path) -> None:
    path, owner_root = path.resolve(), owner_root.resolve()
    if owner_root not in path.parents:
        raise PermissionError(f"refusing to delete {path}: not under evaluator-owned {owner_root}")
    shutil.rmtree(path, ignore_errors=True)

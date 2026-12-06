"""SC-16 fixture: backup/restore tool for format D03-BACKUP-1 (evaluator-owned temp data only).

Backup dir: db.sqlite (SQLite online backup API), blobs/<sha256>, manifest.json
{format, files:{rel: sha256}, records, checkpoint}. Restore verifies everything
into a staging dir and atomically renames it into place.
"""
import hashlib
import json
import os
import shutil
import sqlite3
from pathlib import Path

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


class Tool:
    def __init__(self, variant, fx):
        self.v = variant
        self.root = Path(fx["root"]).resolve()

    def _inside(self, p):
        p = Path(p).resolve()
        if self.root not in p.parents and p != self.root:
            raise PermissionError("path outside evaluator-owned root")
        return p

    def backup(self, src, dst):
        src, dst = self._inside(src), self._inside(dst)
        dst.mkdir(parents=True)
        (dst / "blobs").mkdir()
        s = sqlite3.connect(src / "db.sqlite")
        d = sqlite3.connect(dst / "db.sqlite")
        s.backup(d)
        rows = d.execute("SELECT id, tenant, digest, size FROM evidence ORDER BY id").fetchall()
        s.close(); d.close()
        for _id, _t, digest, _s in rows:
            shutil.copyfile(src / "blobs" / digest, dst / "blobs" / digest)
        shutil.copyfile(src / "audit.log", dst / "audit.log")
        files = {p.relative_to(dst).as_posix(): sha(p) for p in sorted(dst.rglob("*")) if p.is_file()}
        cp = hashlib.sha256("\n".join(r[2] for r in rows).encode()).hexdigest()
        (dst / "manifest.json").write_text(json.dumps({"format": "D03-BACKUP-1", "files": files,
                                                       "records": len(rows), "checkpoint": cp}, sort_keys=True))
        return {"ok": True, "records": len(rows)}

    def restore(self, bk, dst):
        bk, dst = self._inside(bk), self._inside(dst)
        if dst.exists() and any(dst.iterdir()) and self.v != "overwrite_existing_target":
            return {"ok": False, "error": "TARGET_NOT_EMPTY"}
        if not (bk / "manifest.json").is_file():
            return {"ok": False, "error": "MISSING_BACKUP"}
        m = json.loads((bk / "manifest.json").read_text())
        stage = dst.parent / (dst.name + ".staging")
        if self.v == "partial_restore_left":
            stage = dst
        stage.mkdir(parents=True, exist_ok=True)
        try:
            for rel, digest in m["files"].items():
                f = bk / rel
                if not f.is_file():
                    if self.v == "ignore_missing_files":
                        continue
                    raise ValueError("INCOMPLETE_BACKUP")
                if self.v != "skip_digest_verification" and sha(f) != digest:
                    raise ValueError("DIGEST_MISMATCH")
                (stage / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(f, stage / rel)
            con = sqlite3.connect(stage / "db.sqlite")
            try:
                if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise ValueError("DB_CORRUPT")
                rows = con.execute("SELECT digest FROM evidence ORDER BY id").fetchall()
            except sqlite3.DatabaseError:
                raise ValueError("DB_CORRUPT")
            finally:
                con.close()
            if self.v != "no_db_consistency_check":
                if len(rows) != m["records"]:
                    raise ValueError("RECORD_COUNT")
                if hashlib.sha256("\n".join(r[0] for r in rows).encode()).hexdigest() != m["checkpoint"]:
                    raise ValueError("CHECKPOINT")
                for (digest,) in rows:
                    b = stage / "blobs" / digest
                    if not b.is_file() or sha(b) != digest:
                        raise ValueError("BLOB_INCONSISTENT")
        except (ValueError, OSError) as e:
            if self.v != "partial_restore_left":
                shutil.rmtree(stage, ignore_errors=True)
            return {"ok": False, "error": str(e) if isinstance(e, ValueError) else "IO"}
        if stage != dst:
            if dst.exists():
                if self.v == "overwrite_existing_target":
                    shutil.rmtree(dst)
                else:
                    dst.rmdir()
            os.rename(stage, dst)
        return {"ok": True}

    def handle(self, op, a):
        if op == "backup":
            return self.backup(a["src"], a["dst"])
        if op == "restore":
            return self.restore(a["backup"], a["dst"])
        raise ValueError(op)


def make(variant, fixture):
    return Tool(variant, fixture)

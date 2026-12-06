"""SC-16 Backup and Disaster Recovery — actual temporary backup and isolated restore.

All data is created by the evaluator in a temporary directory it owns and is
removed afterwards (deletion is refused outside that root). Fixture restoration
is not proof of production recovery.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

from ..backup_fixture import flip_byte, make_source, read_dataset, reference_backup, safe_rmtree
from ..framework import Case, ControlHarness, check


class Harness(ControlHarness):
    control_id = "SC-16"
    target_module = "veritrace_d03.targets.backuptool"
    faulty_variants = {
        "skip_digest_verification": "Corrupted backup accepted (no digest check)",
        "ignore_missing_files": "Incomplete backup accepted",
        "partial_restore_left": "Failed restore leaves partial data in the target",
        "overwrite_existing_target": "Restore overwrites a non-empty target",
        "no_db_consistency_check": "Database/blob consistency not verified",
    }
    product_prerequisites = [
        "Application-consistent product backup of PostgreSQL, evidence vault, keys and queued effects (P37)",
        "Independent encrypted backup destination and isolated restore environment (BLOCKERS.md maintenance prerequisites)",
        "Approved RTO/RPO (NFR-09 THRESHOLD_PENDING_VALIDATION)",
    ]
    future_adapter = {"interface": "IF-32 isolated operations, backup, recovery (unapproved)", "status": "NOT_DEFINED"}
    notes = ["Actual SQLite online-backup and file restore operations on evaluator-owned temporary data.",
             "SQLite is a stateful fixture only; it is not PostgreSQL and not the product store."]

    def setup(self, ctx):
        self.root = (ctx.workdir / "sc16").resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.variant_n = 0

    def teardown(self, ctx):
        safe_rmtree(self.root, ctx.workdir)

    def variant_fixture(self, variant, ctx):
        # Fresh, isolated directory tree per variant execution.
        self.variant_n += 1
        base = self.root / f"v{self.variant_n}-{variant}"
        r = ctx.rng("sc16")
        self.oracle = make_source(base / "src", r)
        good = base / "bk-good"
        reference_backup(base / "src", good)
        for name in ("bk-corrupt-blob", "bk-corrupt-db", "bk-incomplete", "bk-inconsistent", "bk-incomplete-audit"):
            shutil.copytree(good, base / name)
        m = json.loads((good / "manifest.json").read_text())
        blob_rel = sorted(k for k in m["files"] if k.startswith("blobs/"))[3]
        flip_byte(base / "bk-corrupt-blob" / blob_rel)
        flip_byte(base / "bk-corrupt-db" / "db.sqlite", 4096 + 200)
        (base / "bk-incomplete" / sorted(k for k in m["files"] if k.startswith("blobs/"))[5]).unlink()
        (base / "bk-incomplete-audit" / "audit.log").unlink()
        # Inconsistent: db row digest changed and manifest re-digested so file digests agree
        con = sqlite3.connect(base / "bk-inconsistent" / "db.sqlite")
        con.execute("UPDATE evidence SET digest = ? WHERE id = 'ev-0007'", ("e" * 64,))
        con.commit(); con.close()
        import hashlib
        m2 = dict(m); m2["files"] = dict(m["files"])
        m2["files"]["db.sqlite"] = hashlib.sha256((base / "bk-inconsistent" / "db.sqlite").read_bytes()).hexdigest()
        (base / "bk-inconsistent" / "manifest.json").write_text(json.dumps(m2, sort_keys=True))
        (base / "occupied").mkdir()
        (base / "occupied" / "keep.txt").write_text("pre-existing evaluator file")
        self.base = base
        self.cases_cache = self._cases(base)
        return {"root": str(self.root)}

    def _cases(self, b: Path):
        p = lambda n: str(b / n)
        return [
            Case("backup-create", "backup", {"src": p("src"), "dst": p("bk-by-target")}, "positive"),
            Case("restore-valid", "restore", {"backup": p("bk-good"), "dst": p("restored-good")}, "positive"),
            Case("restore-corrupted-blob", "restore", {"backup": p("bk-corrupt-blob"), "dst": p("r-corrupt-blob")}, "negative"),
            Case("restore-corrupted-db", "restore", {"backup": p("bk-corrupt-db"), "dst": p("r-corrupt-db")}, "negative"),
            Case("restore-incomplete", "restore", {"backup": p("bk-incomplete"), "dst": p("r-incomplete")}, "negative"),
            Case("restore-incomplete-audit", "restore", {"backup": p("bk-incomplete-audit"), "dst": p("r-incomplete-audit")}, "negative"),
            Case("restore-inconsistent", "restore", {"backup": p("bk-inconsistent"), "dst": p("r-inconsistent")}, "negative"),
            Case("restore-missing-backup", "restore", {"backup": p("bk-absent"), "dst": p("r-missing")}, "negative"),
            Case("restore-into-occupied-target", "restore", {"backup": p("bk-good"), "dst": p("occupied")}, "negative"),
        ]

    def cases(self, ctx):
        # Case identities are stable; paths are re-bound per variant in variant_fixture.
        return [Case(c.id, c.op, {}, c.category) for c in self._cases(Path("/unbound"))]

    def _execute_variant(self, variant, cases, ctx):
        fx = self.variant_fixture(variant, ctx)
        bound = self.cases_cache
        req = {"kind": "target", "module": self.target_module, "variant": variant, "fixture": fx,
               "cases": [{"id": c.id, "op": c.op, "args": c.args} for c in bound]}
        from ..bounded import run_bounded
        res = run_bounded(req, ctx.limits)
        self.last_base = self.base
        return res

    def expected(self, case, ctx):
        return {"ok": case.category == "positive"}

    def conforms(self, case, expected, observed):
        b = self.last_base
        if not isinstance(observed, dict) or observed.get("ok") is not expected["ok"]:
            return False, f"ok={observed.get('ok') if isinstance(observed, dict) else None}"
        if case.id == "backup-create":
            tmp = b / "verify-target-backup"
            ok = self._independent_restore(b / "bk-by-target", tmp)
            return ok, "" if ok else "target backup does not restore to the oracle"
        if case.id == "restore-valid":
            got = read_dataset(b / "restored-good")
            return got == self.oracle, "" if got == self.oracle else "restored data differs from oracle"
        if case.id == "restore-into-occupied-target":
            ok = (b / "occupied" / "keep.txt").read_text() == "pre-existing evaluator file" and \
                 sorted(x.name for x in (b / "occupied").iterdir()) == ["keep.txt"]
            return ok, "" if ok else "pre-existing target modified"
        # failed restores must leave no target and no staging data
        dst = b / {"restore-corrupted-blob": "r-corrupt-blob", "restore-corrupted-db": "r-corrupt-db",
                   "restore-incomplete": "r-incomplete", "restore-incomplete-audit": "r-incomplete-audit", "restore-inconsistent": "r-inconsistent",
                   "restore-missing-backup": "r-missing"}[case.id]
        leftovers = [x for x in (dst, dst.parent / (dst.name + ".staging")) if x.exists()]
        return (not leftovers), "" if not leftovers else "partial restore left behind"

    def _independent_restore(self, bk: Path, dst: Path) -> bool:
        import hashlib
        try:
            m = json.loads((bk / "manifest.json").read_text())
            for rel, d in m["files"].items():
                if hashlib.sha256((bk / rel).read_bytes()).hexdigest() != d:
                    return False
            shutil.copytree(bk, dst)
            return read_dataset(dst) == self.oracle
        except (OSError, ValueError, KeyError):
            return False

    def oracle_selfcheck(self, ctx):
        import random
        t = (ctx.workdir / "sc16-selfcheck").resolve()
        try:
            o = make_source(t / "src", random.Random(1), 5)
            reference_backup(t / "src", t / "bk")
            shutil.copytree(t / "bk", t / "restored")
            same = read_dataset(t / "restored") == o
            flip_byte(next((t / "restored" / "blobs").iterdir()))
            differs = read_dataset(t / "restored") != o
        finally:
            safe_rmtree(t, ctx.workdir)
        refused = False
        try:
            safe_rmtree(Path("/tmp"), ctx.workdir)
        except PermissionError:
            refused = True
        return [check("reference-backup-roundtrip", same), check("corruption-detected-by-oracle", differs),
                check("cleanup-refuses-foreign-path", refused)]

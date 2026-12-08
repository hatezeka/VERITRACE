#!/usr/bin/env python3
"""Stage an isolated, integrated product candidate from a product tree plus the MEC06 component.

Steps (nothing outside --out is modified):

1. copy the repository working tree (``--repo``; product tests read ``docs/``) to ``--out`` (no .git, caches);
2. optionally apply other patches first (``--pre-patch``, e.g. F04-INT-01) to check ordering conflicts;
3. apply MEC06-INT-01..03 with ``git apply`` (refuses fuzz; any conflict stops the run);
4. vendor ``vt_mec06`` into ``product/src/vt_mec06`` (byte copy, digests recorded);
5. place candidate schema C01 as the next free migration number ``NNNN_collectors_vault.sql`` and record the
   digests of every pre-existing migration before and after, proving published identities are unchanged.

Prints a JSON report. Exit 0 on success, 2 on a patch conflict, 3 on a migration identity change.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
PATCHES = ["MEC06-INT-01_intake_stream_epoch_scope.patch", "MEC06-INT-02_forensics_hardened_original_read.patch",
           "MEC06-INT-03_api_mount_routes.patch", "MEC06-INT-04_mec05_upgrade_tests_head_agnostic.patch"]
_MIG = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def migrations(product: Path) -> dict[str, str]:
    d = product / "src" / "veritrace" / "migrations"
    return {p.name: sha(p) for p in sorted(d.iterdir()) if _MIG.match(p.name)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True, type=Path, help="repository root containing product/ and docs/")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--pre-patch", action="append", default=[], type=Path)
    a = ap.parse_args(argv)
    out = a.out.resolve()
    if out.exists():
        print(f"refusing to overwrite {out}", file=sys.stderr)
        return 64
    out.mkdir(parents=True)
    shutil.copytree(a.repo, out, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".pytest_cache", "node_modules"))
    before = migrations(out / "product")
    report = {"repo_source": str(a.repo.resolve()), "applied": [], "vendored": {}, "migrations_before": before}
    for pp in [*a.pre_patch, *(HERE / "patches" / n for n in PATCHES)]:
        r = subprocess.run(["git", "apply", "--check", "--verbose", str(pp)], cwd=out, capture_output=True, text=True)
        if r.returncode != 0:
            report["conflict"] = {"patch": pp.name, "stderr": r.stderr[-2000:]}
            print(json.dumps(report, indent=2))
            return 2
        subprocess.run(["git", "apply", str(pp)], cwd=out, check=True)
        report["applied"].append({"patch": pp.name, "sha256": sha(pp)})
    dst = out / "product" / "src" / "vt_mec06"
    shutil.copytree(HERE / "src" / "vt_mec06", dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    report["vendored"] = {str(p.relative_to(dst)): sha(p) for p in sorted(dst.rglob("*.py"))}
    nxt = max(int(_MIG.match(n).group(1)) for n in before) + 1
    mig = out / "product" / "src" / "veritrace" / "migrations" / f"{nxt:04d}_collectors_vault.sql"
    header = (f"-- VERITRACE migration {nxt:04d} (MEC06): collectors, admission observations, asset context, vault "
              f"records.\n-- Staged from components/mec06/sql/MEC06_C01_collectors_vault.sql "
              f"(sha256 {sha(HERE / 'sql' / 'MEC06_C01_collectors_vault.sql')}). Forward-only.\n")
    mig.write_text(header + (HERE / "sql" / "MEC06_C01_collectors_vault.sql").read_text())
    after = migrations(out / "product")
    report["new_migration"] = {"name": mig.name, "sha256": sha(mig)}
    report["migrations_unchanged"] = all(after.get(k) == v for k, v in before.items())
    print(json.dumps(report, indent=2))
    return 0 if report["migrations_unchanged"] else 3


if __name__ == "__main__":
    raise SystemExit(main())

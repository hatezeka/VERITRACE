#!/usr/bin/env python3
"""Targeted mutation check for MEC06 security-relevant decisions.

Each mutant disables one guard in a temporary copy of ``vt_mec06``; the MEC06 suite is then run against the copy
(``VT_MEC06_SRC``). A mutant is KILLED when the suite fails. Writes a JSON result to --out.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
MUTANTS = [
    ("M01", "envelope.py", 'if jcs.canonicalize_value(obj) != canonical:', 'if False:', "non-canonical envelope accepted"),
    ("M02", "envelope.py", "Ed25519PublicKey.from_public_bytes(public_key).verify(signature, DOMAIN + canonical)",
     "None", "signature not verified"),
    ("M03", "sequence.py", "    if sequence > expected:\n", "    if False:\n", "gap not recorded"),
    ("M04", "sequence.py", "        if view.accepted_by_seq[sequence] == digest:", "        if True:",
     "conflicting bytes treated as duplicate"),
    ("M05", "sequence.py", "    if new_epoch_no in view.epochs or (view.epochs and new_epoch_no <= max(view.epochs)):",
     "    if False:", "epoch number reuse allowed"),
    ("M06", "collectors.py", "        if tenant_id != str(p.tenant_id):", "        if False:",
     "envelope tenant not bound to session tenant"),
    ("M07", "collectors.py", 'if enr is None or str(enr["principal_id"]) != str(p.principal_id):', "if enr is None:",
     "enrollment not bound to session principal"),
    ("M08", "collectors.py", "            if staged.sha256 != sub.payload_sha256 or staged.size != sub.payload_size:",
     "            if False:", "payload not bound to signed digest"),
    ("M09", "collectors.py", '            if proposer and str(proposer["principal_id"]) == str(p.principal_id):',
     "            if False:", "collector may authorize its own restart"),
    ("M10", "vault_io.py", "        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dir_fd)",
     "        fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dir_fd)", "final link followed"),
    ("M11", "vault_io.py", "    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC",
     "    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC", "intermediate link followed"),
    ("M12", "vault_io.py", "    if not stat.S_ISREG(st.st_mode):\n        os.close(fd)", "    if False:\n        os.close(fd)",
     "special file read"),
    ("M13", "vault_io.py", "        if h.digest() != staged.sha256 or n != staged.size:", "        if False:",
     "existing different object accepted as published"),
    ("M14", "vault.py", "        if expected_sha256 is not None and expected_sha256 != digest.hex():", "        if False:",
     "read not bound to granted version"),
    ("M15", "spool.py", '    if not isinstance(receipt, dict):\n        return False, "RECEIPT_NOT_OBJECT"',
     '    return True, "MATCH"', "spool settles on a non-matching receipt"),
    ("M16", "collectors.py", '            if str(p.principal_id) in (str(e["requested_by"]), str(e["principal_id"])):',
     "            if False:", "self-approval of enrollment (app layer; DB CHECK must still hold)"),
    ("M17", "vault_io.py", "    if outcome == \"CREATED\":\n                os.fchmod(fh.fileno(), 0o400)",
     "    if False:\n                pass", "published original left writable"),
]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args(argv)
    results = []
    for mid, fname, old, new, desc in MUTANTS:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "src"
            shutil.copytree(HERE / "src", dst, ignore=shutil.ignore_patterns("__pycache__"))
            f = dst / "vt_mec06" / fname
            src = f.read_text()
            if src.count(old) != 1:
                results.append({"id": mid, "file": fname, "status": "NOT_APPLIED", "description": desc})
                continue
            f.write_text(src.replace(old, new))
            env = dict(os.environ, VT_MEC06_SRC=str(dst))
            r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "tests"],
                               cwd=HERE, env=env, capture_output=True, text=True, timeout=900)
            killer = next((ln for ln in r.stdout.splitlines() if ln.startswith("FAILED")), None)
            results.append({"id": mid, "file": fname, "description": desc,
                            "status": "KILLED" if r.returncode != 0 else "SURVIVED", "killed_by": killer})
        print(results[-1], flush=True)
    a.out.write_text(json.dumps({"schema": "veritrace.mec06-mutation/v1", "mutants": results,
                                 "killed": sum(r["status"] == "KILLED" for r in results),
                                 "total": len(results)}, indent=2))
    return 0 if all(r["status"] == "KILLED" for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())

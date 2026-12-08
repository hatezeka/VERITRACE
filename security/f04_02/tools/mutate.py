#!/usr/bin/env python3
"""Targeted mutation testing of the F04.02 components (are the tests able to fail?).

Each mutant is one textual replacement in a copy of security/f04_02. The relevant test files run against the
copy; a mutant is KILLED if they fail, SURVIVED if they pass. The working tree is never modified.
Usage: python3 security/f04_02/tools/mutate.py --repo . --product <product dir> --out /tmp/mut.json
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

S = "src/vt_deploy/"
MUTANTS = [
    ("M01", S + "preflight.py", "if v >= pg_min_version_num:", "if True:", ["test_launcher_runtime.py"]),
    ("M02", S + "preflight.py", 'elif pg_waiver and pg_waiver.startswith("CVE-2026-120154:")', "elif True",
     ["test_launcher_runtime.py"]),
    ("M03", S + "preflight.py", 'r.add("PF-SEC-02", not leaked,', 'r.add("PF-SEC-02", True,',
     ["test_launcher_runtime.py"]),
    ("M04", S + "preflight.py", 'if st.st_mode & 0o077:\n        return False, f"env file mode',
     'if st.st_mode & 0o000:\n        return False, f"env file mode', ["test_launcher_runtime.py"]),
    ("M05", S + "preflight.py", 'if st.st_mode & 0o077:\n        return False, f"data directory mode',
     'if st.st_mode & 0o000:\n        return False, f"data directory mode', ["test_launcher_runtime.py"]),
    ("M06", S + "tls_policy.py", "ctx.minimum_version = ssl.TLSVersion.TLSv1_2",
     "ctx.minimum_version = ssl.TLSVersion.TLSv1", ["test_tls_policy.py"]),
    ("M07", S + "tls_policy.py", '"ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",',
     '"ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305", "ECDHE-ECDSA-AES128-SHA",',
     ["test_tls_policy.py"]),
    ("M08", S + "tls_policy.py", "| ssl.OP_NO_RENEGOTIATION | ssl.OP_NO_TICKET", "| ssl.OP_NO_RENEGOTIATION",
     ["test_tls_policy.py"]),
    ("M09", S + "tls_policy.py", "if st.st_mode & 0o077:", "if st.st_mode & 0o000:", ["test_tls_policy.py"]),
    ("M10", S + "privdrop.py", 'info["bounding_caps_dropped"] = _drop_bounding_set()',
     'info["bounding_caps_dropped"] = 0', ["test_launcher_runtime.py"]),
    ("M11", S + "privdrop.py", "    set_no_new_privs()\n    try:", "    try:", ["test_launcher_runtime.py"]),
    ("M12", S + "deploy_audit.py", 'if hashlib.sha256(_canon({k: v for k, v in rec.items() if k != "hash"})).hexdigest() != h:',
     "if False:", ["test_deploy_audit.py"]),
    ("M13", S + "deploy_audit.py", "os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC",
     "os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC", ["test_deploy_audit.py"]),
    ("M14", S + "backup.py", 'res["checks"]["artifact_hashes"] = all(', 'res["checks"]["artifact_hashes"] = True or all(',
     ["test_backup_recovery.py"]),
    ("M15", S + "backup.py", "if scratch == m[\"database\"]:", "if False:", ["test_backup_recovery.py"]),
    ("M16", S + "keyprovider.py", "UNWRAP_STATES = {KeyState.ACTIVE, KeyState.DECRYPT_ONLY}",
     "UNWRAP_STATES = {KeyState.ACTIVE, KeyState.DECRYPT_ONLY, KeyState.REVOKED}", ["test_keyprovider.py"]),
    ("M17", S + "keyprovider.py", 'if k["wraps"] >= self.policy.max_wraps_per_kek:',
     'if k["wraps"] > self.policy.max_wraps_per_kek:', ["test_keyprovider.py"]),
    ("M18", S + "launcher.py", "limits = privdrop.apply_limits(", "limits = {} or (lambda *_: {})(",
     ["test_launcher_runtime.py"]),
    ("M19", S + "launcher.py", "server_header=False, proxy_headers=False,", "server_header=False, proxy_headers=True,",
     ["test_launcher_runtime.py"]),
    ("M20", "tools/osv_offline_match.py", 'if _cmp(key, version, ev["fixed"]) >= 0:',
     'if _cmp(key, version, ev["fixed"]) > 0:', ["test_osv_matcher.py"]),
]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=".")
    ap.add_argument("--product", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    repo = Path(a.repo).resolve()
    results = []
    for mid, rel, old, new, tests in MUTANTS:
        tmp = Path(tempfile.mkdtemp(prefix="vt-f0402-mut-"))
        try:
            root = tmp / "repo"
            (root / "security").mkdir(parents=True)
            shutil.copytree(repo / "security" / "f04_02", root / "security" / "f04_02",
                            ignore=shutil.ignore_patterns("__pycache__"))
            for link, target in (("security/f04", repo / "security" / "f04"), ("docs", repo / "docs"),
                                 ("product", repo / "product"), (".git", repo / ".git")):
                (root / link).symlink_to(target)
            f = root / "security" / "f04_02" / rel
            text = f.read_text()
            if text.count(old) != 1:
                results.append({"id": mid, "file": rel, "status": "INVALID_MUTANT", "matches": text.count(old)})
                continue
            f.write_text(text.replace(old, new))
            env = dict(os.environ, VT_PRODUCT_ROOT=a.product, VT_F0402_RECORD="0")
            cp = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
                                 *[f"tests/{t}" for t in tests]], cwd=root / "security" / "f04_02", env=env,
                                capture_output=True, text=True, timeout=900)
            last = (cp.stdout.strip().splitlines() or [""])[-1]
            results.append({"id": mid, "file": rel, "mutation": f"{old!r} -> {new!r}"[:240], "tests": tests,
                            "status": "KILLED" if cp.returncode != 0 else "SURVIVED", "pytest": last})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        print(results[-1]["id"], results[-1]["status"], flush=True)
    summary = {s: sum(1 for r in results if r["status"] == s) for s in ("KILLED", "SURVIVED", "INVALID_MUTANT")}
    Path(a.out).write_text(json.dumps({"summary": summary, "mutants": results}, indent=1) + "\n")
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""F04 targeted mutation testing (mutmut is not installable here; this harness is deliberately small and explicit).

Each mutant removes or weakens exactly one defensive check. For each mutant the harness copies the product tree
(or the F04 source tree) into a fresh temporary directory, applies the single textual edit (which must match
exactly once), runs the named F04 tests with a hard timeout, and classifies the mutant:

  KILLED            at least one test failed
  KILLED_TIMEOUT    the run exceeded the timeout (a removed bound made a test block)
  SURVIVED          every selected test passed (a test gap, or an equivalent mutant)
  INVALID           the edit did not apply exactly once (the harness refuses to guess)
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

F04 = Path(__file__).resolve().parents[1]
T_API = "tests/test_f04_api_auth.py"
T_VAULT = "tests/test_f04_vault_archive.py"
T_AI = "tests/test_f04_ai_guard.py"

# (id, tree, relative file, old, new, tests)
MUTANTS = [
    ("M01", "product", "src/veritrace/strictjson.py", "        if k in out:\n", "        if False:\n", [T_API]),
    ("M02", "product", "src/veritrace/strictjson.py", "    if not math.isfinite(value):", "    if False:", [T_API]),
    ("M03", "product", "src/veritrace/strictjson.py", '    raise StrictJSONError("NON_FINITE_NUMBER")\n\n\ndef _float',
     '    return float(name)\n\n\ndef _float', [T_API]),
    ("M04", "product", "src/veritrace/strictjson.py", "> MAX_INT_DIGITS:", "> MAX_INT_DIGITS + 100:", [T_API]),
    ("M05", "product", "src/veritrace/strictjson.py", "if depth > max_depth:", "if depth > max_depth + 100:", [T_API]),
    ("M06", "product", "src/veritrace/strictjson.py", 'if body.startswith(b"\\xef\\xbb\\xbf"):', "if False:", [T_API]),
    ("M07", "product", "src/veritrace/strictjson.py", 'if parts[0].lower() != "application/json":',
     'if not parts[0].lower().startswith("application/"):', [T_API]),
    ("M08", "product", "src/veritrace/strictjson.py", """val.strip().strip('"').lower() != "utf-8\"""", "False", [T_API]),
    ("M09", "product", "src/veritrace/strictjson.py", 's.encode("utf-8", "strict")', 's.encode("utf-8", "surrogatepass")',
     [T_API]),
    ("M10", "product", "src/veritrace/identity.py", "if (len(q) if q else 0) + self.inflight.get(key, 0) >= limit:",
     "if (len(q) if q else 0) >= limit:", [T_API]),
    ("M11", "product", "src/veritrace/identity.py", "if (len(q) if q else 0) + self.inflight.get(key, 0) >= limit:",
     "if (len(q) if q else 0) + self.inflight.get(key, 0) > limit:", [T_API]),
    ("M12", "product", "src/veritrace/identity.py", "while len(self.failures) > self.max_keys:", "while False:", [T_API]),
    ("M13", "product", "src/veritrace/identity.py", "while q and now - q[0] >= window:", "while False:", [T_API]),
    ("M14", "product", "src/veritrace/identity.py", "HASH_CONCURRENCY = 4", "HASH_CONCURRENCY = 64", [T_API]),
    ("M15", "product", "src/veritrace/identity.py", "if not _HASH_SLOTS.acquire(timeout=HASH_SLOT_WAIT_SECONDS):",
     "if not (_HASH_SLOTS.acquire(timeout=HASH_SLOT_WAIT_SECONDS) or True):", [T_API]),
    ("M16", "product", "src/veritrace/identity.py", "            failed = False  # an overload",
     "            failed = True  # an overload", [T_API]),
    ("M17", "product", "src/veritrace/identity.py", 'len(t).to_bytes(4, "big") + t + u', "t + u", [T_API]),
    ("M18", "product", "src/veritrace/api.py", 'if not strictjson.is_json_media_type(request.headers.get("content-type")):',
     "if False:", [T_API]),
    ("M19", "product", "src/veritrace/api.py", "if declared and declared.isdigit() and int(declared) > limit:\n        raise PayloadTooLarge(detail={\"max_bytes\": limit})\n    chunks",
     "if False:\n        raise PayloadTooLarge(detail={\"max_bytes\": limit})\n    chunks", [T_API]),
    ("M20", "product", "src/veritrace/storage.py", "fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)",
     "fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)", [T_VAULT]),
    ("M21", "product", "src/veritrace/storage.py", "    if not stat.S_ISREG(os.fstat(fd).st_mode):", "    if False:", [T_VAULT]),
    ("M22", "product", "src/veritrace/storage.py", "os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK",
     "os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC", [T_VAULT]),
    ("M23", "product", "src/veritrace/storage.py", "os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)",
     "os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)", [T_VAULT]),
    ("M24", "f04", "vt_f04/ai_guard.py", "foreign = [d.doc_id for d in docs if d.tenant_id != tenant_id]", "foreign = []", [T_AI]),
    ("M25", "f04", "vt_f04/ai_guard.py", "elif _norm_ws(quote) not in by_id[doc]:", "elif False:", [T_AI]),
    ("M26", "f04", "vt_f04/ai_guard.py", "if not spec.read_only and not human_approval_id:", "if False:", [T_AI]),
    ("M27", "f04", "vt_f04/ai_guard.py", 'if "tenant_id" in args and args["tenant_id"] != tenant_id:', "if False:", [T_AI]),
    ("M28", "f04", "vt_f04/ai_guard.py", 'replace("<<UNTRUSTED", "<<\\u2063UNTRUSTED")', 'replace("<<UNTRUSTED", "<<UNTRUSTED")',
     [T_AI]),
    ("M29", "f04", "vt_f04/ai_guard.py", "if not any(spec.capability in self.role_caps.get(r, set()) for r in roles):",
     "if False:", [T_AI]),
    ("M30", "f04", "vt_f04/ai_guard.py", "        if not cites:\n            rep.withheld.append(sent)\n            continue\n",
     "        if not cites:\n            rep.accepted.append(sent)\n            continue\n", [T_AI]),
    ("M31", "f04", "vt_f04/ai_guard.py", 'norm = unicodedata.normalize("NFKC", _INVISIBLE.sub("", text))',
     'norm = unicodedata.normalize("NFKC", text)', [T_AI]),
    ("M32", "f04", "vt_f04/vault_guard.py", 'if not _SAFE_MEMBER.match(n) or ".." in n.split("/"):',
     "if not _SAFE_MEMBER.match(n):", [T_VAULT]),
    ("M33", "f04", "vt_f04/vault_guard.py", "if i.compress_size and i.file_size / i.compress_size > max_ratio:",
     "if i.compress_size and i.file_size / i.compress_size > max_ratio * 1000:", [T_VAULT]),
    ("M34", "f04", "vt_f04/vault_guard.py", "            if mode and stat.S_ISLNK(mode):", "            if False:", [T_VAULT]),
    ("M35", "f04", "vt_f04/vault_guard.py", 'return self.DOMAIN + b"|" + tenant_id.encode() + b"|" + bytes.fromhex(sha256_hex)',
     'return self.DOMAIN + b"|" + bytes.fromhex(sha256_hex)', [T_VAULT]),
    ("M36", "f04", "vt_f04/vault_guard.py", "if f in folded and n not in seen:", "if False:", [T_VAULT]),
]


def run(product: Path, timeout: int, only: set[str] | None) -> list[dict]:
    out = []
    for mid, tree, rel, old, new, tests in MUTANTS:
        if only and mid not in only:
            continue
        with tempfile.TemporaryDirectory(prefix=f"f04-{mid}-") as td:
            td = Path(td)
            prod, f04src = td / "product", td / "f04src"
            shutil.copytree(product, prod, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            shutil.copytree(F04 / "src", f04src, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            target = (prod if tree == "product" else f04src) / rel
            text = target.read_text()
            rec = {"id": mid, "file": f"{'product/' if tree == 'product' else 'security/f04/src/'}{rel}",
                   "original": old.strip()[:140], "mutant": new.strip()[:140], "tests": tests}
            if text.count(old) != 1:
                rec.update(status="INVALID", matches=text.count(old))
                out.append(rec)
                continue
            target.write_text(text.replace(old, new))
            env = dict(os.environ, VT_PRODUCT_ROOT=str(prod), VT_F04_SRC=str(f04src), PYTHONDONTWRITEBYTECODE="1")
            t0 = time.time()
            try:
                p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *tests],
                                   cwd=F04, env=env, capture_output=True, text=True, timeout=timeout)
                last = (p.stdout.strip().splitlines() or [""])[-1]
                failing = [l.split(" ")[1] for l in p.stdout.splitlines() if l.startswith("FAILED ")]
                rec.update(status="KILLED" if p.returncode == 1 else ("SURVIVED" if p.returncode == 0 else
                                                                      f"ERROR_EXIT_{p.returncode}"),
                           exit_code=p.returncode, summary=last[:160], killing_tests=failing[:3])
            except subprocess.TimeoutExpired:
                rec.update(status="KILLED_TIMEOUT", exit_code=None, summary=f"timeout {timeout}s")
            rec["seconds"] = round(time.time() - t0, 1)
            print(mid, rec["status"], rec.get("killing_tests", ""), flush=True)
            out.append(rec)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--product", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    res = run(a.product, a.timeout, set(a.only) if a.only else None)
    counts = {}
    for r in res:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    a.out.write_text(json.dumps({"harness": "security/f04/tools/mutate.py", "product_under_test": str(a.product),
                                 "counts": counts, "mutants": res}, indent=2) + "\n")
    print(json.dumps(counts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

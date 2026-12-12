"""Copy VS Code fixture records into docs/evidence/VSCODE/<WP>/ of a worktree (or --out-rel DIR), with SUMMARY.json
and SHA256SUMS.

    py -3.14 -B harness/publish_evidence.py --wp WP1 --worktree PATH LABEL [LABEL ...] [--extra FILE ...]

Records are copied byte-for-byte (they hold no host paths, credentials or private evidence: fixture outputs are
synthetic and namespace-local). SUMMARY.json is derived from them. SHA256SUMS covers every file in the directory
except itself (recursively), so README.md must be written before this runs (or rerun after editing it).

--frontend DIR copies a host frontend run directory (frontend_run.sh output) into a subdirectory of the same name.
Those outputs hold absolute host paths; the host home prefix is replaced by <HOST_HOME> and nothing else changes.
SANITIZATION.json in that subdirectory records, per file, the raw sha256, the published sha256 and the number of
replacements, so a holder of the raw run can check that nothing other than the prefix changed.
"""

import argparse
import hashlib
import json
import re
import shutil
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE.parent
SEP = rb"(?:\\\\|\\|/)"  # JSON-escaped backslash pair, single backslash or slash
HOST_HOME = re.compile(rb"(?:[A-Za-z]:|/mnt/[a-z]|/[a-z])" + SEP + rb"Users" + SEP + rb"nistr", re.IGNORECASE)
RESIDUE = re.compile(rb"users" + SEP + rb"nistr", re.IGNORECASE)


def copy_frontend(src, out):
    dest = out / src.name
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir()
    record = {"source": "frontend_run.sh output (host)", "replacement": "<HOST_HOME>", "files": {}}
    for f in sorted(src.iterdir()):
        if not f.is_file():
            raise SystemExit(f"unexpected entry {f}")
        raw = f.read_bytes()
        clean, n = HOST_HOME.subn(b"<HOST_HOME>", raw)
        if RESIDUE.search(clean):
            raise SystemExit(f"host path residue in {f}")
        (dest / f.name).write_bytes(clean)
        record["files"][f.name] = {"rawSha256": hashlib.sha256(raw).hexdigest(),
                                   "publishedSha256": hashlib.sha256(clean).hexdigest(), "replacements": n}
    (dest / "SANITIZATION.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(dest.name, sum(v["replacements"] for v in record["files"].values()), "host-path replacements")


def status(v):
    return v.get("status") if isinstance(v, dict) else v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--wp", required=True)
    ap.add_argument("--worktree", required=True, type=Path)
    ap.add_argument("--extra", action="append", default=[], type=Path, help="additional file copied as-is")
    ap.add_argument("--frontend", action="append", default=[], type=Path, help="host frontend run directory")
    ap.add_argument("--out-rel", default=None,
                    help="output directory relative to the worktree (default docs/evidence/VSCODE/<WP>)")
    ap.add_argument("labels", nargs="*")
    a = ap.parse_args()
    out = a.worktree / (a.out_rel or f"docs/evidence/VSCODE/{a.wp}")
    out.mkdir(parents=True, exist_ok=True)
    summary = []
    for label in a.labels:
        src = next((RUNS / "evidence").glob(f"*/{label}.json"))
        rec = json.loads(src.read_text(encoding="utf-8"))
        shutil.copyfile(src, out / src.name)
        results = rec.get("results") or {}
        cases = results.get("cases") or {}
        counts = Counter(status(v) for v in cases.values())
        summary.append({
            "label": label, "campaign": rec.get("campaign"), "suite": rec.get("suite"),
            "candidateCommit": rec.get("candidateCommit"), "productTree": rec.get("productTree"),
            "f04Commit": rec.get("f04Commit"), "targets": rec.get("targets"), "environment": rec.get("environment"),
            "deselected": rec.get("deselected"), "status": rec.get("status"), "exitCode": rec.get("exitCode"),
            "collected": len(cases), "counts": dict(counts),
            "nonPass": {k: (v.get("summary") if isinstance(v, dict) else v) for k, v in cases.items()
                        if status(v) != "PASS"},
            "e2eSummary": results.get("e2eSummary"),
            "readinessRegistry": ((results.get("readiness") or {}).get("dependencies") or {}).get("registry")
            if isinstance(results.get("readiness"), dict) else None,
            "upstreamKind": (results.get("upstreamPins") or {}).get("upstreamKind")
            if isinstance(results.get("upstreamPins"), dict) else None,
            "versions": rec.get("versions"), "startedUtc": rec.get("startedUtc"),
            "completedUtc": rec.get("completedUtc"), "genuineOperations": rec.get("genuineOperations"),
            "externalOperations": rec.get("externalOperations"), "scope": rec.get("scope"),
            "harnessDigests": rec.get("harnessDigests"), "record": src.name,
            "recordSha256": hashlib.sha256(src.read_bytes()).hexdigest()})
    for extra in a.extra:
        shutil.copyfile(extra, out / extra.name)
    for front in a.frontend:
        copy_frontend(front, out)
    if summary:
        (out / "SUMMARY.json").write_text(json.dumps({"workPackage": a.wp, "runs": summary}, indent=2) + "\n",
                                          encoding="utf-8", newline="\n")
    files = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
    lines = [f"{hashlib.sha256((out / n).read_bytes()).hexdigest()}  {n}" for n in files if n != "SHA256SUMS"]
    (out / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    for s in summary:
        print(s["label"], s["status"], s["collected"], s["counts"], list(s["nonPass"])[:4])
    print(out)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Build CLAIM_EVIDENCE_MATRIX.csv from VERIFIED_CLAIMS_REGISTER.json and verify every evidence path.

Each evidence entry names a branch alias and a path. The alias resolves to an exact
commit in the register's branch_refs. The script checks with `git cat-file -e` that
the file exists at that commit, so the matrix cannot cite a file that is absent.

Usage (from the repository root, after fetching the referenced commits):
  python3 -I docs/commercialization/model/build_claim_matrix.py \
      docs/commercialization/VERIFIED_CLAIMS_REGISTER.json docs/commercialization/CLAIM_EVIDENCE_MATRIX.csv
Exit 0 when every path resolves, 1 otherwise.
"""
import csv
import json
import subprocess
import sys


def commit_of(ref_value):
    return ref_value.split("@")[-1]


def exists(commit, path):
    r = subprocess.run(["git", "cat-file", "-e", f"{commit}:{path}"], capture_output=True)
    return r.returncode == 0


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    reg = json.load(open(argv[1], encoding="utf-8"))
    refs = reg["branch_refs"]
    rows, missing = [], []
    for c in reg["claims"]:
        for ev in c["evidence"]:
            commit = commit_of(refs[ev["ref"]])
            ok = exists(commit, ev["path"])
            if not ok:
                missing.append((c["id"], ev["ref"], ev["path"]))
            rows.append({
                "claim_id": c["id"],
                "class": c["class"],
                "report_use": c["report_use"],
                "evidence_status": c["evidence_status"],
                "branch_ref": refs[ev["ref"]],
                "path": ev["path"],
                "path_verified_in_git": "yes" if ok else "NO",
                "claim": c["claim"],
                "qualifier": c["qualifier"],
            })
    with open(argv[2], "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print(json.dumps({"claims": len(reg["claims"]), "evidence_rows": len(rows), "missing": missing}))
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

"""Read-only qualification of published reference commits (identity, ancestry, published evidence digests).

Uses `git cat-file`, `git merge-base --is-ancestor` and `git show` on docs/cloud
published records only. It never checks out branches and never reads evaluation
data, holdout material or B03-EVAL-3 artefacts.
"""
from __future__ import annotations

import hashlib
import subprocess

from .catalog import pins, repo_root

REFERENCES = [
    {"package": "C", "commit": "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "branch": "research/veritrace-mathematics",
     "record": "docs/cloud/package-c/PACKAGE_C_CUMULATIVE_HANDOFF.md",
     "claimed": "1,193 tests; 76 PASS / 2 PARTIAL", "published": "1,193 tests (589+245+359); 76/2 after C03 publication reclassification (75/3 at review)"},
    {"package": "B01", "commit": "800250447c86967e711d4b4567a7fdda19d49846", "branch": "research/veritrace-ml",
     "record": "docs/cloud/package-b/b01/B01_PUBLICATION_RECORD.md",
     "claimed": "112 tests; 28 PASS / 2 PARTIAL", "published": "112 tests (93+19); 28/2 (B01-16, B01-26)"},
    {"package": "B02", "commit": "0326e45d7c8f8890481ac0e22102191027b1074c", "branch": "research/veritrace-nlp",
     "record": "docs/cloud/package-b/b02/B02_PUBLICATION_RECORD.md",
     "claimed": "412 tests; 25 PASS / 5 PARTIAL", "published": "412 tests (134+278); 25/5 (corrected from 24/6)"},
    {"package": "B03", "commit": "8f69be1a5da6fe73ef46114d6f62912f1ac5cae9", "branch": "research/veritrace-llm",
     "record": "docs/cloud/package-b/b03/B03_01_CORRECTION_PUBLICATION_RECORD.md",
     "claimed": "348 tests; 47/47 mutants; 23 PASS / 7 PARTIAL", "published": "348 tests; 47/47 (pre-commit working-tree run); 23/7 B03.01 tally"},
    {"package": "A", "commit": "25e2f4cb1f4e4f5a7f584fdad79c97e4aef4a8e4", "branch": "feature/veritrace-frontend",
     "record": "docs/cloud/package-a/a04/A04_PUBLICATION_RECORD.md",
     "claimed": "960 functional executions; 135 PASS / 14 PARTIAL", "published": "960 = 499 Vitest + 461 Playwright; 135/14 of 149"},
    {"package": "D01", "commit": "d9cf9f6be93987403505fb8195ddc8d611214b82", "branch": "claude/nice-dirac-5rvncf",
     "record": "docs/cloud/package-d/d01/D01_PUBLICATION_RECORD.md",
     "claimed": "197 tests; 67/67 faults; 24/24 mutants; 33 PASS / 1 PARTIAL", "published": "confirmed (33/1 after publication, 32/2 at engineering)"},
    {"package": "D02", "commit": "a5db5bdf5f2714149a639dceedc87f16fea3ce04", "branch": "claude/kind-franklin-cn3oby",
     "record": "docs/cloud/package-d/d02/D02_PUBLICATION_RECORD.md",
     "claimed": "106 tests; 106/106 faults; 34/34 mutants; 429/425/4; 38 PASS / 2 PARTIAL", "published": "confirmed (34/34 is round 3)"},
]


def _git(*args) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo_root()), *args], capture_output=True, timeout=60)


def qualify() -> list[dict]:
    base = pins()["baselineCommit"]
    out = []
    for r in REFERENCES:
        typ = _git("cat-file", "-t", r["commit"]).stdout.decode().strip()
        anc = _git("merge-base", "--is-ancestor", base, r["commit"]).returncode == 0
        remote = _git("rev-parse", "--verify", "-q", f"refs/remotes/origin/{r['branch']}").stdout.decode().strip()
        rec = _git("show", f"{r['commit']}:{r['record']}")
        out.append({**r, "objectType": typ or "MISSING", "baselineIsAncestor": anc,
                    "remoteBranchHead": remote or None, "remoteHeadMatches": remote == r["commit"],
                    "recordSha256": hashlib.sha256(rec.stdout).hexdigest() if rec.returncode == 0 else None,
                    "evidenceClass": "HISTORICAL_PUBLISHED_EVIDENCE",
                    "qualified": typ == "commit" and anc and rec.returncode == 0,
                    "note": "Historical published figures are restated, not re-executed. Package inventories are separate and not one integrated suite."})
    return out

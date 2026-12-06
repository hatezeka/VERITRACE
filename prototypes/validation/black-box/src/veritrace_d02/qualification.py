"""Qualification of published reference evidence (read-only git object access).

Verifies the immutable identity of each published package commit, that it descends from the
canonical baseline, that its changes stay inside its own package paths, and records the published
headline findings D02 preserves. Nothing is checked out, merged or rerun as a campaign.
"""
from __future__ import annotations

import hashlib
import io
import subprocess
import tarfile
from pathlib import Path

from .catalog import BASELINE_COMMIT, repo_root

PUBLISHED = {
    "Package C": {"commit": "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "branch": "research/veritrace-mathematics",
                  "owned": ["docs/cloud/package-c/", "prototypes/mathematical-engines/"]},
    "Package B01": {"commit": "800250447c86967e711d4b4567a7fdda19d49846", "branch": "research/veritrace-ml",
                    "owned": ["docs/cloud/package-b/b01/", "prototypes/artificial-intelligence/b01-ml/"]},
    "Package B02": {"commit": "0326e45d7c8f8890481ac0e22102191027b1074c", "branch": "research/veritrace-nlp",
                    "owned": ["docs/cloud/package-b/b02/", "prototypes/artificial-intelligence/b02-nlp/"]},
    "Package B03 (verified)": {"commit": "be676d6a07d8e78bfb733041643b4283e16acf7d", "branch": None,
                               "owned": ["docs/cloud/package-b/b03/", "prototypes/artificial-intelligence/b03-llm-rag/"]},
    "Package B03.01": {"commit": "caf6a234d919c4e4903a6d996808624818ddcba4", "branch": "research/veritrace-llm",
                       "owned": ["docs/cloud/package-b/b03/", "prototypes/artificial-intelligence/b03-llm-rag/"]},
    "Package A": {"commit": "25e2f4cb1f4e4f5a7f584fdad79c97e4aef4a8e4", "branch": "feature/veritrace-frontend",
                  "owned": ["docs/cloud/package-a/", "prototypes/frontend/"]},
    "Package D01": {"commit": "d9cf9f6be93987403505fb8195ddc8d611214b82", "branch": "claude/nice-dirac-5rvncf",
                    "owned": ["docs/cloud/package-d/d01/", "prototypes/validation/scientific/"]},
}

PRESERVED_FINDINGS = {
    "Package D01": ["12 validated experiment harnesses", "197 passing tests per interpreter", "67/67 deliberate faults detected",
                    "24/24 mutants killed", "528/529 reference-engine agreement (OD-JCS-1)", "33 PASS / 1 PARTIAL (per directive)",
                    "all 12 formal experiments BLOCKED"],
    "Package B03.01": ["9/36 false answers on unanswerable queries", "5/54 malformed outputs",
                       "wrong-entity answer classified SUFFICIENT_EVIDENCE (F-B0301-01)",
                       "valid citations did not establish semantic correctness"],
    "Package A": ["PKG-0016: 65-node proof for size-8 tree; browser UNRESOLVED (BOUND_EXCEEDED) vs Package C FAILED_INVALID",
                  "PKG-0013: different trusted-reference inputs; not an equivalent-input comparison"],
    "Package B01": ["v1 abstention defect (D-B01-01) and experimental v2 correction; holdout not reopened"],
    "Package C": ["OD-JCS-1 integer admission above 2^53 unresolved", "OD-ED-1 Ed25519 key policy unresolved",
                  "OD-G-* graph and custody decisions open"],
}


def _git(*args: str, binary: bool = False):
    out = subprocess.run(["git", *args], cwd=repo_root(), capture_output=True, check=False)
    if out.returncode != 0:
        return None
    return out.stdout if binary else out.stdout.decode().strip()


def qualify() -> dict:
    results = {}
    for name, info in PUBLISHED.items():
        c = info["commit"]
        typ = _git("cat-file", "-t", c)
        rec = {"commit": c, "objectType": typ, "present": typ == "commit"}
        if typ == "commit":
            rec["tree"] = _git("rev-parse", f"{c}^{{tree}}")
            rec["subject"] = _git("log", "-1", "--format=%s", c)
            rec["descendsFromBaseline"] = subprocess.run(
                ["git", "merge-base", "--is-ancestor", BASELINE_COMMIT, c], cwd=repo_root()).returncode == 0
            changed = (_git("diff", "--name-only", BASELINE_COMMIT, c) or "").splitlines()
            outside = [p for p in changed if not any(p.startswith(o) for o in info["owned"])]
            rec["changedFiles"] = len(changed)
            rec["changesOutsideOwnedPaths"] = outside
            if info["branch"]:
                tip = _git("rev-parse", f"refs/remotes/origin/{info['branch']}")
                rec["remoteTip"] = tip
                rec["matchesRemoteTip"] = tip == c
        rec["preservedFindings"] = PRESERVED_FINDINGS.get(name, [])
        rec["rerunHere"] = False
        results[name] = rec
    b03 = results.get("Package B03.01", {})
    if b03.get("present"):
        b03["descendsFromVerifiedB03"] = subprocess.run(
            ["git", "merge-base", "--is-ancestor", PUBLISHED["Package B03 (verified)"]["commit"], b03["commit"]],
            cwd=repo_root()).returncode == 0
        b03["note"] = ("B03.01 tip is the B03.01 publication; no later evidence-grounding correction commit is "
                       "present on the remote branch. Findings are preserved as not corrected.")
    qualified = all(r.get("present") and r.get("descendsFromBaseline") and not r.get("changesOutsideOwnedPaths")
                    for r in results.values())
    return {"qualified": qualified, "baseline": BASELINE_COMMIT, "packages": results}


def extract_package_c(dest_root: Path) -> Path | None:
    """Read-only extraction of the Package C engine sources at the pinned commit via ``git archive``."""
    commit = PUBLISHED["Package C"]["commit"]
    dest = dest_root / f"pkgc-{commit[:12]}"
    marker = dest / ".tree"
    tree = _git("rev-parse", f"{commit}:prototypes/mathematical-engines/src")
    if tree is None:
        return None
    if marker.is_file() and marker.read_text() == tree:
        return dest / "prototypes/mathematical-engines/src"
    data = _git("archive", "--format=tar", commit, "prototypes/mathematical-engines/src", binary=True)
    if data is None:
        return None
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        tf.extractall(dest, filter="data")
    marker.write_text(tree)
    return dest / "prototypes/mathematical-engines/src"


def package_c_tree_digest(src: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(src.rglob("*.py")):
        h.update(str(p.relative_to(src)).encode() + b"\0" + p.read_bytes())
    return h.hexdigest()

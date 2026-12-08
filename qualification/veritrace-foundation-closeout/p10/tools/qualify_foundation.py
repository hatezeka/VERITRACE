#!/usr/bin/env python3
"""VERITRACE foundation clean-checkout qualification (P10 candidate).

Standard library only. Read-only: the script never writes inside the repository
unless --out points there, never contacts a network and never executes
repository code.

Usage (from a clean checkout):
    python3 -I qualification/veritrace-foundation-closeout/p10/tools/qualify_foundation.py \
        --repo . --out /tmp/foundation-qualification.json

Exit status: 0 when no check FAILs, 1 when any check FAILs, 64 on usage error.
Every expected denominator below cites the canonical record it comes from, so a
changed register is reported, never silently accepted.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

BASELINE_COMMIT = "28968c9e35f5a7b7231825e94e3bf8bea0950558"

# Expected canonical denominators and the record each one is taken from.
EXPECTED = {
    "roadmap.phases": (40, "ENGINEERING_ROADMAP.json phaseNamespace P01-P40"),
    "roadmap.v00.phases": (10, "MASTER_ARCHITECTURE_V3.0.json versions V0.0"),
    "requirements": (63, "P02.00 report: 63 P01 requirements preserved"),
    "requirements.competition_mandatory": (13, "OFFICIAL_REQUIREMENTS_REGISTER.json flags (P01/P02 preserved)"),
    "requirements.internal_mandatory": (48, "OFFICIAL_REQUIREMENTS_REGISTER.json flags (P01/P02 preserved)"),
    "requirements.open_questions": (11, "P02.00 report: 11 questions reviewed"),
    "requirements.source_conflicts": (4, "P02.00 report: four P01 reconciliation entries"),
    "modules": (24, "P02.00 report: 24 module references"),
    "capabilities": (67, "P07.00 report: 67 capabilities"),
    "module_contracts": (24, "P07.00 report: 24 module contracts"),
    "workflows": (25, "P07.00 report: 25 workflows"),
    "epics": (24, "P08.00 report: 24 epics"),
    "stories": (104, "P08.00 report: 104 stories"),
    "scenarios": (465, "P08.00 report: 465 planned behavioral scenarios"),
    "security_controls": (20, "SECURITY_CONTROL_CATALOG.json (P05.01 approved catalog)"),
    "black_box_scenarios": (18, "MASTER_ARCHITECTURE_V3.0.json GATE-06 BB-01-18"),
    "experiments": (12, "MASTER_ARCHITECTURE_V3.0.json GATE-05 EXP-01-12"),
    "release_gates": (7, "DEFINITION_OF_DONE.md: canonical seven release gates"),
    "genuine_integrations": (3, "MASTER_ARCHITECTURE_V3.0.json requiredGenuineIntegrations"),
    "blocked_register.issues": (36, "BLOCKED_STORIES_REGISTER.json (P08.00)"),
    "design_decisions": (8, "PRODUCT_SPECIFICATION.md PD-01..PD-08"),
}

SECRET_PATTERNS = {
    "pem_private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "slack_token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "generic_assignment": re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key|private[_-]?key)\s*[:=]\s*['\"][^'\"\s]{8,}['\"]"),
}
# SHA-256 fingerprints of the ten public, well-known Foundry/Anvil development private keys
# (default mnemonic, accounts 0-9), stored as fingerprints so this tool does not itself carry the
# keys. Any 64-hex token in tracked text whose SHA-256 (of its lowercase hex) matches is a leaked
# laboratory signer.
ANVIL_DEV_KEY_FINGERPRINTS = {
    "bc1a50966c9e6486bc4ebf880b51611a2a97fcb8e7a6976e9b81a9e3e8ca0e3c",
    "8335c55334821eefd4334369ff9c04a8594f161013cf9d87f58802d87297837e",
    "b26ab6529d20ebebb4192256f202984754f785481c64b1a1aed58cac93b3617e",
    "64034b44c579b335ab5e85debbfe72789e970138cc8d296799c3833a2a8525fb",
    "4d3e46eec8244d1d106f866ee48994f6176705298aee1b8426b2ad2529eb454b",
    "0aedba9d586f34f95cf1f0d54926f62e8a078ce2ca593be73ab27a87d3ff9c5d",
    "28e543d3753fc9d14c658ebef20b76a3b5f8e7d78667baf27832ceb3bea01bdf",
    "f070994a8599478580678f2b9482c5f02bb3de0647281e8efae183669425808a",
    "38e69fdd19aefeb4adf56312f10e62c30274997835173c7006308323ad7db506",
    "967f21586cdf1248a862f2cfb330099701c942c2c7a7537c54f7ec48f8556505",
}
HEX64 = re.compile(r"(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{64})(?![0-9a-fA-F])")
TEXT_SUFFIXES = {".md", ".json", ".jsonl", ".csv", ".py", ".mjs", ".js", ".ts", ".yaml", ".yml",
                 ".txt", ".ps1", ".sh", ".cs", ".csproj", ".diff", ".bib", ".toml", ".lock", ".example", ""}


class Checks:
    def __init__(self) -> None:
        self.items: list[dict] = []

    def add(self, cid: str, title: str, status: str, detail, evidence=None) -> None:
        assert status in {"PASS", "FAIL", "WARN", "NOT_PRESENT", "INFO"}
        self.items.append({"id": cid, "title": title, "status": status, "detail": detail,
                           **({"evidence": evidence} if evidence is not None else {})})

    def summary(self) -> dict:
        return dict(Counter(i["status"] for i in self.items))


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                          text=True).stdout.strip()


def load(repo: Path, rel: str):
    with open(repo / rel, encoding="utf-8") as fh:
        return json.load(fh)


def expect(checks: Checks, key: str, observed: int) -> None:
    want, source = EXPECTED[key]
    checks.add(f"DEN-{key}", f"Denominator {key}", "PASS" if observed == want else "FAIL",
               {"expected": want, "observed": observed, "source": source})


def check_git(repo: Path, checks: Checks) -> dict:
    head = git(repo, "rev-parse", "HEAD")
    branch = git(repo, "rev-parse", "--abbrev-ref", "HEAD")
    status = git(repo, "status", "--porcelain", "--untracked-files=all")
    try:
        subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", BASELINE_COMMIT, "HEAD"],
                       check=True, capture_output=True)
        ancestry = True
    except subprocess.CalledProcessError:
        ancestry = False
    checks.add("GIT-01", "Baseline commit is an ancestor of HEAD", "PASS" if ancestry else "FAIL",
               {"baseline": BASELINE_COMMIT, "head": head, "branch": branch})
    checks.add("GIT-02", "Working tree is clean (no modified or untracked files)",
               "PASS" if not status else "FAIL", {"entries": status.splitlines()[:50]})
    return {"head": head, "branch": branch, "tree": git(repo, "rev-parse", "HEAD^{tree}")}


def check_json(repo: Path, checks: Checks, tracked: list[str]) -> None:
    bad = []
    n_json = n_jsonl = 0
    for rel in tracked:
        p = repo / rel
        if rel.endswith(".json"):
            n_json += 1
            try:
                with open(p, encoding="utf-8") as fh:
                    json.load(fh)
            except Exception as exc:  # noqa: BLE001
                bad.append({"path": rel, "error": str(exc)[:200]})
        elif rel.endswith(".jsonl"):
            n_jsonl += 1
            with open(p, encoding="utf-8") as fh:
                for ln, line in enumerate(fh, 1):
                    if line.strip():
                        try:
                            json.loads(line)
                        except Exception as exc:  # noqa: BLE001
                            bad.append({"path": rel, "line": ln, "error": str(exc)[:200]})
                            break
    checks.add("FMT-01", "All tracked JSON and JSONL files parse", "PASS" if not bad else "FAIL",
               {"json": n_json, "jsonl": n_jsonl, "failures": bad})


def check_registers(repo: Path, checks: Checks) -> dict:
    road = load(repo, "docs/architecture/ENGINEERING_ROADMAP.json")
    arch = load(repo, "docs/architecture/MASTER_ARCHITECTURE_V3.0.json")
    reqs = load(repo, "docs/requirements/OFFICIAL_REQUIREMENTS_REGISTER.json")
    caps = load(repo, "docs/product/PRODUCT_CAPABILITY_REGISTER.json")
    mods = load(repo, "docs/product/MODULE_FUNCTIONAL_CONTRACTS.json")
    wfs = load(repo, "docs/product/WORKFLOW_REGISTER.json")
    epics = load(repo, "docs/product/EPIC_REGISTER.json")
    stories = load(repo, "docs/product/USER_STORY_REGISTER.json")
    scen = load(repo, "docs/product/STORY_BEHAVIORAL_SCENARIOS.json")
    sc = load(repo, "docs/security/SECURITY_CONTROL_CATALOG.json")
    bb = load(repo, "docs/testing/BLACK_BOX_SCENARIO_CATALOG.json")
    exp = load(repo, "docs/research/SCIENTIFIC_EXPERIMENT_CATALOG.json")
    blocked = load(repo, "docs/product/BLOCKED_STORIES_REGISTER.json")
    graph = load(repo, "docs/product/STORY_DEPENDENCY_GRAPH.json")

    R = reqs["requirements"]
    expect(checks, "roadmap.phases", len(road["phases"]))
    v00 = next(v for v in arch["versions"] if v["id"] == "V0.0")
    expect(checks, "roadmap.v00.phases", len(v00["phases"]))
    expect(checks, "requirements", len(R))
    expect(checks, "requirements.competition_mandatory", sum(1 for r in R if r["competition_mandatory"]))
    expect(checks, "requirements.internal_mandatory", sum(1 for r in R if r["internal_mandatory"]))
    expect(checks, "requirements.open_questions", len(reqs["open_questions"]))
    expect(checks, "requirements.source_conflicts", len(reqs["source_conflicts"]))
    expect(checks, "modules", len(reqs["modules"]))
    expect(checks, "capabilities", len(caps["capabilities"]))
    expect(checks, "module_contracts", len(mods["contracts"]))
    expect(checks, "workflows", len(wfs["workflows"]))
    expect(checks, "epics", len(epics["epics"]))
    expect(checks, "stories", len(stories["stories"]))
    expect(checks, "scenarios", len(scen["scenarios"]))
    expect(checks, "security_controls", len(sc["controls"]))
    expect(checks, "black_box_scenarios", len(bb["scenarios"]))
    expect(checks, "experiments", len(exp["experiments"]))
    expect(checks, "release_gates", len(arch["releaseGates"]))
    expect(checks, "genuine_integrations", len(arch["requiredGenuineIntegrations"]))
    expect(checks, "blocked_register.issues", len(blocked["issues"]))
    expect(checks, "design_decisions", sum(1 for i in blocked["issues"] if i["kind"] == "P07_DESIGN_DECISION"))

    # Referential integrity between the linked P07/P08 views.
    req_ids = {r["requirement_id"] for r in R}
    cap_ids = {c["id"] for c in caps["capabilities"]}
    wf_ids = {w["id"] for w in wfs["workflows"]}
    sc_ids = {c["id"] for c in sc["controls"]}
    bb_ids = {s["id"] for s in bb["scenarios"]}
    exp_ids = {e["id"] for e in exp["experiments"]}
    story_ids = {s["id"] for s in stories["stories"]}
    scen_by_id = {s["id"]: s for s in scen["scenarios"]}
    gate_ids = {g["id"] for g in arch["releaseGates"]}
    problems = defaultdict(list)
    for s in stories["stories"]:
        for sid in s["preliminaryScenarioIds"]:
            if sid not in scen_by_id:
                problems["scenario_missing"].append((s["id"], sid))
            elif scen_by_id[sid]["storyId"] != s["id"]:
                problems["scenario_story_mismatch"].append((s["id"], sid))
        for rid in s["relatedRequirementIds"]:
            if rid not in req_ids:
                problems["requirement_missing"].append((s["id"], rid))
        for cid in s["relatedCapabilityIds"] + s["supportingCapabilityIds"]:
            if cid not in cap_ids:
                problems["capability_missing"].append((s["id"], cid))
        for wid in s["workflowIds"]:
            if wid not in wf_ids:
                problems["workflow_missing"].append((s["id"], wid))
        for gid in s["releaseGateIds"]:
            if gid not in gate_ids:
                problems["gate_missing"].append((s["id"], gid))
        fe = s["requiredFutureEvidence"]
        for e in fe.get("experimentIds", []):
            if e not in exp_ids:
                problems["experiment_missing"].append((s["id"], e))
        for b in fe.get("blackBoxIds", []):
            if b not in bb_ids:
                problems["blackbox_missing"].append((s["id"], b))
        for d in s["storyDependencies"] if isinstance(s["storyDependencies"], list) else []:
            did = d if isinstance(d, str) else d.get("storyId") or d.get("id")
            if did and did.startswith("US-") and did not in story_ids:
                problems["story_dependency_missing"].append((s["id"], did))
    orphan_scen = [k for k, v in scen_by_id.items() if v["storyId"] not in story_ids]
    if orphan_scen:
        problems["orphan_scenarios"] = orphan_scen
    for c in sc["controls"]:
        for rid in c.get("requirements", []):
            if rid not in req_ids:
                problems["control_requirement_missing"].append((c["id"], rid))
    for b in bb["scenarios"]:
        for cid in b.get("controls", []):
            if cid not in sc_ids:
                problems["blackbox_control_missing"].append((b["id"], cid))
        for e in b.get("experiments", []):
            if e not in exp_ids:
                problems["blackbox_experiment_missing"].append((b["id"], e))
    checks.add("REF-01", "Story, scenario, requirement, capability, workflow, gate, control, BB and EXP references resolve",
               "PASS" if not problems else "FAIL", {k: v[:20] for k, v in problems.items()} or "all resolve")

    # Dependency graph must remain acyclic (P08 VALID_AFTER_DOCUMENTARY_DAG_CHECK).
    adj = defaultdict(list)
    for e in graph["blockingEdges"]:
        adj[e["storyOrPhase"]].append(e["dependsOn"])
    color: dict[str, int] = {}
    cycle: list[str] = []

    def dfs(n: str, stack: list[str]) -> bool:
        color[n] = 1
        for m in adj.get(n, []):
            if color.get(m) == 1:
                cycle.extend(stack + [n, m])
                return True
            if color.get(m) is None and dfs(m, stack + [n]):
                return True
        color[n] = 2
        return False

    sys.setrecursionlimit(10000)
    acyclic = not any(color.get(n) is None and dfs(n, []) for n in list(adj))
    checks.add("REF-02", "Story dependency graph blocking edges are acyclic", "PASS" if acyclic else "FAIL",
               {"nodes": len(graph["nodes"]), "blockingEdges": len(graph["blockingEdges"]),
                "nonBlockingRelationships": len(graph["nonBlockingRelationships"]), "cycle": cycle[:20]})
    p09_edge = any(e["storyOrPhase"] == "P09" and e["dependsOn"] == "P04" for e in graph["blockingEdges"])
    checks.add("REF-03", "Canonical P09 -> P04 prerequisite edge preserved", "PASS" if p09_edge else "FAIL",
               {"edge": "P09 dependsOn P04", "present": p09_edge})

    # CSV traceability views parse and reference known identifiers.
    csv_problems = []
    for rel in ["docs/requirements/REQUIREMENTS_TRACEABILITY_MATRIX.csv",
                "docs/product/STORY_REQUIREMENTS_TRACEABILITY.csv",
                "docs/product/STORY_PHASE_ALLOCATION.csv"]:
        try:
            with open(repo / rel, encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            if not rows:
                csv_problems.append({"path": rel, "error": "empty"})
        except Exception as exc:  # noqa: BLE001
            csv_problems.append({"path": rel, "error": str(exc)[:200]})
    checks.add("REF-04", "Traceability CSV views parse", "PASS" if not csv_problems else "FAIL",
               csv_problems or "3/3 parse")

    scen_counts = Counter(s["category"] for s in scen["scenarios"])
    return {
        "scenarioCategories": dict(sorted(scen_counts.items())),
        "storyReadiness": dict(Counter(s["readinessStatus"] for s in stories["stories"])),
        "roadmapV00Status": {p["id"]: p["status"] for p in road["phases"] if p["version"] == "V0.0"},
    }


LINK_RE = re.compile(r"\]\(([^)\s]+)\)")


def check_links(repo: Path, checks: Checks, tracked: list[str]) -> None:
    broken = []
    total = 0
    tracked_set = set(tracked)
    for rel in tracked:
        if not rel.endswith(".md"):
            continue
        text = (repo / rel).read_text(encoding="utf-8", errors="replace")
        for target in LINK_RE.findall(text):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
                continue
            path = target.split("#", 1)[0]
            if not path:
                continue
            total += 1
            resolved = os.path.normpath(os.path.join(os.path.dirname(rel), path))
            if resolved not in tracked_set and not (repo / resolved).is_dir():
                broken.append({"from": rel, "to": target})
    # Targets excluded by .gitignore on purpose (official artifacts with unverified redistribution
    # rights, browser screenshots with third-party visuals, *.log) are reported separately.
    ignored, other = [], []
    for b in broken:
        target = os.path.normpath(os.path.join(os.path.dirname(b["from"]), b["to"].split("#", 1)[0]))
        rc = subprocess.run(["git", "-C", str(repo), "check-ignore", "-q", "--no-index", target],
                            capture_output=True).returncode
        (ignored if rc == 0 else other).append({**b, "resolved": target})
    checks.add("LNK-01", "Relative Markdown links resolve to tracked files (excluding deliberately ignored targets)",
               "PASS" if not other else "FAIL",
               {"relativeLinks": total, "broken": other[:50], "brokenCount": len(other)})
    checks.add("LNK-02", "Links to deliberately git-ignored artifacts (must be supplied out of band)", "INFO",
               {"count": len(ignored), "targets": sorted({b["resolved"] for b in ignored})})


HASH_ROW = re.compile(r"^\|\s*([CTG])\s*\|\s*\[[^\]]+\]\(\.\./official/([^)]+)\)\s*\|[^|]*\|[^|]*\|\s*`([0-9A-Fa-f]{64})`")


def check_official(repo: Path, checks: Checks) -> None:
    reg = (repo / "docs/governance/SOURCE_REGISTER.md").read_text(encoding="utf-8")
    rows = [HASH_ROW.match(line) for line in reg.splitlines()]
    rows = [m for m in rows if m]
    results = []
    for m in rows:
        sid, name, digest = m.group(1), m.group(2), m.group(3).lower()
        p = repo / "docs/official" / name
        if p.is_file():
            got = hashlib.sha256(p.read_bytes()).hexdigest()
            results.append({"id": sid, "file": name, "status": "MATCH" if got == digest else "MISMATCH",
                            "expected": digest, "observed": got})
        else:
            results.append({"id": sid, "file": name, "status": "NOT_PRESENT", "expected": digest})
    if any(r["status"] == "MISMATCH" for r in results):
        status = "FAIL"
    elif all(r["status"] == "MATCH" for r in results) and len(results) == 3:
        status = "PASS"
    else:
        status = "NOT_PRESENT"
    checks.add("SRC-01", "Official artifacts C, T, G match the source register (when supplied)", status,
               {"registered": len(results), "results": results,
                "note": "docs/official is gitignored; supply the files out of band to execute this check"})


DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


def check_locks(repo: Path, checks: Checks) -> None:
    detail = {}
    status = "PASS"
    lock = load(repo, "infrastructure/compellio/config/image-lock.json")
    text = json.dumps(lock)
    digests = sorted(set(DIGEST_RE.findall(text)))
    detail["image-lock.json"] = {"sha256Digests": len(digests)}
    if not digests:
        status = "FAIL"
    for rel in ["infrastructure/compellio/native-lab/registry-packages.lock.json",
                "infrastructure/compellio/native-lab/bcbcti-packages.lock.json",
                "infrastructure/compellio/native-lab/explorer-packages.lock.json"]:
        d = load(repo, rel)
        flat = json.dumps(d)
        hashes = len(re.findall(r'"(?:contentHash|integrity|sha512|sha256)"', flat))
        detail[rel.rsplit("/", 1)[1]] = {"bytes": (repo / rel).stat().st_size, "hashFields": hashes}
        if hashes == 0:
            status = "FAIL"
    for rel in ["infrastructure/compellio/native-lab/toolchain.json",
                "infrastructure/compellio/native-lab/integrated-toolchain.json"]:
        d = load(repo, rel)
        detail[rel.rsplit("/", 1)[1]] = {"sha256Values": len(re.findall(r"[0-9a-fA-F]{64}", json.dumps(d)))}
    checks.add("DEP-01", "Pinned image digests and package lock integrity fields present", status, detail)


def check_secrets(repo: Path, checks: Checks, tracked: list[str]) -> None:
    hits = []
    scanned = 0
    for rel in tracked:
        p = repo / rel
        if p.suffix.lower() not in TEXT_SUFFIXES or p.stat().st_size > 5_000_000:
            continue
        scanned += 1
        text = p.read_text(encoding="utf-8", errors="replace")
        for name, rx in SECRET_PATTERNS.items():
            for m in rx.finditer(text):
                hits.append({"path": rel, "pattern": name, "offset": m.start()})
        for m in HEX64.finditer(text):
            if hashlib.sha256(m.group(1).lower().encode()).hexdigest() in ANVIL_DEV_KEY_FINGERPRINTS:
                hits.append({"path": rel, "pattern": "anvil_dev_private_key", "offset": m.start()})
    checks.add("SEC-01", "No private keys, tokens, credentials or Anvil development keys in tracked text",
               "PASS" if not hits else "FAIL", {"filesScanned": scanned, "hits": hits[:50], "hitCount": len(hits)})


def manifest(repo: Path, tracked: list[str]) -> dict:
    h = hashlib.sha256()
    for rel in sorted(tracked):
        data = (repo / rel).read_bytes()
        h.update(rel.encode() + b"\0" + hashlib.sha256(data).hexdigest().encode() + b"\n")
    return {"files": len(tracked), "manifestSha256": h.hexdigest()}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--out", required=True)
    ap.add_argument("--exclude-prefix", action="append", default=[],
                    help="tracked path prefix excluded from content checks (e.g. the qualification package itself)")
    args = ap.parse_args()
    repo = Path(args.repo).resolve()
    if not (repo / ".git").exists():
        print("not a git checkout", file=sys.stderr)
        return 64
    checks = Checks()
    ident = check_git(repo, checks)
    tracked_all = git(repo, "ls-files").splitlines()
    tracked = [t for t in tracked_all if not any(t.startswith(p) for p in args.exclude_prefix)]
    check_json(repo, checks, tracked)
    facts = check_registers(repo, checks)
    check_links(repo, checks, tracked)
    check_official(repo, checks)
    check_locks(repo, checks)
    check_secrets(repo, checks, tracked_all)
    result = {
        "record": "P10_FOUNDATION_CLEAN_CHECKOUT_QUALIFICATION",
        "tool": "qualify_foundation.py",
        "python": sys.version.split()[0],
        "identity": ident,
        "contentScope": {"trackedFiles": len(tracked_all), "contentChecked": len(tracked),
                         "excludedPrefixes": args.exclude_prefix},
        "foundationManifest": manifest(repo, tracked),
        "facts": facts,
        "summary": checks.summary(),
        "checks": checks.items,
    }
    out = Path(args.out)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"summary": result["summary"], "out": str(out)}))
    return 1 if any(c["status"] == "FAIL" for c in checks.items) else 0


if __name__ == "__main__":
    sys.exit(main())

"""Canonical source access with hash pinning.

The harness reads the canonical black-box catalog and related registers directly from the
repository (read-only) and refuses to treat a changed file as canonical unless its SHA-256 matches
the pin recorded at baseline 28968c9e (AGENTS.md: verify the source hash before relying on a
changed artifact).
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

BASELINE_COMMIT = "28968c9e35f5a7b7231825e94e3bf8bea0950558"

PINS = {
    "docs/testing/BLACK_BOX_SCENARIO_CATALOG.json": "adc3886ec47ee7d84fddd5d9be8de2bec7262244484027b978b12590214ada8d",
    "docs/research/SCIENTIFIC_EXPERIMENT_CATALOG.json": "d7a2d081978a67c398ffde8480af3a96196c906e7c1d7763b5c7e106bba28d37",
    "docs/architecture/ENGINEERING_ROADMAP.json": "73f1aea9e0d65d3bc46f619f842a95aaed93b15dad5fa1598bdb8ebbf26919b9",
    "docs/security/SECURITY_CONTROL_CATALOG.json": "5532526e6c058e39fb51c9950df6e33f129553b470ece8d9435465565faa95a0",
    "docs/product/PRODUCT_CAPABILITY_REGISTER.json": "f1ab1c5eb5a0b1a15e26ac8b2e63d1451d7877fb47ce09c776a2ef63e2fe47f1",
    "docs/product/USER_STORY_REGISTER.json": "82fb086b931e77a1f80d3260193077d08bbefc5760b1d9a6f45789399f6b47f2",
    "docs/product/ROLE_CAPABILITY_MATRIX.csv": "42fa308abb062e8f30fdabb06d6e5bf5ce602eeaad2163bced9e968f9e931e9a",
    "docs/product/STATE_MACHINE_SPECIFICATION.md": "678e80f562d3e1fd30abde2383674687934abee60db8482959a308c00eb81624",
    "docs/product/INDEPENDENT_VERIFIER_SPECIFICATION.md": "b0efcb16ae48b7dd5b66ec65f50642afd3a83dfc7162d3124c000c2aa8a8b73c",
    "docs/product/INTERNAL_INTERFACE_SPECIFICATION.md": "6cd196c6397e9f4bbde7a9304b10dbad95b4fa04de9b996acc89c8c5811e7e0d",
    "docs/product/MODULE_FUNCTIONAL_CONTRACTS.json": "72b2b4f2ed0ef0bc92a2a810f9cfb3e1b1aa82bc81454f2ec1d534f0c9c78a19",
    "docs/product/PRODUCT_SPECIFICATION.md": "58fddfbc43d641f6b866339ef2d30744162b7d0256e544464f56e0bbe1d3fa1c",
    "docs/product/EVIDENCE_LIFECYCLE_SPECIFICATION.md": "8ddf9b8ee6a564dc3875721aa177e0eba395d3800090c946a3e77471cac0550f",
    "docs/product/STORY_BEHAVIORAL_SCENARIOS.json": "17f978a14bf222d57a40d6feaf8c7a072173ab181350fe8d4445640fc6866662",
    "docs/product/DEFINITION_OF_DONE.md": "bbacbe53ebc44b03747cc086e987b5ee8600acebb6d4ef0a231be03574de231a",
    "docs/architecture/MASTER_ARCHITECTURE_V3.0.md": "0c57ea07951419000fd74bfb1c9d7e05ca4ad108fd12e6a3e08659ba72041b1e",
    "docs/requirements/OFFICIAL_REQUIREMENTS_REGISTER.json": "dc670b8483b81a39901012fdb8eb8e494ca083f87abd49e165d256f38a84c795",
    "docs/integrations/CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION.md": "b2ae613cf3fc653520e658461f71ab3354fc05f9b611d2f075e311307aa0c616",
}

CATALOG_PATH = "docs/testing/BLACK_BOX_SCENARIO_CATALOG.json"
SCENARIO_IDS = tuple(f"BB-{i:02d}" for i in range(1, 19))


class SourceError(RuntimeError):
    pass


def repo_root() -> Path:
    here = Path(__file__).resolve()
    for p in here.parents:
        if (p / "AGENTS.md").is_file() and (p / "docs").is_dir():
            return p
    raise SourceError("repository root not found")


def read_pinned(rel: str) -> bytes:
    data = (repo_root() / rel).read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    if PINS.get(rel) != actual:
        raise SourceError(f"canonical source {rel} hash {actual} does not match pin {PINS.get(rel)}")
    return data


def verify_pins() -> dict:
    out = {}
    for rel, pin in PINS.items():
        p = repo_root() / rel
        actual = hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None
        out[rel] = {"pin": pin, "actual": actual, "match": actual == pin}
    return {"ok": all(v["match"] for v in out.values()), "count": len(out), "documents": out}


@lru_cache(maxsize=1)
def black_box_catalog() -> dict[str, dict]:
    data = json.loads(read_pinned(CATALOG_PATH))
    return {s["id"]: s for s in data["scenarios"]}


@lru_cache(maxsize=1)
def capability_index() -> dict[str, list[str]]:
    data = json.loads(read_pinned("docs/product/PRODUCT_CAPABILITY_REGISTER.json"))
    idx: dict[str, list[str]] = {}
    for cap in data["capabilities"]:
        for bb in set(re.findall(r"BB-\d\d", json.dumps(cap))):
            idx.setdefault(bb, []).append(cap["id"])
    return {k: sorted(v) for k, v in idx.items()}


@lru_cache(maxsize=1)
def story_index() -> dict[str, list[str]]:
    data = json.loads(read_pinned("docs/product/USER_STORY_REGISTER.json"))
    idx: dict[str, list[str]] = {}
    for st in data["stories"]:
        for bb in set(re.findall(r"BB-\d\d", json.dumps(st))):
            idx.setdefault(bb, []).append(st["id"])
    return {k: sorted(v) for k, v in idx.items()}


@lru_cache(maxsize=1)
def security_controls() -> dict[str, dict]:
    data = json.loads(read_pinned("docs/security/SECURITY_CONTROL_CATALOG.json"))
    ctl = data["controls"] if isinstance(data, dict) else data
    return {c["id"]: c for c in ctl}


@lru_cache(maxsize=1)
def role_capability_matrix() -> frozenset[tuple[str, str, str]]:
    text = read_pinned("docs/product/ROLE_CAPABILITY_MATRIX.csv").decode()
    rows = csv.DictReader(text.splitlines())
    return frozenset((r["actor_id"], r["capability_id"], r["operation"]) for r in rows
                     if r["decision"] == "GRANTABLE_WITH_SCOPE")


@lru_cache(maxsize=1)
def p38_roadmap() -> dict:
    data = json.loads(read_pinned("docs/architecture/ENGINEERING_ROADMAP.json"))
    return next(p for p in data["phases"] if p["id"] == "P38")


def canonical_mapping(bb_id: str) -> dict:
    s = black_box_catalog()[bb_id]
    ctl = security_controls()
    return {
        "id": s["id"], "title": s["title"], "objective": s["objective"], "actor": s["actor"],
        "preconditions": s["preconditions"], "independentInput": s["independentInput"],
        "unknownInputRequirement": s["unknownInputRequirement"], "interface": s["interface"],
        "procedure": s["procedure"], "expectedOutput": s["expectedOutput"],
        "expectedSecurityBehavior": s["expectedSecurityBehavior"], "failure": s["failure"], "pass": s["pass"],
        "evidence": s["evidence"], "requirements": s["requirements"], "modules": s["modules"],
        "controls": [{"id": c, "title": ctl[c]["title"]} for c in s["controls"]],
        "experiments": s["experiments"], "implementationPhases": s["implementationPhases"],
        "finalIndependentPhase": s["finalIndependentPhase"], "legacyMappings": s["legacyMappings"],
        "catalogExecutionStatus": s["executionStatus"],
        "capabilities": capability_index().get(bb_id, []),
        "stories": story_index().get(bb_id, []),
    }

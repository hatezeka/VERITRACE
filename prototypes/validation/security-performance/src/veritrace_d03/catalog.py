"""Canonical source loading with SHA-256 pin verification.

All control, role-matrix, release-gate, scenario and experiment identifiers come
from the canonical repository files. Nothing here invents a policy or threshold.
"""
from __future__ import annotations

import csv
import io
import json
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .digests import sha256_bytes

PKG_ROOT = Path(__file__).resolve().parents[2]  # prototypes/validation/security-performance


def repo_root() -> Path:
    """Repository root. VERITRACE_REPO_ROOT may point a relocated copy (e.g. the mutation
    check) at the checkout; canonical sources are still SHA-256 pin-verified on read."""
    env = os.environ.get("VERITRACE_REPO_ROOT")
    if env:
        return Path(env)
    p = PKG_ROOT
    for cand in [p, *p.parents]:
        if (cand / "AGENTS.md").is_file() and (cand / "docs").is_dir():
            return cand
    raise FileNotFoundError("VERITRACE repository root (AGENTS.md) not found")


class PinMismatch(RuntimeError):
    pass


@lru_cache(maxsize=1)
def pins() -> dict:
    return json.loads((PKG_ROOT / "configs" / "source-pins.json").read_text("utf-8"))


def read_pinned(rel: str) -> bytes:
    expected = pins()["pins"].get(rel)
    if expected is None:
        raise PinMismatch(f"{rel} is not a pinned canonical source")
    data = (repo_root() / rel).read_bytes()
    actual = sha256_bytes(data)
    if actual != expected:
        raise PinMismatch(f"{rel}: sha256 {actual} != pinned {expected}")
    return data


def verify_all_pins() -> dict[str, dict]:
    out = {}
    for rel, expected in pins()["pins"].items():
        try:
            actual = sha256_bytes((repo_root() / rel).read_bytes())
        except FileNotFoundError:
            actual = None
        out[rel] = {"expected": expected, "actual": actual, "ok": actual == expected}
    return out


@lru_cache(maxsize=1)
def security_controls() -> list[dict]:
    data = json.loads(read_pinned("docs/security/SECURITY_CONTROL_CATALOG.json"))
    return data["controls"]


def control(cid: str) -> dict:
    for c in security_controls():
        if c["id"] == cid:
            return c
    raise KeyError(cid)


@dataclass(frozen=True)
class Grant:
    actor: str
    capability: str
    operation: str
    decision: str
    guard: str


@lru_cache(maxsize=1)
def role_matrix() -> tuple[Grant, ...]:
    text = read_pinned("docs/product/ROLE_CAPABILITY_MATRIX.csv").decode("utf-8")
    rows = csv.DictReader(io.StringIO(text))
    return tuple(
        Grant(r["actor_id"], r["capability_id"], r["operation"], r["decision"], r["additional_guard"])
        for r in rows
    )


def role_matrix_text() -> str:
    return read_pinned("docs/product/ROLE_CAPABILITY_MATRIX.csv").decode("utf-8")


@lru_cache(maxsize=1)
def master_architecture() -> dict:
    return json.loads(read_pinned("docs/architecture/MASTER_ARCHITECTURE_V3.0.json"))


def release_gates() -> list[dict]:
    return master_architecture()["releaseGates"]


def required_genuine_integrations() -> list[str]:
    return list(master_architecture()["requiredGenuineIntegrations"])


@lru_cache(maxsize=1)
def scenario_ids() -> tuple[str, ...]:
    data = json.loads(read_pinned("docs/testing/BLACK_BOX_SCENARIO_CATALOG.json"))
    return tuple(s["id"] for s in data["scenarios"])


@lru_cache(maxsize=1)
def experiment_ids() -> tuple[str, ...]:
    data = json.loads(read_pinned("docs/research/SCIENTIFIC_EXPERIMENT_CATALOG.json"))
    return tuple(e["id"] for e in data["experiments"])


@lru_cache(maxsize=1)
def roadmap_phases() -> dict[str, dict]:
    data = json.loads(read_pinned("docs/architecture/ENGINEERING_ROADMAP.json"))
    return {p["id"]: p for p in data["phases"]}


@lru_cache(maxsize=1)
def requirement_ids() -> tuple[str, ...]:
    data = json.loads(read_pinned("docs/requirements/OFFICIAL_REQUIREMENTS_REGISTER.json"))
    return tuple(r["requirement_id"] for r in data["requirements"])


def nfr_rows() -> list[dict]:
    """Parse NFR-xx rows from NON_FUNCTIONAL_REQUIREMENTS.md (table rows)."""
    text = read_pinned("docs/product/NON_FUNCTIONAL_REQUIREMENTS.md").decode("utf-8")
    out = []
    for line in text.splitlines():
        if line.startswith("| NFR-"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            ident, _, prop = cells[0].partition(" ")
            out.append({"id": ident, "property": prop, "targetStatus": cells[1],
                        "phasesAndEvidence": cells[-1]})
    return out

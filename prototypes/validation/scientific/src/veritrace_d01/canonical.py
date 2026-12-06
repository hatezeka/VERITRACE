"""Canonical scientific sources: pinned digests and the experiment catalog view.

The catalog in ``docs/research/SCIENTIFIC_EXPERIMENT_CATALOG.json`` and the protocol in
``SCIENTIFIC_EXPERIMENTS.md`` are authoritative. D01 never rewrites them. If a pinned
source changes, configuration validation fails until the change is reviewed and the pin
updated (AGENTS.md: verify the source hash before relying on a changed artifact).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from .hashing import sha256_file
from .repo import repo_root

CANONICAL_PINS: dict[str, str] = {
    "docs/research/SCIENTIFIC_EXPERIMENT_CATALOG.json": "d7a2d081978a67c398ffde8480af3a96196c906e7c1d7763b5c7e106bba28d37",
    "docs/research/SCIENTIFIC_EXPERIMENTS.md": "99913df7dac62a38707cfa77c455153a11760ab7afe34f41d69c5c7289ceb69b",
    "docs/research/DATASET_REGISTER.json": "9b1e109d65010ec2d07f442b5991cde3f7ee8eebe8002eb65241bb6a7a1188a2",
    "docs/research/THREATS_TO_VALIDITY.md": "3f639657c852df44423e0921b1f42603268e78170146586377b90ae33080ce0c",
    "docs/research/CEIB_BENCHMARK_SPECIFICATION.md": "70cf9b52b95dc0da60ed1dbd7dfa5361b7bce808f61b64f5ae922ae269abdf5d",
    "docs/research/SCIENTIFIC_VALIDATION_MATRIX.csv": "9036683d6631e4b16c877ed43229bcb033e1c2194dd442c4707220ea90886cd6",
    "docs/architecture/ENGINEERING_ROADMAP.json": "73f1aea9e0d65d3bc46f619f842a95aaed93b15dad5fa1598bdb8ebbf26919b9",
    "docs/requirements/OFFICIAL_REQUIREMENTS_REGISTER.json": "dc670b8483b81a39901012fdb8eb8e494ca083f87abd49e165d256f38a84c795",
    "docs/research/MISSING_EVIDENCE_DETECTION_MODEL.md": "78ec720a61e9fa45f9e999a929ef9746d19fb2b9eccf00ba28f9b71697bd6d0b",
    "docs/research/EVIDENCE_PROVENANCE_GRAPH_MODEL.md": "3d5bd019dffed6e6df156bf82e6b417d7fcd1460df55eda4fe892a0fa04b530c",
    "docs/research/ADAPTIVE_MERKLE_BATCHING_MODEL.md": "0f2b7551224e5d7da3b24f5620780af9bf5a23a4a86ffcf6347bce149aa7a330",
    "docs/research/CRYPTOGRAPHY_RESEARCH.md": "723d07625b1b7a8d8a475bdbb6a47e486648ca217bb271930471b0b06581a16b",
    "docs/research/SOC_SIEM_RESEARCH.md": "f231bad96611aac166bf6f44ba32a3544b3f9e9ef6fe49d5910172e1cb9c8236",
    "docs/research/CTI_RESEARCH.md": "8fc8fb8106c70b96a752a7ffe33f7f62a2123fa6766c0b04c4035536c6790297",
    "docs/research/MACHINE_LEARNING_RESEARCH.md": "018f1076409f2cd71b845f3c65d885d1a5a4063f947d18a5b6cb0c38107e5fa0",
    "docs/research/NLP_RESEARCH.md": "6e610e56d07d644bf61e7ef02e85b760fad176ffb29981552dedbd9371f35ece",
    "docs/research/LLM_RAG_RESEARCH.md": "6d7627e40d48d02e900d6ed28f62de7ff3ddccdc0c0f8b432e5729ab16d4b492",
    "docs/integrations/runtime/P04_JCS_VECTORS.json": "7356e2af4834168378e9521a1676eba7da6ae534ae4b9cfcf7cca0201177f8e4",
    "docs/evidence/P04.01/CHECKSUM_COMPARISON.json": "fc3900c32fda8d0ad92cd308ce262d0af56c5fc0c4d5bde9faa020415a7cced2",
    "docs/evidence/P04.01/HTTP_EVIDENCE.jsonl": "802baed9784011e8c228e8a52df339e486a6bf03cbefbf4edfd8a473d012b9f0",
    "docs/product/STATE_MACHINE_SPECIFICATION.md": "678e80f562d3e1fd30abde2383674687934abee60db8482959a308c00eb81624",
}

CATALOG_PATH = "docs/research/SCIENTIFIC_EXPERIMENT_CATALOG.json"
PROTOCOL_PATH = "docs/research/SCIENTIFIC_EXPERIMENTS.md"
EXPERIMENT_IDS = tuple(f"EXP-{i:02d}" for i in range(1, 13))


class CanonicalSourceChanged(RuntimeError):
    pass


def verify_pins(paths: list[str] | None = None) -> dict[str, dict[str, Any]]:
    """Return per-path verification records; never raises for mismatch (callers decide)."""
    out: dict[str, dict[str, Any]] = {}
    for rel in paths or list(CANONICAL_PINS):
        full = repo_root() / rel
        if not full.is_file():
            out[rel] = {"expected": CANONICAL_PINS[rel], "actual": None, "match": False}
            continue
        actual = sha256_file(full)
        out[rel] = {"expected": CANONICAL_PINS[rel], "actual": actual, "match": actual == CANONICAL_PINS[rel]}
    return out


def require_pinned(rel: str) -> str:
    rec = verify_pins([rel])[rel]
    if not rec["match"]:
        raise CanonicalSourceChanged(f"{rel}: expected {rec['expected']} got {rec['actual']}")
    return str(repo_root() / rel)


@dataclass(frozen=True)
class CanonicalExperiment:
    id: str
    title: str
    record: dict[str, Any]
    protocol_section: str

    @property
    def hypothesis(self) -> str:
        return _field(self.protocol_section, "Question and hypothesis")

    @property
    def variables(self) -> str:
        return _field(self.protocol_section, "Variables")

    @property
    def setup(self) -> str:
        return _field(self.protocol_section, "Setup and execution")

    @property
    def acceptance(self) -> str:
        return _field(self.protocol_section, "Acceptance and reporting")

    @property
    def validity(self) -> str:
        return _field(self.protocol_section, "Validity and reproduction")


def _field(section: str, name: str) -> str:
    m = re.search(rf"\*\*{re.escape(name)}\.\*\*\s*(.+)", section)
    return m.group(1).strip() if m else ""


@lru_cache(maxsize=1)
def load_catalog() -> dict[str, CanonicalExperiment]:
    catalog = json.loads(open(require_pinned(CATALOG_PATH), encoding="utf-8").read())
    protocol = open(require_pinned(PROTOCOL_PATH), encoding="utf-8").read()
    sections = {m.group(1): m.group(0) for m in re.finditer(r"## (EXP-\d\d) — .*?(?=\n## |\Z)", protocol, re.S)}
    out: dict[str, CanonicalExperiment] = {}
    for rec in catalog["experiments"]:
        out[rec["id"]] = CanonicalExperiment(rec["id"], rec["title"], rec, sections.get(rec["id"], ""))
    if tuple(sorted(out)) != EXPERIMENT_IDS:
        raise CanonicalSourceChanged(f"catalog identifiers differ from EXP-01..EXP-12: {sorted(out)}")
    return out


def load_dataset_register() -> dict[str, dict[str, Any]]:
    data = json.loads(open(require_pinned("docs/research/DATASET_REGISTER.json"), encoding="utf-8").read())
    return {d["id"]: d for d in data["datasets"]}

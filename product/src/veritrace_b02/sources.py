"""Qualified source pins for CLAUDE.B02.

Every artifact is addressed by an immutable commit-pinned URL and verified by SHA-256 after download.
The SHA-256 values were recorded on first acquisition (2026-12-06) and are enforced thereafter.
"""
from __future__ import annotations

from dataclasses import dataclass

DOWNLOAD_BUDGET_BYTES = 2 * 1024**3  # aggregate Package B dataset budget (2 GiB)
B01_CONSUMED_BYTES = 244_134_578  # recorded in docs/cloud/package-b/b01/B01_DATASET_QUALIFICATION.json


@dataclass(frozen=True)
class Artifact:
    dataset: str
    name: str
    url: str
    sha256: str | None  # None only before first pinning
    size: int | None


CYNER_COMMIT = "37aff53bd7235605638320e0c06de2fb82847070"
ATTACK_COMMIT = "f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7"  # tag v20.1 (peeled)
_CY = f"https://raw.githubusercontent.com/aiforsec/CyNER/{CYNER_COMMIT}"
_AT = f"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/{ATTACK_COMMIT}"

ARTIFACTS: dict[str, Artifact] = {
    a.name: a
    for a in [
        Artifact("CYNER_MITRE", "cyner/train.txt", f"{_CY}/dataset/mitre/train.txt",
                 "256b0f6dbc72eb99a8df5a95625319e567cbcef52636a6d698ebf3c762a20cbb", 661664),
        Artifact("CYNER_MITRE", "cyner/valid.txt", f"{_CY}/dataset/mitre/valid.txt",
                 "5a023f25929c0174531712714e3b08c2716f144977e293d9c31292759075f601", 184460),
        Artifact("CYNER_MITRE", "cyner/test.txt", f"{_CY}/dataset/mitre/test.txt",
                 "547b6c97c77bfe0edf974ee3ab60a2614f51327416a74bd995c14f131620ef1d", 186689),
        Artifact("CYNER_MITRE", "cyner/LICENSE.txt", f"{_CY}/LICENSE.txt",
                 "41c6c45a90390d615aac09301f4d8cc827468fd4f1fd6d0bb9568d0ff6c0716a", 1064),
        Artifact("CYNER_MITRE", "cyner/README.md", f"{_CY}/README.md",
                 "6fe852be6a6413c64ab9d8fccdc1e53af5128ea79de5ec0a34824eddc92b3518", 1397),
        Artifact("ATTACK_ENTERPRISE_20_1", "attack/enterprise-attack-20.1.json", f"{_AT}/enterprise-attack/enterprise-attack-20.1.json",
                 "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5", 55277605),
        Artifact("ATTACK_ENTERPRISE_20_1", "attack/LICENSE.txt", f"{_AT}/LICENSE.txt",
                 "738144f7fb054722a4ef9d3367c51710341dc12fc574c6ac3a41daaaecd8bf5e", 1354),
        Artifact("PUBLIC_SUFFIX_LIST_20261205", "psl/publicsuffixlist-1.1.2.20261205-py3-none-any.whl",
                 "https://files.pythonhosted.org/packages/ee/6b/fbc3da62be7d32153c9e02d731b103e175336755fdaf438617b929c545c5/publicsuffixlist-1.1.2.20261205-py3-none-any.whl",
                 "b5e41050f73c517c5d15eefc154696e206dfcd865983295398e6c1f3e24e98b9", 112579),
    ]
}

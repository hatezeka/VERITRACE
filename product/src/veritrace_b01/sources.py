"""Qualified dataset sources for B01 (research prototype, not a canonical register).

Every entry is pinned to the official Loghub Zenodo record 8196385 (DOI 10.5281/zenodo.8196385,
published 2023-07-31). The MD5 values are the checksums published by Zenodo for each file; the SHA-256
values are recorded locally on first verified download and written to the acquisition manifest.

The canonical DATASET_REGISTER.json (DS01, DS02) is intentionally left unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass

ZENODO_RECORD = "8196385"
ZENODO_DOI = "10.5281/zenodo.8196385"
REPOSITORY_URL = "https://github.com/logpai/loghub"

# Aggregate download budget approved for B01 (2 GiB). Enforced before any byte is fetched.
DOWNLOAD_BUDGET_BYTES = 2 * 1024**3
# Extraction guard: refuse archives that would expand past this many bytes in total.
EXTRACTION_BUDGET_BYTES = 6 * 1024**3


@dataclass(frozen=True)
class DatasetSource:
    dataset_id: str  # canonical DS identifier this source maps to
    name: str
    filename: str
    url: str
    size_bytes: int
    md5: str
    archive: str  # "zip" or "tar.gz"
    licence: str
    attribution: tuple[str, ...]


ATTRIBUTION_LOGHUB = (
    "Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. Loghub: A Large Collection of System "
    "Log Datasets for AI-driven Log Analytics. ISSRE 2023.",
)

SOURCES: dict[str, DatasetSource] = {
    "HDFS_v1": DatasetSource(
        dataset_id="DS01",
        name="HDFS_v1",
        filename="HDFS_v1.zip",
        url=f"https://zenodo.org/records/{ZENODO_RECORD}/files/HDFS_v1.zip?download=1",
        size_bytes=186645559,
        md5="76a24b4d9a6164d543fb275f89773260",
        archive="zip",
        licence="Zenodo record: CC-BY-4.0; repository LICENSE: free for research or academic work with notice",
        attribution=(
            "Wei Xu, Ling Huang, Armando Fox, David Patterson, Michael Jordan. Detecting Large-Scale System "
            "Problems by Mining Console Logs. SOSP 2009.",
        )
        + ATTRIBUTION_LOGHUB,
    ),
    "BGL": DatasetSource(
        dataset_id="DS02",
        name="BGL",
        filename="BGL.zip",
        url=f"https://zenodo.org/records/{ZENODO_RECORD}/files/BGL.zip?download=1",
        size_bytes=57489019,
        md5="4452953c470f2d95fcb32d5f6e733f7a",
        archive="zip",
        licence="Zenodo record: CC-BY-4.0; repository LICENSE: free for research or academic work with notice",
        attribution=(
            "Adam J. Oliner, Jon Stearley. What Supercomputers Say: A Study of Five System Logs. DSN 2007.",
        )
        + ATTRIBUTION_LOGHUB,
    ),
}


def planned_download_bytes(names: list[str]) -> int:
    return sum(SOURCES[n].size_bytes for n in names)

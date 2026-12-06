"""Benchmark and limit-validation workloads (synthetic, local, no network).

``hang`` and ``memory_hog`` are deliberately misbehaving: they exist to show that the
runner's wall-clock timeout and address-space limit are enforced and classified.
"""
from __future__ import annotations

import hashlib
import time


def sha256_buffer(inp: dict) -> str:
    data = (b"VERITRACE-D01-benchmark" * 1).ljust(1024, b"\x00") * (inp["kib"])
    return hashlib.sha256(data).hexdigest()


def merkle_root(inp: dict) -> str:
    from .oracles.merkle import mth  # noqa: PLC0415

    return mth([i.to_bytes(4, "big") for i in range(inp["leaves"])]).hex()


def hang(inp: dict) -> None:  # pragma: no cover - killed by the parent
    while True:
        time.sleep(0.05)


def memory_hog(inp: dict) -> int:  # pragma: no cover - stopped by RLIMIT_AS
    blocks = []
    while True:
        blocks.append(bytearray(inp.get("chunkMb", 16) * 1024 * 1024))


def cpu_spin(inp: dict) -> int:  # pragma: no cover - stopped by RLIMIT_CPU
    x = 0
    while True:
        x = (x * 1103515245 + 12345) & 0xFFFFFFFF

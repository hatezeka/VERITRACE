"""Minimal stand-in for Package C ``c02/tests/helpers.py``.

The upstream module also imports Engine H (``veritrace_c02.gaps``), which the product does not vendor.
Only ``h`` is needed by the vendored Engine G suite; its definition is copied verbatim from upstream.
"""

from __future__ import annotations

import hashlib


def h(x: object) -> bytes:
    return hashlib.sha256(repr(x).encode()).digest()

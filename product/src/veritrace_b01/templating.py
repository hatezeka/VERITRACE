"""Deterministic, fit-free event-type representation.

A log message is reduced to an event key ``component|level|masked message``. Masking replaces
variable tokens (block identifiers, IP endpoints, paths, hexadecimal values and any token containing a
digit) with placeholders. The function has no learned state, so applying it to training and test data
cannot leak information between splits. The *vocabulary* of event keys is fitted later on training data
only (features.FeaturePipeline).

Block identifiers are masked so that the event key never encodes the grouping identifier.
"""

from __future__ import annotations

import re

MAX_MESSAGE_CHARS = 4096

_BLK = re.compile(r"blk_-?\d+")
_IP = re.compile(r"/?\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
_HEX = re.compile(r"\b0x[0-9a-fA-F]+\b")
_WS = re.compile(r"\s+")


def _mask_token(tok: str) -> str:
    if tok.startswith("<") and tok.endswith(">"):
        return tok
    if tok.startswith("/") and len(tok) > 1:
        return "<PATH>"
    if any(c.isdigit() for c in tok):
        return "<*>"
    return tok


def mask_message(message: str) -> str:
    """Return the masked form of a message. Pure and deterministic."""
    if not isinstance(message, str):
        raise TypeError("message must be str")
    msg = message[:MAX_MESSAGE_CHARS]
    msg = _BLK.sub("<BLK>", msg)
    msg = _IP.sub("<IP>", msg)
    msg = _HEX.sub("<HEX>", msg)
    toks = [_mask_token(t) for t in _WS.split(msg.strip()) if t]
    # collapse runs of identical placeholders (variable-length argument lists)
    out: list[str] = []
    for t in toks:
        if out and t == out[-1] and t.startswith("<"):
            continue
        out.append(t)
    return " ".join(out)


def event_key(component: str, level: str, message: str) -> str:
    return f"{component}|{level}|{mask_message(message)}"


def block_ids(message: str) -> list[str]:
    """Distinct HDFS block identifiers referenced by a message, in first-occurrence order."""
    seen: dict[str, None] = {}
    for m in _BLK.findall(message):
        seen.setdefault(m, None)
    return list(seen)

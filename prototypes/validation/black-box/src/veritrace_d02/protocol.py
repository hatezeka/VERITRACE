"""Evaluator-target protocol: what a target may receive, and the expected-answer leakage guard.

A *target request* carries only: scenario identifier, an opaque case token, the operation name,
the operation payload defined by the scenario's public contract, and execution metadata
(``meta``) needed to run (for example an evaluator-owned state directory or the evaluator's
independently configured trust store). It never carries expected answers, hidden labels,
oracle output, private seeds or future cases. Reference answers live in ``sealing.SealedReferences``,
a separate structure that is only revealed after every target execution finished.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

MAX_REQUEST_BYTES = 4 * 1024 * 1024
ALLOWED_REQUEST_KEYS = frozenset({"scenario", "case", "step", "op", "payload", "meta"})

# Field names that must never appear anywhere in a request, at any depth. They name answer-bearing
# fields. The list is deliberately conservative; scenario input field names were chosen to avoid it.
FORBIDDEN_KEYS = frozenset({
    "expected", "expectedoutcome", "expectedoutput", "expectedstate", "expectedstatus", "expecteddigest",
    "answer", "answers", "label", "labels", "category", "oracle", "reference", "references", "verdict",
    "truth", "groundtruth", "gold", "seed", "privateseed", "salt", "solution", "mustdetect", "isfault",
    "fault", "faults", "hidden", "holdout", "nextcases", "futurecases",
})


# Stems rejected anywhere inside a normalised key (composite keys such as "hidden_answer" or
# "expectedDisposition"). Short, ambiguous stems ("label", "seed", "salt", "gold") are exact-match only.
FORBIDDEN_STEMS = ("expected", "answer", "oracle", "verdict", "groundtruth", "hidden", "holdout", "mustdetect",
                   "isfault", "privateseed", "solution", "truth")


class LeakageError(ValueError):
    """Raised when an outgoing request would disclose evaluator-private information."""


def _norm(key: str) -> str:
    return "".join(ch for ch in key.lower() if ch.isalnum())


def _walk_keys(value: Any, path: str = "$"):
    if isinstance(value, dict):
        for k, v in value.items():
            yield path, k
            yield from _walk_keys(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _walk_keys(v, f"{path}[{i}]")


def check_request(request: dict, sentinels: list[str] | tuple[str, ...] = ()) -> None:
    """Reject a request that is malformed or may leak reference information.

    ``sentinels`` are evaluator-private strings (e.g. an independently computed expected digest,
    a canary from another tenant, a hidden category name) that must not appear in the serialized
    request. Raises ``LeakageError``.
    """
    if not isinstance(request, dict):
        raise LeakageError("request must be an object")
    extra = set(request) - ALLOWED_REQUEST_KEYS
    if extra:
        raise LeakageError(f"request has non-contract top-level keys: {sorted(extra)}")
    for path, key in _walk_keys(request):
        nk = _norm(str(key))
        if nk in FORBIDDEN_KEYS or any(stem in nk for stem in FORBIDDEN_STEMS):
            raise LeakageError(f"forbidden answer-bearing key {key!r} at {path}")
    text = json.dumps(request, sort_keys=True, ensure_ascii=False)
    if len(text.encode()) > MAX_REQUEST_BYTES:
        raise LeakageError("request exceeds evaluator input bound")
    for s in sentinels:
        if s and s in text:
            raise LeakageError("request contains an evaluator-private sentinel value")


@dataclass
class Step:
    """One step of a case. ``kind`` is 'request' (sent to the target) or 'env' (evaluator-controlled
    environment action, never sent to the target as a request: e.g. restart, dependency fault)."""

    kind: str
    op: str
    payload: dict = field(default_factory=dict)

    def to_public(self) -> dict:
        return {"kind": self.kind, "op": self.op, "payload": self.payload}


@dataclass
class Case:
    token: str  # opaque; derived by keyed hash, carries no label
    steps: list[Step]
    sentinels: list[str] = field(default_factory=list)  # evaluator-private, never serialized to target

    def public(self) -> dict:
        return {"case": self.token, "steps": [s.to_public() for s in self.steps]}


def resolve_refs(payload: Any, observations: list[dict]) -> Any:
    """Resolve {"$fromStep": i, "path": "a.b"} placeholders from earlier target responses."""
    if isinstance(payload, dict):
        if set(payload) == {"$fromStep", "path"}:
            obs = observations[payload["$fromStep"]]
            cur: Any = obs.get("response")
            for part in payload["path"].split("."):
                if isinstance(cur, dict):
                    cur = cur.get(part)
                elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                    cur = cur[int(part)]
                else:
                    cur = None
            return cur
        return {k: resolve_refs(v, observations) for k, v in payload.items()}
    if isinstance(payload, list):
        return [resolve_refs(v, observations) for v in payload]
    return payload

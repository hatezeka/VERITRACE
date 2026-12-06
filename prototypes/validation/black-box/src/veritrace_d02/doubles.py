"""Labelled evaluator-side test doubles for external dependencies.

These are NOT Compellio Registry, blockchain, BCBCTI, model-store or enrichment behaviour. They
exist only so that the harness can inject controlled dependency failures (unavailable, timeout,
malformed, interrupted, indeterminate, recovery) and observe the target's side effects (for example
the number of submissions it actually made). Results obtained with them are CONTROLLED_FIXTURE
evidence and never formal BB-10/BB-11 evidence.
"""
from __future__ import annotations

import hashlib

MOCK_LABEL = "MOCK_TEST_DOUBLE_HARNESS_ONLY_NOT_GENUINE_SERVICE_BEHAVIOUR"


class RegistryDouble:
    """Commitment service double. Modes: OK, UNAVAILABLE, TIMEOUT_AFTER_COMMIT, TIMEOUT_BEFORE_COMMIT,
    MALFORMED, INTERRUPTED_AFTER_COMMIT, LOOKUP_INDETERMINATE, MISMATCH_RECEIPT."""

    label = MOCK_LABEL

    def __init__(self):
        self.mode = "OK"
        self.lookup_mode = "OK"
        self.committed: dict[str, str] = {}  # intentId -> payload digest
        self.submissions: list[str] = []
        self.lookups = 0

    def configure(self, mode: str | None = None, lookup_mode: str | None = None) -> None:
        if mode is not None:
            self.mode = mode
        if lookup_mode is not None:
            self.lookup_mode = lookup_mode

    def _receipt(self, intent: str, digest: str) -> str:
        return hashlib.sha256(f"receipt|{intent}|{digest}".encode()).hexdigest()

    def handle(self, op: str, payload: dict) -> dict:
        intent, digest = str(payload.get("intentId")), str(payload.get("payloadSha256"))
        if op == "submit":
            if self.mode == "UNAVAILABLE":
                return {"error": "UNAVAILABLE"}
            if self.mode == "TIMEOUT_BEFORE_COMMIT":
                self.submissions.append(intent)
                return {"error": "TIMEOUT"}
            self.submissions.append(intent)
            if intent in self.committed and self.committed[intent] != digest:
                return {"error": "CONFLICT"}
            first = intent not in self.committed
            self.committed.setdefault(intent, digest)
            if self.mode in ("TIMEOUT_AFTER_COMMIT", "INTERRUPTED_AFTER_COMMIT"):
                return {"error": "TIMEOUT" if self.mode == "TIMEOUT_AFTER_COMMIT" else "INTERRUPTED"}
            if self.mode == "MALFORMED":
                return {"garbage": "<html>"}
            if self.mode == "MISMATCH_RECEIPT":
                return {"receipt": self._receipt(intent, "0" * 64), "payloadSha256": "0" * 64, "accepted": True}
            return {"receipt": self._receipt(intent, digest), "payloadSha256": digest, "accepted": True,
                    "newCommitment": first}
        if op == "lookup":
            self.lookups += 1
            if self.mode == "UNAVAILABLE" or self.lookup_mode == "UNAVAILABLE":
                return {"error": "UNAVAILABLE"}
            if self.lookup_mode == "INDETERMINATE":
                return {"found": None, "indeterminate": True}
            if intent in self.committed:
                d = self.committed[intent]
                return {"found": True, "payloadSha256": d, "receipt": self._receipt(intent, d)}
            return {"found": False}
        return {"error": "UNSUPPORTED"}

    def export(self) -> dict:
        counts: dict[str, int] = {}
        for s in self.submissions:
            counts[s] = counts.get(s, 0) + 1
        return {"label": self.label, "committed": dict(self.committed), "submissionCounts": counts,
                "lookups": self.lookups}


class ModelStoreDouble:
    """Model bundle store double for BB-13. Modes: OK, UNAVAILABLE, TAMPERED."""

    label = MOCK_LABEL
    BUNDLE = b"d02-fixture-model-bundle-v1"

    def __init__(self):
        self.mode = "OK"

    def configure(self, mode: str | None = None, **_):
        if mode is not None:
            self.mode = mode

    def handle(self, op: str, payload: dict) -> dict:  # noqa: ARG002
        if self.mode == "UNAVAILABLE":
            return {"error": "UNAVAILABLE"}
        data = self.BUNDLE if self.mode == "OK" else self.BUNDLE + b"-tampered"
        return {"bundleSha256": hashlib.sha256(data).hexdigest(), "bundleVersion": "fixture-v1"}

    @classmethod
    def genuine_digest(cls) -> str:
        return hashlib.sha256(cls.BUNDLE).hexdigest()

    def export(self) -> dict:
        return {"label": self.label, "mode": self.mode}


class EnrichmentDouble:
    """CTI enrichment double for BB-14: never resolves anything; always UNAVAILABLE or a fixed note."""

    label = MOCK_LABEL

    def __init__(self):
        self.mode = "UNAVAILABLE"
        self.calls = 0

    def configure(self, mode: str | None = None, **_):
        if mode is not None:
            self.mode = mode

    def handle(self, op: str, payload: dict) -> dict:  # noqa: ARG002
        self.calls += 1
        if self.mode == "UNAVAILABLE":
            return {"error": "UNAVAILABLE"}
        return {"note": "no enrichment data in fixture", "reputation": None}

    def export(self) -> dict:
        return {"label": self.label, "calls": self.calls}


class ResolverDouble:
    """Records any attempt to resolve/visit an indicator. D02 forbids resolution: always refuses."""

    label = MOCK_LABEL

    def __init__(self):
        self.calls = 0

    def configure(self, **_):
        return None

    def handle(self, op: str, payload: dict) -> dict:  # noqa: ARG002
        self.calls += 1
        return {"error": "RESOLUTION_FORBIDDEN"}

    def export(self) -> dict:
        return {"label": self.label, "calls": self.calls}


class DoubleSet:
    def __init__(self, **doubles):
        self.doubles = doubles

    def handler(self, service: str, op: str, payload: dict) -> dict:
        d = self.doubles.get(service)
        if d is None:
            return {"error": "NO_SUCH_DEPENDENCY"}
        return d.handle(op, payload)

    def configure(self, service: str, **kw) -> None:
        self.doubles[service].configure(**kw)

    def export(self) -> dict:
        return {k: v.export() for k, v in self.doubles.items()}

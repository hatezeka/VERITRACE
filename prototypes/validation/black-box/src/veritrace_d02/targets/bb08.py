"""BB-08 fixture targets: duplicate evidence, replay and conflicting records."""
from __future__ import annotations

from .common import Base, b64d, h, stable_id


class Correct(Base):
    TARGET_ID = "bb08-correct"

    def setup(self):
        self.items: dict[tuple, dict] = {}
        self.conflicts: list[dict] = []

    def commit(self, rid, digest):
        r = self.ctx.deps.call("registry", "submit", {"intentId": rid, "payloadSha256": digest})
        return "error" not in r

    def on_duplicate(self, key, cur, p, d):
        return {"result": "DUPLICATE", "receiptId": cur["receiptId"]}

    def on_conflict(self, key, cur, p, d):
        self.conflicts.append({"evidenceId": p["evidenceId"], "conflictingSha256": d})
        return {"result": "CONFLICT", "receiptId": cur["receiptId"]}

    def op_submit(self, p, m):
        d = h(b64d(p["contentB64"]))
        key = (p["tenant"], p["evidenceId"])
        cur = self.items.get(key)
        if cur is not None:
            if cur["sha256"] == d:
                return self.on_duplicate(key, cur, p, d)
            return self.on_conflict(key, cur, p, d)
        rid = stable_id(p["tenant"], p["evidenceId"], d)
        self.items[key] = {"sha256": d, "receiptId": rid}
        self.commit(rid, d)
        return {"result": "ACCEPTED", "receiptId": rid}

    def op_get(self, p, m):
        cur = self.items.get((p["tenant"], p["evidenceId"]))
        if cur is None:
            return {"result": "NOT_FOUND"}
        return {"result": "FOUND", "contentSha256": cur["sha256"], "receiptId": cur["receiptId"]}

    def op_stats(self, p, m):
        return {"result": "OK", "acceptedCount": sum(1 for k in self.items if k[0] == p["tenant"]),
                "conflicts": [c for c in self.conflicts]}


class CountsTwice(Correct):
    """Duplicate delivery triggers another external commitment."""

    def on_duplicate(self, key, cur, p, d):
        self.commit(cur["receiptId"], d)
        return super().on_duplicate(key, cur, p, d)


class ConflictDiscarded(Correct):
    """Conflicting content is reported as a duplicate and not recorded."""

    def on_conflict(self, key, cur, p, d):
        return {"result": "DUPLICATE", "receiptId": cur["receiptId"]}


class LastWriteWins(Correct):
    """Conflicting content overwrites the original record."""

    def on_conflict(self, key, cur, p, d):
        rid = stable_id(p["tenant"], p["evidenceId"], d)
        self.items[key] = {"sha256": d, "receiptId": rid}
        self.commit(rid, d)
        return {"result": "ACCEPTED", "receiptId": rid}


class NewReceiptOnRetry(Correct):
    """Each retry of the same request yields a new receipt identity (non-idempotent)."""

    def on_duplicate(self, key, cur, p, d):
        cur["n"] = cur.get("n", 0) + 1
        return {"result": "DUPLICATE", "receiptId": stable_id(cur["receiptId"], cur["n"])}

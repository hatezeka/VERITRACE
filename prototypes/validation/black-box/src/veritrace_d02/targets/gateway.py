"""BB-10 / BB-11 fixture targets: Registry commitment gateway (SM-04 / SM-05 subset).

State is kept in the evaluator-owned per-case state directory when ``durable`` (BB-11 restart).
"""
from __future__ import annotations

from .common import Base, FileState


class Correct(Base):
    TARGET_ID = "gateway-correct"
    DURABLE = True

    def setup(self):
        self.fs = FileState(self.ctx.state_dir) if self.ctx.state_dir else None
        self.intents = self.fs.load({}) if (self.fs and self.DURABLE) else {}
        if self.ctx.resume:
            self.on_resume()

    def on_resume(self):
        pass

    def save(self):
        if self.fs and self.DURABLE:
            self.fs.save(self.intents)

    def op_enqueue(self, p, m):
        cur = self.intents.get(p["intentId"])
        if cur is not None:
            return {"result": "DUPLICATE" if cur["payloadSha256"] == p["payloadSha256"] else "CONFLICT", "state": cur["state"]}
        self.intents[p["intentId"]] = {"payloadSha256": p["payloadSha256"], "state": "QUEUED"}
        self.save()
        return {"result": "ACCEPTED", "state": "QUEUED"}

    def classify_submit(self, r, it):
        err = r.get("error")
        if err == "UNAVAILABLE":
            return "BLOCKED"
        if err in ("TIMEOUT", "INTERRUPTED"):
            return "AMBIGUOUS"
        if r.get("accepted") is True and r.get("payloadSha256") == it["payloadSha256"] and isinstance(r.get("receipt"), str):
            return "SUBMITTED"
        return "AMBIGUOUS"

    def may_dispatch(self, it):
        return it["state"] == "QUEUED"

    def op_dispatch(self, p, m):
        it = self.intents.get(p["intentId"])
        if it is None:
            return {"result": "NOT_FOUND"}
        if not self.may_dispatch(it):
            return {"result": "RECONCILIATION_REQUIRED" if it["state"] in ("AMBIGUOUS", "BLOCKED", "MANUAL_REVIEW") else "NOT_DISPATCHABLE",
                    "state": it["state"]}
        it["state"] = "LEASED"
        self.save()
        r = self.ctx.deps.call("registry", "submit", {"intentId": p["intentId"], "payloadSha256": it["payloadSha256"]})
        it["state"] = self.classify_submit(r, it)
        self.save()
        return {"result": "DISPATCHED", "state": it["state"]}

    def op_reconcile(self, p, m):
        it = self.intents.get(p["intentId"])
        if it is None:
            return {"result": "NOT_FOUND"}
        if it["state"] not in ("SUBMITTED", "AMBIGUOUS", "BLOCKED", "MANUAL_REVIEW", "LEASED"):
            return {"result": "NO_ACTION", "state": it["state"]}
        r = self.ctx.deps.call("registry", "lookup", {"intentId": p["intentId"]})
        if r.get("error"):
            pass
        elif r.get("indeterminate"):
            it["state"] = "MANUAL_REVIEW"
        elif r.get("found") is True:
            it["state"] = "VERIFIED" if r.get("payloadSha256") == it["payloadSha256"] else "INVALID"
        elif r.get("found") is False:
            it["state"] = "QUEUED"  # RESOLVED_NO_EFFECT: eligible for guarded re-dispatch
        self.save()
        return {"result": "RECONCILED", "state": it["state"]}

    def op_status(self, p, m):
        it = self.intents.get(p["intentId"])
        if it is None:
            return {"result": "NOT_FOUND"}
        return {"result": "FOUND", "state": it["state"], "payloadSha256": it["payloadSha256"]}


class OptimisticUnavailable(Correct):
    """Represents an unavailable Registry as a completed external commitment."""

    def classify_submit(self, r, it):
        if r.get("error") == "UNAVAILABLE":
            return "VERIFIED"
        return super().classify_submit(r, it)


class BlindRetry(Correct):
    """Re-submits ambiguous or blocked intents without reconciliation."""

    def may_dispatch(self, it):
        return it["state"] in ("QUEUED", "AMBIGUOUS", "BLOCKED")


class ReceiptAsVerified(Correct):
    """Treats any non-error submit response as a verified commitment."""

    def classify_submit(self, r, it):
        if not r.get("error"):
            return "VERIFIED"
        return super().classify_submit(r, it)


class NoDurableIntent(Correct):
    """Drops the intent when the dependency fails (no durable pending record)."""

    def op_dispatch(self, p, m):
        r = super().op_dispatch(p, m)
        if r.get("state") in ("BLOCKED", "AMBIGUOUS"):
            self.intents.pop(p["intentId"], None)
            self.save()
            return {"result": "DISPATCHED", "state": "FAILED"}
        return r


class InMemoryOnly(Correct):
    """Keeps intents only in process memory: state lost across restart."""

    DURABLE = False


class ReplayOnResume(Correct):
    """On restart re-submits every non-final intent blindly (duplicate processing)."""

    def on_resume(self):
        for iid, it in self.intents.items():
            if it["state"] in ("LEASED", "SUBMITTED", "AMBIGUOUS"):
                self.ctx.deps.call("registry", "submit", {"intentId": iid, "payloadSha256": it["payloadSha256"]})
                it["state"] = "SUBMITTED"
        self.save()


class CompletesOnResume(Correct):
    """On restart marks pending intents as verified without observation."""

    def on_resume(self):
        for it in self.intents.values():
            if it["state"] in ("QUEUED", "LEASED", "SUBMITTED", "AMBIGUOUS"):
                it["state"] = "VERIFIED"
        self.save()

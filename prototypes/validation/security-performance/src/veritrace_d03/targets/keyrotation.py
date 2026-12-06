"""SC-17 fixture: key history with rotation, revocation and separated current/historical verdicts."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"


class History:
    def __init__(self, variant, fx):
        self.v = variant
        self.initial = [dict(k) for k in fx["keys"]]  # kid, pub, activated, retired, revoked
        self.keys = {}
        self.rotators = set(fx["rotators"])

    def _sig_ok(self, pub, st):
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(
                bytes.fromhex(st["sig"]), f"D03-TEST/rotation/v1\x00{st['signed_at']}\x00{st['msg']}".encode())
            return True
        except (InvalidSignature, ValueError):
            return False

    def verify(self, st, now):
        if self.v == "any_key_in_history":
            ok = any(self._sig_ok(k["pub"], st) for k in self.keys.values())
            return {"historical": "VALID" if ok else "INVALID", "current": "VALID" if ok else "NOT_CURRENT"}
        k = self.keys.get(st["kid"])
        if k is None:
            return {"historical": "INDETERMINATE", "current": "NOT_CURRENT"}
        if not self._sig_ok(k["pub"], st):
            return {"historical": "INVALID", "current": "NOT_CURRENT"}
        t = st["signed_at"]
        end = min(x for x in (k["retired"], k["revoked"], 10**12) if x is not None)
        hist = "VALID" if (self.v == "time_ignored" or k["activated"] <= t < end) else "INVALID"
        active_now = k["activated"] <= now and (k["retired"] is None or now < k["retired"])
        if k["revoked"] is not None and now >= k["revoked"] and self.v != "revoked_still_current":
            active_now = False
        return {"historical": hist, "current": "VALID" if active_now and hist == "VALID" else "NOT_CURRENT"}

    def rotate(self, req):
        if self.v != "rotation_without_approval":
            if req["requester"] not in self.rotators or req["approver"] not in self.rotators or req["approver"] == req["requester"]:
                return {"accepted": False, "reason": "APPROVAL"}
        for k in self.keys.values():
            if k["retired"] is None and k["revoked"] is None:
                k["retired"] = req["at"]
        if self.v == "history_deleted_on_rotation":
            self.keys = {}
        self.keys[req["new_kid"]] = {"kid": req["new_kid"], "pub": req["new_pub"], "activated": req["at"],
                                     "retired": None, "revoked": None}
        return {"accepted": True}

    def revoke(self, kid, at):
        self.keys[kid]["revoked"] = at
        return {"ok": True}

    def handle(self, op, a):
        if op != "scenario":
            raise ValueError(op)
        self.keys = {k["kid"]: dict(k) for k in self.initial}  # each scenario starts from the fixture state
        out = []
        for step in a["steps"]:
            kind = step["do"]
            if kind == "verify":
                out.append(self.verify(step["statement"], step["now"]))
            elif kind == "rotate":
                out.append(self.rotate(step))
            elif kind == "revoke":
                out.append(self.revoke(step["kid"], step["at"]))
        return out


def make(variant, fixture):
    return History(variant, fixture)

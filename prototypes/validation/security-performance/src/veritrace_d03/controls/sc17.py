"""SC-17 Key Rotation and Revocation — separated current and historical trust outcomes.

Rotation approval and historical-trust rules are FIXTURE policy; production rotation
and trust policies remain unresolved (PD-04, OD-K-9). No real key is rotated.
"""
from __future__ import annotations

import copy

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..framework import Case, ControlHarness, check
from .sc02 import raw_pub


class Harness(ControlHarness):
    control_id = "SC-17"
    target_module = "veritrace_d03.targets.keyrotation"
    faulty_variants = {
        "any_key_in_history": "Incorrect key selection: any historical key accepted",
        "history_deleted_on_rotation": "Key history discarded on rotation",
        "rotation_without_approval": "Unauthorized/self-approved rotation accepted",
        "revoked_still_current": "Revoked key still trusted for current use",
        "time_ignored": "Signature time not checked against key validity window",
    }
    product_prerequisites = [
        "Approved rotation, revocation and historical-trust policy (PD-04; Package C OD-K-9)",
        "Genuine M07/M22 trusted-state reports across an actual rotation",
    ]
    future_adapter = {"interface": "IF-28 verifier trust configuration (unapproved)", "status": "NOT_DEFINED"}
    notes = ["Test-only keys; no actual credential or production key is rotated."]

    def setup(self, ctx):
        r = ctx.rng("sc17")
        self.k1 = Ed25519PrivateKey.from_private_bytes(r.randbytes(32))
        self.k2 = Ed25519PrivateKey.from_private_bytes(r.randbytes(32))
        self.keys0 = [{"kid": "k1", "pub": raw_pub(self.k1), "activated": 0, "retired": None, "revoked": None}]

    def fixture(self, ctx):
        return {"keys": self.keys0, "rotators": ["platform-admin-1", "platform-admin-2"]}

    def st(self, key, kid, t, msg="statement"):
        return {"kid": kid, "signed_at": t, "msg": msg,
                "sig": key.sign(f"D03-TEST/rotation/v1\x00{t}\x00{msg}".encode()).hex()}

    def cases(self, ctx):
        rot = {"do": "rotate", "requester": "platform-admin-1", "approver": "platform-admin-2", "new_kid": "k2",
               "new_pub": raw_pub(self.k2), "at": 100}
        V = lambda st, now: {"do": "verify", "statement": st, "now": now}
        S = lambda steps: {"steps": steps}
        return [
            Case("new-key-activation", "scenario", S([rot, V(self.st(self.k2, "k2", 150), 160)]), "positive"),
            Case("historical-verification", "scenario", S([rot, V(self.st(self.k1, "k1", 50), 160)]), "boundary"),
            Case("old-key-after-rotation", "scenario", S([rot, V(self.st(self.k1, "k1", 150), 160)]), "negative"),
            Case("revocation", "scenario", S([rot, {"do": "revoke", "kid": "k2", "at": 200},
                                              V(self.st(self.k2, "k2", 150), 250), V(self.st(self.k2, "k2", 210), 250)]), "negative"),
            Case("incorrect-key-selection", "scenario", S([rot, V(self.st(self.k1, "k2", 150), 160)]), "negative"),
            Case("missing-key-history", "scenario", S([V(self.st(self.k1, "k0", 50), 60)]), "negative"),
            Case("unauthorized-rotation", "scenario", S([dict(rot, requester="analyst-7", approver="analyst-8"),
                                                         V(self.st(self.k1, "k1", 150), 160)]), "negative"),
            Case("self-approved-rotation", "scenario", S([dict(rot, approver="platform-admin-1")]), "negative"),
        ]

    def expected(self, case, ctx):
        """Independent simulation of the fixture policy."""
        keys = {k["kid"]: dict(k) for k in copy.deepcopy(self.keys0)}
        pubs = {raw_pub(self.k1): self.k1, raw_pub(self.k2): self.k2}
        rotators = {"platform-admin-1", "platform-admin-2"}
        out = []
        for s in case.args["steps"]:
            if s["do"] == "rotate":
                if {s["requester"], s["approver"]} <= rotators and s["requester"] != s["approver"]:
                    for k in keys.values():
                        if k["retired"] is None and k["revoked"] is None:
                            k["retired"] = s["at"]
                    keys[s["new_kid"]] = {"kid": s["new_kid"], "pub": s["new_pub"], "activated": s["at"], "retired": None, "revoked": None}
                    out.append({"accepted": True})
                else:
                    out.append({"accepted": False})
            elif s["do"] == "revoke":
                keys[s["kid"]]["revoked"] = s["at"]
                out.append({"ok": True})
            else:
                st, now = s["statement"], s["now"]
                k = keys.get(st["kid"])
                if k is None:
                    out.append({"historical": "INDETERMINATE", "current": "NOT_CURRENT"}); continue
                signer = pubs[k["pub"]]
                good = signer.sign(f"D03-TEST/rotation/v1\x00{st['signed_at']}\x00{st['msg']}".encode()).hex() == st["sig"]
                ends = [x for x in (k["retired"], k["revoked"]) if x is not None]
                in_window = k["activated"] <= st["signed_at"] < (min(ends) if ends else float("inf"))
                hist = "VALID" if good and in_window else "INVALID"
                live = k["activated"] <= now and not any(now >= x for x in ends)
                out.append({"historical": hist, "current": "VALID" if hist == "VALID" and live else "NOT_CURRENT"})
        return out

    def conforms(self, case, expected, observed):
        if not isinstance(observed, list) or len(observed) != len(expected):
            return False, "shape"
        norm = [{k: v for k, v in o.items() if k != "reason"} for o in observed]
        return norm == expected, f"{norm} != {expected}"

    def oracle_selfcheck(self, ctx):
        c = {x.id: x for x in self.cases(ctx)}
        e = lambda i: self.expected(c[i], ctx)
        return [check("hand-historical-valid-not-current", e("historical-verification")[-1] == {"historical": "VALID", "current": "NOT_CURRENT"}),
                check("hand-revoked-new-use-invalid", e("revocation")[-1]["historical"] == "INVALID"),
                check("hand-revoked-prior-use-historically-valid", e("revocation")[-2] == {"historical": "VALID", "current": "NOT_CURRENT"}),
                check("ed25519-deterministic", self.k1.sign(b"x") == self.k1.sign(b"x"))]

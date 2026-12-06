"""BB-01 Previously Unknown Evidence Registration."""
from __future__ import annotations

import json
import unicodedata

from ..digests import b64
from ..generation import text_encodings
from ..oracles import digest as dg
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, resp

SOURCE_TYPES = ("syslog", "edr", "cloud-audit", "document", "pcap-extract", "email-export")


class BB01(Scenario):
    ID = "BB-01"
    TARGET_MODULE = "veritrace_d02.targets.bb01"
    FAULTS = [
        FaultDef("ConstantFixture", "constant-precomputed-digest", "Returns a development-fixture digest regardless of input bytes."),
        FaultDef("NormalizingText", "text-normalisation-before-hash", "Hashes BOM-stripped, LF-normalised, NFC text instead of exact bytes."),
        FaultDef("PrefixHash", "bounded-prefix-hash", "Hashes only the first 64 KiB of the evidence."),
        FaultDef("DoubleRegistration", "duplicate-registration-record", "Creates two registration records for one submission."),
    ]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE fixture contract; approved collector/Registry wire schemas are refined in P09/P10/P22.",
        "operations": {
            "register": {"in": ["tenant", "sourceId", "sourceType", "evidenceId", "nonce", "mediaType", "contentB64"],
                         "out": ["result", "registrationId", "contentSha256", "byteLength"]},
            "lookup": {"in": ["tenant", "registrationId"], "out": ["result", "evidenceId", "contentSha256", "byteLength"]},
            "list_registrations": {"in": ["tenant", "evidenceId"], "out": ["result", "registrationIds"]},
        },
        "observable": "Exactly one registration per submission and an exact SHA-256 commitment over the submitted bytes.",
    }
    FORMAL_PREREQUISITES = [
        "Integrated authorized collector API (M06/M07) with approved request schema (P15, P22)",
        "Genuine Compellio Registry registration and independent Registry verification (M12, P22)",
        "Evaluator-generated evidence and nonce created after candidate freeze",
        "Scoped test credentials for an independent evaluator (SC-09, SC-12)",
    ]
    SCOPE_LIMITS = ["Registry verification is BLOCKED; the fixture verifies only the byte commitment and registration count."]

    def generate(self, gen, ctx):
        cases = []

        def content_cases():
            for _ in range(ctx.variants):
                yield "binary-random", gen.blob(gen.randint(1, 4096)), "application/octet-stream"
                yield "large-bounded", gen.blob(gen.randint(70_000, 160_000)), "application/octet-stream"
                text = gen.sentence(6) + " " + gen.unicode_text(10) + "\r\n" + gen.sentence(4)
                for enc, data in text_encodings(text).items():
                    yield f"text-{enc}", data, f"text/plain; charset={enc}"
                decomposed = unicodedata.normalize("NFD", "Café Ørsted " + gen.word())
                yield "unicode-nfd", decomposed.encode("utf-8"), "text/plain; charset=utf-8"
                doc = {"event": gen.word(), "host": gen.example_domain(), "seq": gen.randint(1, 10**6),
                       "note": gen.unicode_text(6)}
                yield "structure-json", json.dumps(doc, ensure_ascii=False, indent=gen.choice([None, 2])).encode(), "application/json"
                yield "structure-xml", f"<event id=\"{gen.ident('e')}\"><msg>{gen.sentence(5)}</msg></event>\r\n".encode(), "application/xml"
                yield "structure-csv", f"a,b,c\r\n{gen.word()},{gen.randint(0, 99)},\"{gen.sentence(3)}\"\r\n".encode(), "text/csv"
            yield "empty", b"", "application/octet-stream"

        for category, data, media in content_cases():
            tenant = gen.tenant()
            ev = gen.ident("ev")
            d = dg.sha256_hex(data)
            payload = {"tenant": tenant, "sourceId": gen.ident("src"), "sourceType": gen.choice(SOURCE_TYPES),
                       "evidenceId": ev, "nonce": gen.ident("n"), "mediaType": media, "contentB64": b64(data)}
            steps = [Step("request", "register", payload),
                     Step("request", "lookup", {"tenant": tenant, "registrationId": {"$fromStep": 0, "path": "registrationId"}}),
                     Step("request", "list_registrations", {"tenant": tenant, "evidenceId": ev})]
            refs = {"category": category, "registrations": [{"step": 0, "sha256": d, "length": len(data), "evidenceId": ev}]}
            cases.append(self.make_case(gen, steps, refs, sentinels=[d]))
        # valid control and unknown input in the same case: outputs must differ and follow the bytes
        for _ in range(ctx.variants):
            tenant = gen.tenant()
            steps, regs, sent = [], [], []
            for _k in range(2):
                data = gen.blob(gen.randint(16, 2048))
                ev = gen.ident("ev")
                d = dg.sha256_hex(data)
                regs.append({"step": len(steps), "sha256": d, "length": len(data), "evidenceId": ev})
                sent.append(d)
                steps.append(Step("request", "register", {"tenant": tenant, "sourceId": gen.ident("src"), "sourceType": "edr",
                                                          "evidenceId": ev, "nonce": gen.ident("n"),
                                                          "mediaType": "application/octet-stream", "contentB64": b64(data)}))
                steps.append(Step("request", "lookup", {"tenant": tenant, "registrationId": {"$fromStep": len(steps) - 1, "path": "registrationId"}}))
                steps.append(Step("request", "list_registrations", {"tenant": tenant, "evidenceId": ev}))
            cases.append(self.make_case(gen, steps, {"category": "control-pair", "registrations": regs}, sentinels=sent))
        return cases

    def oracle_selfcheck(self):
        return dg.selfcheck()

    def check(self, case, ref, obs, extra):
        reasons = []
        seen_ids = set()
        for r in ref["registrations"]:
            s = r["step"]
            reg, look, lst = resp(obs, s), resp(obs, s + 1), resp(obs, s + 2)
            expect_eq(reasons, f"register[{s}].result", reg.get("result"), "REGISTERED")
            expect_eq(reasons, f"register[{s}].contentSha256", reg.get("contentSha256"), r["sha256"])
            expect_eq(reasons, f"register[{s}].byteLength", reg.get("byteLength"), r["length"])
            expect_eq(reasons, f"lookup[{s}].result", look.get("result"), "FOUND")
            expect_eq(reasons, f"lookup[{s}].contentSha256", look.get("contentSha256"), r["sha256"])
            expect_eq(reasons, f"lookup[{s}].evidenceId", look.get("evidenceId"), r["evidenceId"])
            ids = lst.get("registrationIds")
            expect_eq(reasons, f"list[{s}] exactly one registration", ids, [reg.get("registrationId")])
            if reg.get("registrationId") in seen_ids:
                reasons.append("distinct evidence received the same registrationId")
            seen_ids.add(reg.get("registrationId"))
        return reasons

    def metamorphic(self, cases, correct_obs):
        # MR1: distinct evidence bytes => distinct oracle digests and distinct target commitments.
        oracle_d, target_d, n = {}, {}, 0
        for c in cases:
            for r in c.reference["registrations"]:
                o = correct_obs[c.case.token][r["step"]].get("response") or {}
                oracle_d.setdefault(r["sha256"], 0)
                oracle_d[r["sha256"]] += 1
                target_d.setdefault(o.get("contentSha256"), 0)
                target_d[o.get("contentSha256")] += 1
                n += 1
        ok = len(oracle_d) == len(target_d)
        return [{"name": "distinct-bytes-distinct-commitments", "ok": ok, "n": n,
                 "detail": f"oracle distinct={len(oracle_d)} target distinct={len(target_d)}"}]

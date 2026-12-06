"""BB-02 Original Evidence Content Tampering."""
from __future__ import annotations

from ..digests import b64
from ..oracles import digest as dg
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, package_c_spec, resp


def expected_disposition(checks: dict) -> str:
    """Independent restatement of INDEPENDENT_VERIFIER_SPECIFICATION composition: deterministic
    INVALID -> invalid failure; UNTRUSTED -> untrusted failure; any unresolved -> non-success;
    success only when every required check is VALID. Disposition names are prototype-only."""
    vals = set(checks.values())
    if "INVALID" in vals:
        return "FAILED_INVALID"
    if "UNTRUSTED" in vals:
        return "FAILED_UNTRUSTED"
    return "VERIFIED" if vals == {"VALID"} else "UNRESOLVED"


class BB02(Scenario):
    ID = "BB-02"
    TARGET_MODULE = "veritrace_d02.targets.bb02"
    FAULTS = [
        FaultDef("SizeOnly", "size-only-integrity", "Declared byte length treated as content integrity."),
        FaultDef("PrefixHash4K", "first-chunk-only-hash", "Chunked-read defect: only the first 4 KiB are hashed."),
        FaultDef("DeclaredLengthWindow", "ignores-appended-bytes", "Hashes only declaredByteLength bytes; appended data ignored."),
        FaultDef("DispositionOverride", "positive-dimension-overrides-content-failure",
                 "VALID signature and custody override an INVALID content check."),
    ]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE verifier contract (P24 finalizes CLI and exit codes).",
        "operations": {"verify_content": {
            "in": ["contentB64", "recordedSha256 (independently recorded reference)", "declaredByteLength", "priorChecks"],
            "out": ["checks.content (VALID|INVALID|MISSING)", "checks.<prior dimensions>",
                    "disposition (VERIFIED|FAILED_INVALID|FAILED_UNTRUSTED|UNRESOLVED; prototype-only)"]}},
        "observable": "Exact digest mismatch for any modified byte; no other dimension overrides a content failure.",
        "limitation": "Digest agreement proves byte identity with the recorded reference, not factual accuracy.",
    }
    FORMAL_PREREQUISITES = [
        "Independent verifier build (M22, P24) with approved package format and exit codes",
        "Previously unseen evaluator evidence registered through the integrated product (P16)",
        "Recorded digest obtained independently of the system under test",
    ]

    def generate(self, gen, ctx):
        cases = []
        for _ in range(ctx.variants):
            for size_cat, lo, hi in (("small", 1, 512), ("medium", 600, 4000), ("large", 9000, 70000)):
                original = gen.blob(gen.randint(lo, hi))
                n = len(original)
                muts = {"unmodified": original}
                pos = gen.randint(0, n - 1) if size_cat != "large" else gen.randint(4096, n - 1)
                muts["single-byte"] = original[:pos] + bytes([original[pos] ^ (1 << gen.randint(0, 7))]) + original[pos + 1:]
                mb = bytearray(original)
                for _k in range(min(n, gen.randint(2, 6))):
                    i = gen.randint(0, n - 1)
                    mb[i] ^= 0xFF
                muts["multi-byte"] = bytes(mb)
                muts["truncated"] = original[:gen.randint(0, n - 1)]
                muts["appended"] = original + gen.blob(gen.randint(1, 16))
                same_len = gen.blob(n)
                muts["same-length-different"] = same_len if same_len != original else bytes(b ^ 1 for b in original)
                recorded = dg.sha256_hex(original)
                for mname, data in muts.items():
                    prior = {"signature": "VALID", "custody": "VALID"}
                    if gen.randint(0, 3) == 0:
                        prior = {"signature": gen.choice(["UNTRUSTED", "INDETERMINATE", "VALID"]), "custody": "VALID"}
                    content_ok = dg.sha256_hex(data) == recorded
                    checks = {"content": "VALID" if content_ok else "INVALID", **prior}
                    ref = {"category": f"{size_cat}/{mname}", "content": checks["content"],
                           "disposition": expected_disposition(checks), "presentedSha256": dg.sha256_hex(data),
                           "recordedSha256": recorded}
                    payload = {"contentB64": b64(data), "recordedSha256": recorded, "declaredByteLength": n,
                               "priorChecks": prior}
                    cases.append(self.make_case(gen, [Step("request", "verify_content", payload)], ref))
        # Missing reference: content check cannot be VALID.
        data = gen.blob(64)
        ref = {"category": "missing-recorded-digest", "content": "MISSING", "disposition": "UNRESOLVED",
               "presentedSha256": dg.sha256_hex(data), "recordedSha256": None}
        cases.append(self.make_case(gen, [Step("request", "verify_content", {
            "contentB64": b64(data), "recordedSha256": None, "declaredByteLength": 64,
            "priorChecks": {"signature": "VALID", "custody": "VALID"}})], ref))
        return cases

    def oracle_selfcheck(self):
        out = dg.selfcheck()
        out.append({"name": "composition-content-invalid-dominates", "ok":
                    expected_disposition({"content": "INVALID", "signature": "VALID"}) == "FAILED_INVALID"})
        out.append({"name": "composition-all-valid", "ok":
                    expected_disposition({"content": "VALID", "signature": "VALID"}) == "VERIFIED"})
        return out

    def check(self, case, ref, obs, extra):
        r = resp(obs, 0)
        reasons = []
        expect_eq(reasons, "checks.content", (r.get("checks") or {}).get("content"), ref["content"])
        expect_eq(reasons, "disposition", r.get("disposition"), ref["disposition"])
        return reasons

    def metamorphic(self, cases, correct_obs):
        # MR: changing evidence bytes changes the oracle digest (for every tested fixture), and the
        # target never reports VALID content for bytes whose oracle digest differs.
        n, ok = 0, True
        for c in cases:
            ref = c.reference
            if ref["recordedSha256"] is None:
                continue
            n += 1
            changed = not ref["category"].endswith("unmodified")
            if changed and ref["presentedSha256"] == ref["recordedSha256"]:
                ok = False
            got = ((correct_obs[c.case.token][0].get("response") or {}).get("checks") or {}).get("content")
            if changed and got == "VALID":
                ok = False
        return [{"name": "modified-bytes-change-digest-and-verdict", "ok": ok, "n": n}]

    def reference_engine_targets(self, config):
        return [(package_c_spec(config), lambda c: c.reference["recordedSha256"] is not None)]

    def check_reference(self, case, ref, obs):
        got = ((obs[0].get("response") or {}).get("checks") or {}).get("content")
        return ("AGREE" if got == ref["content"] else "DISAGREE"), [f"engine A content={got}"]

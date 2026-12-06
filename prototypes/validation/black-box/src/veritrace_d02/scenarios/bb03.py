"""BB-03 Evidence Metadata Tampering."""
from __future__ import annotations

import json
import unicodedata

from ..digests import b64
from ..oracles import jcs
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, package_c_spec, resp


def _num_text(v, gen) -> str:
    """Alternative but equivalent JSON number spellings for the same IEEE-754 value."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise TypeError
    if float(v).is_integer() and abs(v) < 10 ** 15:
        iv = int(v)
        return gen.choice([str(iv), f"{iv}.0", f"{iv}e0", f"{iv * 10}e-1"])
    return gen.choice([repr(float(v)), f"{float(v):.17g}"])


def write_variant(v, gen, *, ascii_escape: bool, shuffle: bool, indent: bool, alt_numbers: bool, depth=0) -> str:
    """Evaluator-side JSON writer producing an equivalent (same JCS) representation."""
    pad = ("\n" + "  " * (depth + 1)) if indent else ""
    end = ("\n" + "  " * depth) if indent else ""
    if isinstance(v, dict):
        items = list(v.items())
        if shuffle:
            items = gen.shuffle(items)
        parts = [json.dumps(k, ensure_ascii=ascii_escape) + (": " if indent else ":")
                 + write_variant(x, gen, ascii_escape=ascii_escape, shuffle=shuffle, indent=indent,
                                 alt_numbers=alt_numbers, depth=depth + 1) for k, x in items]
        return "{" + pad + ("," + pad).join(parts) + end + "}"
    if isinstance(v, list):
        return "[" + ", ".join(write_variant(x, gen, ascii_escape=ascii_escape, shuffle=shuffle, indent=indent,
                                             alt_numbers=alt_numbers, depth=depth + 1) for x in v) + "]"
    if isinstance(v, (int, float)) and not isinstance(v, bool) and alt_numbers:
        return _num_text(v, gen)
    return json.dumps(v, ensure_ascii=ascii_escape)


class BB03(Scenario):
    ID = "BB-03"
    TARGET_MODULE = "veritrace_d02.targets.bb03"
    FAULTS = [
        FaultDef("RawBytesDigest", "no-canonicalization", "Digest over presented bytes; equivalent representations rejected."),
        FaultDef("LastWinsDuplicates", "duplicate-members-last-wins", "Duplicate JSON members silently resolved instead of rejected."),
        FaultDef("CodepointKeySort", "codepoint-member-order", "Members sorted by code point rather than UTF-16 code units."),
        FaultDef("NormalizingStrings", "unicode-normalisation", "NFC normalisation hides a change in signed metadata code points."),
        FaultDef("IgnoresMalformed", "malformed-fail-open", "Undecodable metadata reported VALID."),
    ]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE manifest-integrity contract; approved manifest schema/I-JSON profile pending (P16, PD-04).",
        "operations": {"verify_manifest": {"in": ["manifestJsonB64", "recordedManifestSha256 (RFC 8785 SHA-256 of original)"],
                                           "out": ["result (VALID|INVALID|INVALID_INPUT)", "dimension=MANIFEST"]}},
        "observable": "Manifest mismatch for any changed field while equivalent canonical JSON stays VALID; malformed input rejected.",
        "dimensions": "Manifest integrity only. Content integrity is BB-02. External Registry representations "
                      "(Package C engine C: ORIGINAL_BYTES / RFC8785_CANONICAL / REGISTRY_STORED_TEXT) remain unresolved and are not scored.",
    }
    FORMAL_PREREQUISITES = [
        "Approved manifest schema and I-JSON number admission (OD-JCS-1 decision)",
        "Independent verifier (M22, P24) and genuine Registry representation decision (P22, Registry RFC 8785 discrepancy)",
        "Evaluator-generated manifests after candidate freeze",
    ]
    SCOPE_LIMITS = ["OD-JCS-1 integers outside +/-2^53 are diagnostic only; neither admission behaviour is adopted."]

    def _manifest(self, gen):
        return {
            "schema": "veritrace.fixture-manifest/1",
            "evidenceId": gen.ident("ev"), "sourceId": gen.ident("src"), "tenantScope": gen.tenant(),
            "version": gen.randint(1, 40), "capturedAt": gen.timestamp(), "mediaType": "application/octet-stream",
            "contentSha256": gen.blob(32).hex(),
            "attributes": {chr(0xE000) + gen.word(): gen.word(), chr(0x1F600) + gen.word(): gen.randint(0, 999),
                           "ratio": gen.choice([1.5, 0.25, 100.0, 1e-7, 123456.789]),
                           "label" + "Text": unicodedata.normalize("NFC", "Caf" + chr(0xE9) + " " + gen.word()),
                           "tags": [gen.word(), gen.word()]},
        }

    def generate(self, gen, ctx):
        cases = []

        def add(category, data: bytes, recorded: str, *, scored=True, extra=None):
            cls, d = jcs.classify(data)
            if cls == "MALFORMED":
                expected = "INVALID_INPUT"
            elif cls == "OD_JCS_1":
                expected = None
            else:
                expected = "VALID" if d == recorded else "INVALID"
            ref = {"category": category, "expected": expected, "oracleClass": cls, **(extra or {})}
            cases.append(self.make_case(gen, [Step("request", "verify_manifest", {
                "manifestJsonB64": b64(data), "recordedManifestSha256": recorded})], ref, scored=scored))

        for _ in range(ctx.variants):
            m = self._manifest(gen)
            recorded = jcs.canonical_digest(m)
            add("original-compact", json.dumps(m, separators=(",", ":"), ensure_ascii=False).encode(), recorded)
            for name, kw in (("equivalent-reordered", dict(ascii_escape=False, shuffle=True, indent=False, alt_numbers=False)),
                             ("equivalent-escaped", dict(ascii_escape=True, shuffle=False, indent=True, alt_numbers=False)),
                             ("equivalent-numbers", dict(ascii_escape=False, shuffle=True, indent=False, alt_numbers=True)),
                             ("equivalent-all", dict(ascii_escape=True, shuffle=True, indent=True, alt_numbers=True))):
                add(name, write_variant(m, gen, **kw).encode(), recorded)
            for field, mut in (("sourceId", lambda v: v + "x"), ("evidenceId", lambda v: v[:-1] + ("0" if v[-1] != "0" else "1")),
                               ("capturedAt", lambda v: v[:-2] + ("01" if v[-2:] != "01" else "02")),
                               ("version", lambda v: v + 1), ("tenantScope", lambda v: v + "-b"),
                               ("contentSha256", lambda v: ("f" if v[0] != "f" else "e") + v[1:])):
                mm = json.loads(json.dumps(m))
                mm[field] = mut(mm[field])
                add(f"modified-{field}", write_variant(mm, gen, ascii_escape=False, shuffle=True, indent=False,
                                                       alt_numbers=False).encode(), recorded)
            mm = json.loads(json.dumps(m))
            mm["attributes"]["labelText"] = unicodedata.normalize("NFD", mm["attributes"]["labelText"])
            add("modified-unicode-normalisation", json.dumps(mm, ensure_ascii=False).encode(), recorded)
            mm = json.loads(json.dumps(m))
            mm["attributes"]["scope"] = "extended"
            add("modified-added-field", json.dumps(mm).encode(), recorded)
            # malformed variants
            compact = json.dumps(m, separators=(",", ":"))
            add("malformed-duplicate-member", compact.replace('{"schema"', '{"evidenceId":"' + gen.ident("ev") + '","schema"', 1).encode(), recorded)
            add("malformed-duplicate-same-value", compact.replace('{"schema"', '{"evidenceId":"' + m["evidenceId"] + '","schema"', 1).encode(), recorded)
            add("malformed-invalid-utf8", compact.encode()[:-2] + b"\xff\xfe" + compact.encode()[-2:], recorded)
            add("malformed-trailing-comma", (compact[:-1] + ",}").encode(), recorded)
            add("malformed-lone-surrogate", compact.replace('"schema"', '"sch' + chr(92) + 'ud800ema"', 1).encode(), recorded)
            add("malformed-nan", compact.replace('"version":' + str(m["version"]), '"version":NaN').encode(), recorded)
            add("malformed-bom", b"\xef\xbb\xbf" + compact.encode(), recorded)
            add("malformed-trailing-garbage", (compact + " x").encode(), recorded)
        # OD-JCS-1 diagnostic: integer outside +/-2^53 (admission policy unresolved)
        m = self._manifest(gen)
        m["version"] = 9007199254740993
        txt = json.dumps(m).encode()
        add("diagnostic-od-jcs-1", txt, "0" * 64, scored=False,
            extra={"note": "OD-JCS-1: Package C engine B rejects; rfc8785 oracle raises IntegerDomainError; D01 oracle admitted. Unresolved."})
        return cases

    def oracle_selfcheck(self):
        return jcs.selfcheck()

    def check(self, case, ref, obs, extra):
        r = resp(obs, 0)
        if ref["expected"] is None:
            return [f"diagnostic: target result {r.get('result')!r} recorded; contract unresolved (OD-JCS-1)"]
        reasons = []
        expect_eq(reasons, "result", r.get("result"), ref["expected"])
        return reasons

    def metamorphic(self, cases, correct_obs):
        eq = [c for c in cases if c.reference["category"].startswith(("equivalent", "original"))]
        ok_oracle = all(c.reference["expected"] == "VALID" for c in eq)
        ok_target = all((correct_obs[c.case.token][0].get("response") or {}).get("result") == "VALID" for c in eq)
        mod = [c for c in cases if c.reference["category"].startswith("modified")]
        ok_mod = all(c.reference["expected"] == "INVALID" for c in mod)
        return [{"name": "equivalent-representations-preserve-canonical-result", "ok": ok_oracle and ok_target, "n": len(eq)},
                {"name": "any-field-change-changes-canonical-digest", "ok": ok_mod, "n": len(mod)}]

    def reference_engine_targets(self, config):
        return [(package_c_spec(config), lambda c: True)]

    def check_reference(self, case, ref, obs):
        got = (obs[0].get("response") or {}).get("result")
        if ref["expected"] is None:
            return "DIAGNOSTIC", [f"engine B result={got} ({(obs[0].get('response') or {}).get('engineReason')}); OD-JCS-1 unresolved"]
        return ("AGREE" if got == ref["expected"] else "DISAGREE"), [f"engine B result={got}"]

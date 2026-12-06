"""EXP-02 Metadata Integrity (harness): RFC 8785 canonicalization and manifest commitments.

Preserves the Compellio Registry checksum discrepancy: the Registry commitment is NOT
assumed to be RFC 8785. The extra check re-derives, offline, which representation the 17
preserved P04.01 commitments match, from the repository's own HTTP evidence.
"""
from __future__ import annotations

import hashlib
import json
import random

from ..adapters import package_c_adapter
from ..canonical import require_pinned
from ..hashing import b64d, b64e
from ..metrics import Confusion, as_json
from ..oracles import jcs, vectors
from ..vocab import Status
from .base import Case, EngineCheck, Experiment, ParamSpec


def _result(data: bytes, recorded: str | None, canonical_fn) -> dict:
    try:
        digest = hashlib.sha256(canonical_fn(data)).hexdigest()
    except Exception:  # noqa: BLE001 - rejection is an outcome here
        return {"accepted": False, "digest": None, "matchesRecorded": None}
    return {"accepted": True, "digest": digest, "matchesRecorded": None if recorded is None else digest == recorded}


# --------------------------------------------------------------------------- systems under test
def reference_sut(inp: dict) -> dict:
    return _result(b64d(inp["json"]), inp.get("recordedDigest"), jcs.canonicalize)


def _python_sorted(data: bytes) -> bytes:
    return json.dumps(json.loads(data), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def fault_python_sorted_json(inp: dict) -> dict:
    """Wrong: json.dumps(sort_keys=True) is not RFC 8785 (numbers, key order, duplicates, NaN)."""
    return _result(b64d(inp["json"]), inp.get("recordedDigest"), _python_sorted)


def fault_stored_text(inp: dict) -> dict:
    """Wrong for RFC 8785: hashes the stored text as received (representation confusion)."""
    return _result(b64d(inp["json"]), inp.get("recordedDigest"), lambda b: b)


def _last_wins(data: bytes) -> bytes:
    return jcs.serialize(json.loads(data, parse_constant=jcs._reject_constant)).encode()  # noqa: SLF001


def fault_duplicate_last_wins(inp: dict) -> dict:
    """Wrong: accepts duplicate member names (last value wins) instead of rejecting."""
    return _result(b64d(inp["json"]), inp.get("recordedDigest"), _last_wins)


def fault_ignore_metadata_value_case(inp: dict) -> dict:
    """Wrong: lower-cases string values before hashing (hides metadata modifications)."""
    def canon(b: bytes) -> bytes:
        def low(v):
            if isinstance(v, str):
                return v.lower()
            if isinstance(v, list):
                return [low(x) for x in v]
            if isinstance(v, dict):
                return {k: low(x) for k, x in v.items()}
            return v
        return jcs.serialize(low(jcs.parse_strict(b))).encode()
    return _result(b64d(inp["json"]), inp.get("recordedDigest"), canon)


BASE_MANIFEST = {
    "schema": "veritrace.synthetic.manifest/0", "tenant": "tenant-synthetic-a", "source": "collector-01",
    "streamEpoch": 3, "sequence": 41, "evidenceVersion": 1,
    "rawSha256": "5f2c0a0b9a0d7e5b1c3e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8",
    "acquiredAt": "2026-12-06T10:00:00Z", "title": "Synthetic Évidence — 証拠", "classification": "SYNTHETIC",
}


class Exp02(Experiment):
    id = "EXP-02"
    harness_scope = "RFC 8785 canonical commitments over synthetic manifests, reference vectors and Registry diagnostics"
    params = {"randomEquivalents": ParamSpec(int, 24, 0, 500, "random reorder/whitespace renderings")}
    reference_sut = "veritrace_d01.experiments.exp02:reference_sut"
    faults = {
        "python-sorted-json": "veritrace_d01.experiments.exp02:fault_python_sorted_json",
        "stored-text-hash": "veritrace_d01.experiments.exp02:fault_stored_text",
        "duplicate-last-wins": "veritrace_d01.experiments.exp02:fault_duplicate_last_wins",
        "case-insensitive-values": "veritrace_d01.experiments.exp02:fault_ignore_metadata_value_case",
    }
    oracle_modules = [jcs, vectors]

    def definition(self) -> dict:
        return {
            "independentVariables": ["serialization (order, whitespace, escaping, number form)", "mutation"],
            "dependentVariables": ["canonical bytes digest", "acceptance/rejection", "match to recorded digest"],
            "controlled": ["I-JSON strict profile", "SHA-256"],
            "baseline": "alternate serializer diagnostic (python sorted json, stored text) as negative controls",
            "metrics": ["equivalent-rendering agreement", "invalid-input rejection", "mutation detection",
                        "vector agreement"],
            "failureConditions": ["any invalid input accepted (canonical: 'No invalid accepted')",
                                  "equivalent renderings produce different commitments",
                                  "modified metadata/source/version matches the recorded digest"],
            "registryDiscrepancy": "Guide v1.1 states RFC 8785; Registry commit 341ddd7 hashes its stored JSON "
                                   "root text. D01 keeps both representations separate and decides neither.",
            "formalPrerequisites": ["approved manifest schema and I-JSON profile (P16)",
                                    "authoritative Registry checksum representation (upstream reconciliation)",
                                    "genuine Registry evidence under authorization", "second implementation"],
            "acceptanceThreshold": "canonical: 'No invalid accepted' (exact invariant); no numeric threshold",
            "scopeLimit": "Canonical-form integrity of metadata only; says nothing about truth of the metadata. Registry rows are re-derived from published P04.01 evidence, never written.",
            "openDecisions": ["OD-JCS-1 number admission", "Registry checksum representation (CMP-05, BCB-04)"],
        }

    def oracle_self_check(self) -> list[dict]:
        out = []
        ok, why = vectors.available()
        if not ok:
            return [{"vector": "cyberphone", "pass": False, "detail": why}]
        for v in vectors.jcs_vectors():
            got = jcs.canonicalize(v["input"])
            out.append({"vector": v["id"], "pass": got == v["expected"].rstrip(b"\n"),
                        "expectedSha256": hashlib.sha256(v["expected"].rstrip(b"\n")).hexdigest()})
        p04 = json.loads(open(require_pinned("docs/integrations/runtime/P04_JCS_VECTORS.json"), "rb").read())
        for v in p04["vectors"]:
            for i, text in enumerate(v["inputs_utf8"]):
                try:
                    c = jcs.canonicalize(text)
                    passed = (c.decode() == v["expected_jcs_utf8"]
                              and hashlib.sha256(c).hexdigest() == v["expected_sha256"])
                except jcs.JcsError:
                    passed = v["expected_jcs_utf8"] is None
                out.append({"vector": f"P04/{v['id']}#{i}", "pass": passed})
        return out

    def generate(self, seed: int, params: dict) -> list[Case]:
        rng = random.Random(seed)
        cases: list[Case] = []
        base_digest = hashlib.sha256(jcs.serialize(BASE_MANIFEST).encode()).hexdigest()

        def add(stratum: str, text: bytes, recorded: str | None, note: str = "") -> None:
            exp = _result(text, recorded, jcs.canonicalize)
            cases.append(Case(f"EXP02-{len(cases):04d}", {"json": b64e(text), "recordedDigest": recorded},
                              exp, stratum, {"note": note}))

        # equivalent renderings of the same manifest must match the recorded commitment
        for i in range(params["randomEquivalents"]):
            items = list(BASE_MANIFEST.items())
            rng.shuffle(items)
            sep = rng.choice([(",", ":"), (", ", ": "), (",\n  ", " : ")])
            text = json.dumps(dict(items), separators=sep, ensure_ascii=rng.random() < 0.5).encode()
            add("equivalent-ordering", text, base_digest)
        add("unicode", '{"a":"é","b":"€","c":"\U0001F600","\U0001F600":1,"￿":2}'.encode(), None)
        add("unicode", b'{"x":"caf\\u00e9"}', hashlib.sha256('{"x":"café"}'.encode()).hexdigest(), "escape vs literal")
        add("escaping", b'{"s":"\\u0000\\u001f\\b\\f\\n\\r\\t\\"\\\\/"}', None)
        add("numbers", b'{"n":[1E21,1e20,0.000001,1e-7,-0,0.1,100.0,4.50,9007199254740993,333333333.33333329]}', None)
        add("numbers", b'{"n":1.0}', hashlib.sha256(b'{"n":1}').hexdigest(), "1.0 and 1 commit identically")
        add("duplicate-names", b'{"a":1,"a":1}', None)
        add("duplicate-names", b'{"m":{"k":"x","k":"y"}}', None)
        add("unsupported-number", b'{"x":NaN}', None)
        add("unsupported-number", b'{"x":Infinity}', None)
        add("unsupported-number", b'{"x":1e400}', None)
        add("unsupported-number", b'{"x":-1e400}', None)
        add("malformed", b'{"x":1,}', None)
        add("malformed", b'\xff\xfe{}', None)
        add("malformed", b'{"x":"\\ud800"}', None, "lone surrogate")
        for field, value, stratum in (("classification", "Synthetic", "modified-metadata"),
                                      ("title", "Synthetic Evidence — 証拠", "modified-metadata"),
                                      ("source", "collector-02", "modified-source-identity"),
                                      ("evidenceVersion", 2, "modified-evidence-version"),
                                      ("rawSha256", BASE_MANIFEST["rawSha256"][:-1] + "9", "modified-metadata")):
            m = dict(BASE_MANIFEST)
            m[field] = value
            add(stratum, json.dumps(m).encode(), base_digest, f"{field} changed")
        stored = json.dumps(BASE_MANIFEST, indent=2).encode()
        add("canonical-vs-stored", stored, hashlib.sha256(stored).hexdigest(),
            "recorded digest is over stored text; canonical commitment must NOT match it")
        add("canonical-vs-stored", stored, base_digest, "same stored text against canonical commitment")
        if vectors.available()[0]:
            for v in vectors.jcs_vectors():
                exp = {"accepted": True, "digest": hashlib.sha256(v["expected"].rstrip(b"\n")).hexdigest(),
                       "matchesRecorded": None}
                cases.append(Case(f"EXP02-{len(cases):04d}", {"json": b64e(v["input"]), "recordedDigest": None},
                                  exp, "rfc8785-vector", {"vector": v["id"], "expectedFrom": "cyberphone output file"}))
        return cases

    def metrics(self, cases, results) -> dict:
        invalid = [c for c in cases if not c.expected["accepted"]]
        accepted_invalid = sum(1 for c in invalid if (r := results.get(c.case_id)) and r.ok
                               and r.output.get("accepted"))
        mods = [c for c in cases if c.stratum.startswith("modified") or c.case_id and c.stratum == "canonical-vs-stored"]
        truth = [c.expected["matchesRecorded"] is False for c in mods]
        pred = [bool((r := results.get(c.case_id)) and r.ok and r.output.get("matchesRecorded") is False) for c in mods]
        eq = [c for c in cases if c.stratum == "equivalent-ordering"]
        eq_ok = sum(1 for c in eq if (r := results.get(c.case_id)) and r.ok and r.output.get("matchesRecorded"))
        vec = [c for c in cases if c.stratum == "rfc8785-vector"]
        vec_ok = sum(1 for c in vec if (r := results.get(c.case_id)) and r.ok and r.output == c.expected)
        return {
            "invalidInputs": len(invalid), "invalidAccepted": accepted_invalid,
            "mutationDetection": Confusion.from_labels(truth, pred).to_json(),
            "equivalentRenderings": len(eq), "equivalentRenderingsMatched": eq_ok,
            "equivalentAgreement": as_json(eq_ok / len(eq) if eq else None),
            "rfc8785Vectors": len(vec), "rfc8785VectorsAgree": vec_ok,
        }

    def engine_checks(self, cases):
        adapter = package_c_adapter("package-c:engine-B-jcs", "veritrace_d01.engines.package_c:jcs_digest")

        def compare(case, out):
            exp = case.expected
            if not exp["accepted"]:
                return (out.get("accepted") is False, f"engine {out}")
            return (out.get("accepted") is True and out.get("sha256") == exp["digest"], f"engine {out}")

        return [EngineCheck(adapter, lambda c: True, "Package C engine B (RFC 8785 via rfc8785 package) on all cases",
                            compare)]

    def extra_checks(self) -> list[dict]:
        return [registry_rederivation()]

    def historical(self) -> list[dict]:
        return [
            {"source": "docs/evidence/P04.01/CHECKSUM_COMPARISON.json", "claim": "17 native Registry commitments: "
             "stored-text/four routes 17/17, independent pinned input 17/17, RFC 8785 2/17",
             "rerunHere": False, "evidenceLevel": "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE (genuine native laboratory run P04.01)"},
            {"package": "C", "commit": "abc5b7a4b4e5594502e04742524b4d075ae79ffb",
             "claim": "registry_contract INDETERMINATE for all 17; stored text 17/17, original bytes 16/17, RFC 8785 2/17",
             "rerunHere": False, "evidenceLevel": "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE"},
        ]


def registry_rederivation() -> dict:
    """Recompute, offline, which representation each preserved P04.01 commitment matches."""
    cmp = json.loads(open(require_pinned("docs/evidence/P04.01/CHECKSUM_COMPARISON.json"), "rb").read())
    http = [json.loads(line) for line in open(require_pinned("docs/evidence/P04.01/HTTP_EVIDENCE.jsonl"), "rb")]
    bodies = {h["label"]: h["bodyUtf8"].encode("utf-8") for h in http if h["method"] in ("POST", "PUT")}
    rows, agree = [], 0
    counts = {"originalBytes": 0, "rfc8785": 0, "rfc8785Rejected": 0}
    for f in cmp["fixtures"]:
        body = bodies.get(f["httpEvidenceLabel"])
        onchain = f["onchain"].lower().removeprefix("0x")
        raw_match = body is not None and hashlib.sha256(body).hexdigest() == onchain
        try:
            jcs_match = body is not None and jcs.canonical_sha256(body) == onchain
        except jcs.JcsError:
            jcs_match = False
            counts["rfc8785Rejected"] += 1
        counts["originalBytes"] += raw_match
        counts["rfc8785"] += jcs_match
        same = jcs_match == f["rfc8785Matches"]
        agree += same
        rows.append({"fixture": f["fixture"], "originalBytesMatch": raw_match, "rfc8785Match": jcs_match,
                     "recordedRfc8785Matches": f["rfc8785Matches"], "agreesWithRecord": same})
    status = Status.PASS if agree == len(rows) and len(rows) == 17 else Status.FAIL
    return {"id": "EXP02-REGISTRY-REDERIVATION", "status": status,
            "evidenceLevel": "NEWLY_EXECUTED_OFFLINE_REDERIVATION_OF_HISTORICAL_GENUINE_EVIDENCE",
            "fixtures": len(rows), "counts": counts, "agreementWithRecordedRfc8785Column": f"{agree}/{len(rows)}",
            "interpretation": "Reproduces the recorded RFC 8785 result per fixture from preserved request bytes. "
                              "Does not establish which representation the Registry contract intends; no live "
                              "Registry was contacted.", "rows": rows}

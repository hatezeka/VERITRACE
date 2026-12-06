"""EXP-01 Original Evidence Content Integrity (harness).

Integrity only: a VALID verdict means the presented bytes equal the originally recorded bytes
under SHA-256. It says nothing about factual truth or source authenticity.
"""
from __future__ import annotations

import hashlib
import random

from ..adapters import package_c_adapter
from ..hashing import b64d, b64e
from ..metrics import Confusion, as_json, summarize
from ..oracles import sha256 as oracle
from .base import Case, EngineCheck, Experiment, ParamSpec

STRATA = ("unmodified", "single-byte", "multi-byte", "truncated", "appended", "empty", "binary", "large-bounded")


def _verdict(presented: bytes, recorded_digest: str) -> str:
    return "VALID" if hashlib.sha256(presented).hexdigest() == recorded_digest else "INVALID"


# --------------------------------------------------------------------------- systems under test
def reference_sut(inp: dict) -> str:
    return _verdict(b64d(inp["presented"]), inp["recordedDigest"])


def fault_length_only(inp: dict) -> str:
    """Wrong: compares only lengths (misses same-length modifications)."""
    return "VALID" if len(b64d(inp["presented"])) == inp["recordedSize"] else "INVALID"


def fault_prefix_only(inp: dict) -> str:
    """Wrong: hashes at most the first `recordedSize` bytes, so appended data is accepted."""
    data = b64d(inp["presented"])[: inp["recordedSize"]]
    return _verdict(data, inp["recordedDigest"])


def fault_newline_normalising(inp: dict) -> str:
    """Wrong: ignores one trailing newline before comparing (violates the exact-bytes rule)."""
    data = b64d(inp["presented"])
    candidates = {hashlib.sha256(data).hexdigest()}
    if data.endswith(b"\n"):
        candidates.add(hashlib.sha256(data[:-1]).hexdigest())
    return "VALID" if inp["recordedDigest"] in candidates else "INVALID"


def fault_accept_all(inp: dict) -> str:
    return "VALID"


class Exp01(Experiment):
    id = "EXP-01"
    harness_scope = "Byte-level SHA-256 integrity verdicts over project-generated synthetic evidence"
    params = {
        "largeBytes": ParamSpec(int, 4 * 1024 * 1024, 1024, 64 * 1024 * 1024, "size of the large bounded object"),
        "originals": ParamSpec(int, 6, 2, 50, "number of distinct original objects"),
    }
    reference_sut = "veritrace_d01.experiments.exp01:reference_sut"
    faults = {
        "length-only": "veritrace_d01.experiments.exp01:fault_length_only",
        "prefix-only": "veritrace_d01.experiments.exp01:fault_prefix_only",
        "newline-normalising": "veritrace_d01.experiments.exp01:fault_newline_normalising",
        "accept-all": "veritrace_d01.experiments.exp01:fault_accept_all",
    }
    oracle_modules = [oracle]

    def definition(self) -> dict:
        return {
            "independentVariables": ["presented byte content (mutation class)", "object size"],
            "dependentVariables": ["integrity verdict", "verification latency", "throughput"],
            "controlled": ["SHA-256 (FIPS 180-4)", "fixture encoding (base64 transport, exact bytes)"],
            "baseline": "independent digest comparison computed at fixture generation (sealed)",
            "metrics": ["changed-content detection rate", "unchanged acceptance rate", "false acceptances",
                        "false rejections", "per-case latency", "throughput bytes/s", "worker peak RSS"],
            "positiveClass": "changed content (any presented byte sequence != original)",
            "failureConditions": ["any changed object accepted", "any unchanged object rejected",
                                  "oracle fails FIPS known answers"],
            "acceptanceThreshold": "canonical: 'All expected results' (exact invariant); no numeric threshold",
            "scopeLimit": "Integrity is not factual truth or source authenticity.",
            "formalPrerequisites": ["integrated evidence intake/verification implementation (M07/M08/M22, P15/P16)",
                                    "CEIB generator approved and pinned", "second implementation per protocol "
                                    "('All cases on two implementations')", "independent evaluator (P38)"],
            "openDecisions": ["CEIB internal policy pending (DS09 PROPOSED)"],
        }

    def oracle_self_check(self) -> list[dict]:
        return oracle.self_check()

    def generate(self, seed: int, params: dict) -> list[Case]:
        rng = random.Random(seed)
        cases: list[Case] = []
        n = 0

        def add(stratum: str, original: bytes, presented: bytes) -> None:
            nonlocal n
            digest = oracle.digest(original)
            expected = "VALID" if presented == original else "INVALID"
            cases.append(Case(f"EXP01-{n:04d}", {"presented": b64e(presented), "recordedDigest": digest,
                                                 "recordedSize": len(original)},
                              expected, stratum, {"bytes": len(presented)}))
            n += 1

        for i in range(params["originals"]):
            size = rng.randrange(1, 4096)
            orig = rng.randbytes(size)
            if i == 0:
                orig = b"synthetic evidence line\n"  # exercises the trailing-newline fault
            add("unmodified", orig, orig)
            pos = rng.randrange(len(orig))
            flipped = bytearray(orig)
            flipped[pos] ^= 1 << rng.randrange(8)
            add("single-byte", orig, bytes(flipped))
            multi = bytearray(orig)
            for p in rng.sample(range(len(orig)), min(len(orig), rng.randrange(2, 9))):
                multi[p] = (multi[p] + rng.randrange(1, 256)) % 256
            add("multi-byte", orig, bytes(multi))
            add("truncated", orig, orig[: rng.randrange(len(orig))])
            add("appended", orig, orig + (b"\n" if i == 0 else rng.randbytes(rng.randrange(1, 64))))
        # an original without a trailing newline presented with exactly one appended newline: detects
        # verifiers that normalise line endings (mutation check exp01-exact-bytes)
        add("appended", b"synthetic evidence line", b"synthetic evidence line\n")
        add("empty", b"", b"")
        add("empty", b"x", b"")
        allbytes = bytes(range(256)) * 4
        add("binary", allbytes, allbytes)
        swapped = bytearray(allbytes)
        swapped[0], swapped[1] = swapped[1], swapped[0]
        add("binary", allbytes, bytes(swapped))  # same length, same multiset of bytes
        big = random.Random(seed + 1).randbytes(params["largeBytes"])
        add("large-bounded", big, big)
        tail = bytearray(big)
        tail[-1] ^= 0x80
        add("large-bounded", big, bytes(tail))
        return cases

    def metrics(self, cases, results) -> dict:
        truth, pred = [], []
        lat_per_mib, sizes = [], 0
        for c in cases:
            r = results.get(c.case_id)
            changed = c.expected == "INVALID"
            if r is None or not r.ok:
                truth.append(changed)
                pred.append(False)  # timeout/error = non-detection (conservative); counted separately below
                continue
            truth.append(changed)
            pred.append(r.output != "VALID")
            if r.elapsed_ns and c.meta["bytes"] >= 1024:
                lat_per_mib.append(r.elapsed_ns / 1e9 / (c.meta["bytes"] / 2**20))
            sizes += c.meta["bytes"]
        cm = Confusion.from_labels(truth, pred)
        errors = sum(1 for c in cases if c.case_id in results and not results[c.case_id].ok)
        return {
            "confusion": cm.to_json(),
            "changedDetectionRate": as_json(cm.recall()),
            "unchangedAcceptanceRate": as_json(cm.specificity()),
            "falseAcceptances": cm.fn, "falseRejections": cm.fp, "errorsOrTimeouts": errors,
            "secondsPerMiB": summarize(lat_per_mib) if lat_per_mib else None,
            "bytesProcessed": sizes,
            "note": "Latency is measured inside the worker around one SUT call (includes base64 decode); "
                    "harness SUT only, not product throughput.",
        }

    def engine_checks(self, cases):
        adapter = package_c_adapter("package-c:engine-A-raw", "veritrace_d01.engines.package_c:raw_verify")

        def compare(case, out):
            return (out.get("outcome") == case.expected, f"engine outcome {out}")

        return [EngineCheck(adapter, lambda c: True, "Package C engine A (raw SHA-256) on every EXP-01 case",
                            compare)]

    def historical(self) -> list[dict]:
        return [{"package": "C", "commit": "abc5b7a4b4e5594502e04742524b4d075ae79ffb",
                 "claim": "Engine A raw SHA-256 with FIPS KATs within 589 C01 tests",
                 "evidenceLevel": "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE", "rerunHere": False}]

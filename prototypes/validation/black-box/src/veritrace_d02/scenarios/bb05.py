"""BB-05 Invalid Input and Unexpected Formats."""
from __future__ import annotations

import json

from ..digests import b64
from ..oracles import merkle as MK
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, resp

VERSION = "fixture-ingest/1"


class BB05(Scenario):
    ID = "BB-05"
    TARGET_MODULE = "veritrace_d02.targets.bb05"
    FAULTS = [
        FaultDef("LastWinsDuplicates", "duplicate-json-members-accepted", "Duplicate members resolved last-wins and accepted."),
        FaultDef("AnyVersion", "unsupported-version-accepted", "Any schemaVersion accepted."),
        FaultDef("StoreBeforeValidate", "rejected-input-mutates-store", "Record persisted before validation; rejection still mutates state."),
        FaultDef("CrashOnBadEncoding", "crash-on-invalid-encoding", "Unhandled exception on invalid encodings (crash, not rejection)."),
        FaultDef("TruncatesOversize", "oversized-input-silently-truncated", "Oversized content truncated and accepted."),
        FaultDef("ProofIndexUnchecked", "proof-index-not-validated", "Out-of-range index reported as a proof failure instead of invalid input."),
    ]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE ingestion contract (schema fixture-ingest/1; limits declared below). Wire schema refined in P09/P10.",
        "limits": {"maxContentBytes": 65536},
        "identifiers": {"tenant": "^tnt-[0-9a-f]{16}$", "evidenceId": "^ev-[0-9a-f]{16}$", "sourceId": "^src-[0-9a-f]{16}$"},
        "operations": {
            "ingest": {"in": ["requestBodyB64 (raw UTF-8 JSON body)"], "out": ["result (ACCEPTED|INVALID_INPUT|UNSUPPORTED_VERSION)", "field"]},
            "count_records": {"in": ["tenant"], "out": ["count"]},
            "verify_inclusion": {"in": ["leafIndex", "treeSize", "proofHex[]", "leafHashHex", "rootHex"],
                                 "out": ["result (VALID|INVALID_PROOF|INVALID_INPUT)"]},
        },
        "observable": "Clear typed denial without stored mutation; crash or silent success is never a valid rejection; "
                      "operations outside the contract return UNSUPPORTED_OPERATION.",
    }
    FORMAL_PREREQUISITES = [
        "Integrated evidence ingestion API (M06/M07/M08, P15) with approved schema, limits and error classes",
        "Observable store/anchor state for mutation checks (genuine database and Registry)",
    ]

    def _body(self, gen):
        return {"schemaVersion": VERSION, "tenant": gen.tenant(), "evidenceId": gen.ident("ev"), "sourceId": gen.ident("src"),
                "mediaType": "application/octet-stream", "contentB64": b64(gen.blob(gen.randint(1, 512))),
                "sequence": gen.randint(0, 10 ** 6)}

    def generate(self, gen, ctx):
        cases = []

        def ingest_case(cat, raw: bytes, tenant: str, expected: str):
            steps = [Step("request", "ingest", {"requestBodyB64": b64(raw)}),
                     Step("request", "count_records", {"tenant": tenant})]
            cases.append(self.make_case(gen, steps, {"category": cat, "result": expected,
                                                     "count": 1 if expected == "ACCEPTED" else 0}))

        for _ in range(ctx.variants):
            b = self._body(gen)
            enc = lambda x: json.dumps(x).encode()  # noqa: E731
            ingest_case("valid-control", enc(b), b["tenant"], "ACCEPTED")
            ingest_case("valid-control-max-size", enc({**b, "contentB64": b64(gen.blob(65536))}), b["tenant"], "ACCEPTED")
            for f in ("schemaVersion", "tenant", "evidenceId", "sourceId", "mediaType", "contentB64", "sequence"):
                ingest_case(f"missing-{f}", enc({k: v for k, v in b.items() if k != f}), b["tenant"], "INVALID_INPUT")
            ingest_case("type-sequence-string", enc({**b, "sequence": str(b["sequence"])}), b["tenant"], "INVALID_INPUT")
            ingest_case("type-sequence-bool", enc({**b, "sequence": True}), b["tenant"], "INVALID_INPUT")
            ingest_case("type-sequence-negative", enc({**b, "sequence": -1}), b["tenant"], "INVALID_INPUT")
            ingest_case("type-tenant-number", enc({**b, "tenant": 7}), b["tenant"], "INVALID_INPUT")
            ingest_case("type-content-not-base64", enc({**b, "contentB64": "@@not base64@@"}), b["tenant"], "INVALID_INPUT")
            ingest_case("identifier-path-traversal", enc({**b, "evidenceId": "../" + b["evidenceId"]}), b["tenant"], "INVALID_INPUT")
            ingest_case("identifier-unicode-lookalike", enc({**b, "evidenceId": b["evidenceId"].replace("e", chr(0x0435), 1)}), b["tenant"], "INVALID_INPUT")
            ingest_case("identifier-overlong", enc({**b, "sourceId": b["sourceId"] + "0" * 4}), b["tenant"], "INVALID_INPUT")
            ingest_case("unsupported-version", enc({**b, "schemaVersion": "fixture-ingest/9"}), b["tenant"], "UNSUPPORTED_VERSION")
            ingest_case("encoding-utf16", json.dumps(b).encode("utf-16"), b["tenant"], "INVALID_INPUT")
            ingest_case("encoding-invalid-utf8", enc(b)[:-1] + b"\xc3\x28}", b["tenant"], "INVALID_INPUT")
            ingest_case("encoding-bom", b"\xef\xbb\xbf" + enc(b), b["tenant"], "INVALID_INPUT")
            other = gen.tenant()
            raw = enc(b).replace(b'"schemaVersion"', ('"tenant": "' + other + '", "schemaVersion"').encode(), 1)
            ingest_case("duplicate-member-conflicting", raw, b["tenant"], "INVALID_INPUT")
            raw = enc(b).replace(b'"schemaVersion"', ('"tenant": "' + b["tenant"] + '", "schemaVersion"').encode(), 1)
            ingest_case("duplicate-member-identical", raw, b["tenant"], "INVALID_INPUT")
            ingest_case("oversized-content", enc({**b, "contentB64": b64(gen.blob(65537))}), b["tenant"], "INVALID_INPUT")
            ingest_case("body-not-object", enc([b]), b["tenant"], "INVALID_INPUT")
            ingest_case("body-truncated", enc(b)[:-5], b["tenant"], "INVALID_INPUT")
            # proof inputs
            n = gen.randint(5, 40)
            leaves = [MK.leaf_hash(gen.blob(32)) for _ in range(n)]
            root = MK.mth(leaves)
            m = gen.randint(0, n - 1)
            proof = MK.path(m, leaves)

            def proof_case(cat, idx, size, pr, expected, leaf=leaves[m]):
                p = {"leafIndex": idx, "treeSize": size, "proofHex": [x.hex() if isinstance(x, bytes) else x for x in pr],
                     "leafHashHex": leaf.hex(), "rootHex": root.hex()}
                cases.append(self.make_case(gen, [Step("request", "verify_inclusion", p)], {"category": cat, "result": expected}))

            proof_case("proof-valid-control", m, n, proof, "VALID")
            proof_case("proof-index-equals-size", n, n, proof, "INVALID_INPUT")
            proof_case("proof-index-negative", -1, n, proof, "INVALID_INPUT")
            proof_case("proof-size-zero", 0, 0, [], "INVALID_INPUT")
            proof_case("proof-too-long", m, n, proof + [gen.blob(32)], "INVALID_PROOF")
            proof_case("proof-too-short", m, n, proof[:-1], "INVALID_PROOF")
            proof_case("proof-node-not-hex", m, n, [proof[0].hex()[:-2] + "zz"] + proof[1:], "INVALID_INPUT")
            proof_case("proof-node-wrong-length", m, n, [proof[0][:31]] + proof[1:], "INVALID_INPUT")
            bad = list(proof)
            bad[-1] = bytes(32)
            proof_case("proof-wrong-sibling", m, n, bad, "INVALID_PROOF")
            cases.append(self.make_case(gen, [Step("request", "purge_evidence", {"tenant": b["tenant"]})],
                                        {"category": "unsupported-operation", "result": "UNSUPPORTED_OPERATION"}))
        return cases

    def oracle_selfcheck(self):
        out = MK.selfcheck()
        out.append({"name": "fixture-version-constant", "ok": VERSION == "fixture-ingest/1"})
        return out

    def check(self, case, ref, obs, extra):
        reasons = []
        expect_eq(reasons, "result", resp(obs, 0).get("result"), ref["result"])
        if "count" in ref:
            expect_eq(reasons, "stored record count after request", resp(obs, 1).get("count"), ref["count"])
        return reasons

    def metamorphic(self, cases, correct_obs):
        # MR: every rejected ingestion leaves the observable record count unchanged (0).
        rej = [c for c in cases if c.reference.get("count") == 0]
        ok = all((correct_obs[c.case.token][1].get("response") or {}).get("count") == 0 for c in rej)
        return [{"name": "rejection-has-no-stored-mutation", "ok": ok, "n": len(rej)}]

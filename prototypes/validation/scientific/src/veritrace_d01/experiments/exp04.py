"""EXP-04 Merkle Proof Verification (harness) with PKG-0016 / PKG-0013 diagnostics.

Verdicts are compared only between runs that received the same trust inputs and policy.
The reported 12/96 Package A vs Package C disposition differences are preserved as
historical evidence; D01 does not claim equivalence of the two verifiers.
"""
from __future__ import annotations

import json
import random

from .. import repo
from ..adapters import package_c_adapter
from ..hashing import b64d, b64e, manifest_digest, sha256_hex
from ..metrics import Confusion
from ..oracles import jcs, merkle, vectors
from ..vocab import Status
from .base import Case, EngineCheck, Experiment, ParamSpec

PACKAGE_A_COMMIT = "25e2f4cb1f4e4f5a7f584fdad79c97e4aef4a8e4"
PACKAGE_A_FIXTURES = "prototypes/frontend/src/data/adapters/synthetic/a04/verificationFixtures.json"
PACKAGE_A_FIXTURES_SHA256 = "798ab11271ea6879aa0d1cb221b0963e801fe9371719e521d11e8f3e733d815a"
PACKAGE_A_RESULTS = "docs/cloud/package-a/a04/A04_RESULTS.json"


def _verify(inp: dict, *, bound_override="unset", naive=False, missing_is_valid=False, first_root=False) -> dict:
    roots = [b64d(r) for r in inp.get("trustedRoots") or []]
    if first_root and roots:
        roots = roots[:1]
    if missing_is_valid and not roots:
        return {"outcome": "VALID", "reason": "NO_ROOT_TO_CHECK"}
    bound = inp["policy"].get("maxProofNodes") if bound_override == "unset" else bound_override
    proof = [b64d(p) for p in inp["proof"]]
    leaf = b64d(inp["leafHash"])
    if naive:
        if not roots:
            return {"outcome": "MISSING", "reason": "NO_TRUSTED_ROOT"}
        idx, r = inp["index"], leaf
        for p in proof:
            r = merkle.node_hash(p, r) if idx & 1 else merkle.node_hash(r, p)
            idx >>= 1
        ok = len(set(roots)) == 1 and r == roots[0]
        return {"outcome": "VALID" if ok else "INVALID", "reason": "NAIVE"}
    v = merkle.verify_inclusion(leaf, inp["index"], inp["size"], proof, roots, max_proof_nodes=bound)
    return v.to_json()


def reference_sut(inp: dict) -> dict:
    if inp["kind"] == "consistency":
        return merkle.verify_consistency(inp["size1"], inp["size2"], b64d(inp["root1"]), b64d(inp["root2"]),
                                         [b64d(p) for p in inp["proof"]]).to_json()
    return _verify(inp)


def fault_naive_index_bits(inp: dict) -> dict:
    """Wrong: folds the path by index bits only (no tree-size binding, wrong for unbalanced trees)."""
    if inp["kind"] == "consistency":
        return reference_sut(inp)
    return _verify(inp, naive=True)


def fault_missing_root_valid(inp: dict) -> dict:
    if inp["kind"] == "consistency":
        return reference_sut(inp)
    return _verify(inp, missing_is_valid=True)


def fault_first_trusted_root_wins(inp: dict) -> dict:
    if inp["kind"] == "consistency":
        return reference_sut(inp)
    return _verify(inp, first_root=True)


def fault_ignore_resource_bound(inp: dict) -> dict:
    if inp["kind"] == "consistency":
        return reference_sut(inp)
    return _verify(inp, bound_override=None)


def fault_consistency_skip_first_root(inp: dict) -> dict:
    """Wrong: only checks that the proof reaches root2 (never binds root1)."""
    if inp["kind"] != "consistency":
        return reference_sut(inp)
    r1 = b64d(inp["root1"])
    out = merkle.verify_consistency(inp["size1"], inp["size2"], r1, b64d(inp["root2"]), [b64d(p) for p in inp["proof"]])
    if out.reason == "ROOT_MISMATCH":
        # recompute with any root1 the proof would imply
        return {"outcome": "VALID", "reason": "ROOT2_ONLY"}
    return out.to_json()


class Exp04(Experiment):
    id = "EXP-04"
    harness_scope = "RFC 9162 inclusion and consistency verdicts over synthetic trees, plus targeted diagnostics"
    params = {"maxTreeSize": ParamSpec(int, 33, 4, 512, "largest generated tree size"),
              "proofBound": ParamSpec(int, 64, 1, 4096, "resource-limited verifier bound (nodes before hashing)")}
    reference_sut = "veritrace_d01.experiments.exp04:reference_sut"
    faults = {
        "naive-index-bits": "veritrace_d01.experiments.exp04:fault_naive_index_bits",
        "missing-root-valid": "veritrace_d01.experiments.exp04:fault_missing_root_valid",
        "first-trusted-root-wins": "veritrace_d01.experiments.exp04:fault_first_trusted_root_wins",
        "ignore-resource-bound": "veritrace_d01.experiments.exp04:fault_ignore_resource_bound",
        "consistency-skip-first-root": "veritrace_d01.experiments.exp04:fault_consistency_skip_first_root",
    }
    oracle_modules = [merkle, vectors]

    def definition(self) -> dict:
        return {
            "independentVariables": ["tree shape and size", "leaf index", "proof path", "trusted roots", "policy bound"],
            "dependentVariables": ["verdict (VALID/INVALID/MISSING/INDETERMINATE)", "proof size"],
            "controlled": ["RFC 9162 tree profile (SHA-256, 0x00/0x01 prefixes)", "strict 32-byte node width"],
            "baseline": "independent root rebuild from all leaves (oracle builds trees itself)",
            "metrics": ["exact verdict agreement", "false acceptance", "false rejection", "proof length"],
            "failureConditions": ["any invalid proof accepted", "verdicts compared across different trust inputs"],
            "acceptanceThreshold": "canonical: 'Exact oracle agreement' (exact invariant); no numeric threshold",
            "formalPrerequisites": ["integrated verifier (M07/M12/M22, P17)", "authenticated tree size (OD-MERKLE-1)",
                                    "signed checkpoint encoding (C01-07)", "independent evaluator"],
            "scopeLimit": "Proof verification against supplied trusted roots; root distribution and checkpoint authenticity are outside this experiment.",
            "openDecisions": ["OD-MERKLE-1", "OD-MERKLE-2 node width", "OD-A04-03 proof bound classification",
                              "OD-A04-04 conflicting trusted references"],
        }

    def oracle_self_check(self) -> list[dict]:
        ok, why = vectors.available()
        if not ok:
            return [{"vector": "transparency-dev", "pass": False, "detail": why}]
        agree = {True: 0, False: 0}
        width_dependent = []
        for v in vectors.merkle_vectors():
            res = {}
            for strict in (True, False):
                if v["kind"] == "inclusion":
                    r = merkle.verify_inclusion(v["leaf"], v["index"], v["size"], v["proof"], [v["root"]],
                                                strict_width=strict)
                else:
                    r = merkle.verify_consistency(v["size1"], v["size2"], v["root1"], v["root2"], v["proof"],
                                                  strict_width=strict)
                res[strict] = (r.outcome == "VALID") != v["wantErr"]
            if res[True] and res[False]:
                agree[True] += 1
            elif res[True] != res[False]:
                width_dependent.append(v["id"])
            else:
                agree[False] += 1
        checks = [{"vector": "transparency-dev (width-independent)", "pass": agree[False] == 0 and agree[True] > 0,
                   "agree": agree[True], "disagree": agree[False]},
                  {"vector": "transparency-dev (node-width policy dependent)", "pass": len(width_dependent) <= 2,
                   "vectors": width_dependent,
                   "note": "decided by OD-MERKLE-2 width policy, not by tree algorithm"}]
        leaves = [merkle.leaf_hash(bytes([i])) for i in range(17)]
        checks.append({"vector": "rebuild: every inclusion proof of a 17-leaf tree", "pass": all(
            merkle.verify_inclusion(leaves[m], m, 17, merkle.inclusion_path(m, leaves), [merkle.mth(leaves)]).outcome
            == "VALID" for m in range(17))})
        return checks

    def generate(self, seed: int, params: dict) -> list[Case]:
        rng = random.Random(seed)
        cases: list[Case] = []
        bound = params["proofBound"]

        def add(stratum: str, inp: dict) -> None:
            exp = reference_sut(inp)  # oracle verdict, computed before any SUT runs and sealed
            cases.append(Case(f"EXP04-{len(cases):04d}", inp, exp, stratum, {"proofNodes": len(inp.get("proof", []))}))

        sizes = sorted({1, 2, 3, 4, 5, 7, 8, 9, 16, 17, params["maxTreeSize"], rng.randrange(10, params["maxTreeSize"] + 1)})
        for n in sizes:
            leaves = [merkle.leaf_hash(rng.randbytes(16)) for _ in range(n)]
            root = merkle.mth(leaves)
            other_root = merkle.mth([merkle.leaf_hash(b"other")] + leaves[1:])
            for m in sorted({0, n - 1, rng.randrange(n)}):
                path = merkle.inclusion_path(m, leaves)

                def inc(stratum, *, leaf=leaves[m], index=m, size=n, proof=path, roots=(root,), pol=bound):
                    add(stratum, {"kind": "inclusion", "leafHash": b64e(leaf), "index": index, "size": size,
                                  "proof": [b64e(p) for p in proof], "trustedRoots": [b64e(r) for r in roots],
                                  "policy": {"maxProofNodes": pol}})

                inc("valid")
                inc("incorrect-leaf", leaf=merkle.leaf_hash(b"not-a-member"))
                if path:
                    k = rng.randrange(len(path))
                    bad = bytearray(path[k])
                    bad[rng.randrange(32)] ^= 1 << rng.randrange(8)
                    inc("incorrect-sibling", proof=path[:k] + [bytes(bad)] + path[k + 1:])
                    inc("truncated-proof", proof=path[:-1])
                inc("incorrect-root", roots=(other_root,))
                if n > 1:
                    inc("incorrect-index", index=(m + 1) % n)
                inc("incorrect-size", size=n + 1)
                if n > 1:
                    inc("incorrect-size", size=n - 1, index=min(m, n - 2))
                inc("extended-proof", proof=path + [rng.randbytes(32)])
                inc("malformed-node", proof=path + [b"\x00" * 31] if path else [b"\x00" * 31])
                inc("index-outside-tree", index=n)
                inc("missing-trusted-root", roots=())
                inc("conflicting-trusted-roots", roots=(root, other_root))
                oversized = path + [rng.randbytes(32) for _ in range(bound + 1 - len(path))]
                inc("oversized-proof-bounded", proof=oversized)
                inc("oversized-proof-unbounded", proof=oversized, pol=None)
            for m in sorted({1, n // 2 or 1, n}):
                if m > n:
                    continue
                proof = merkle.consistency_proof(m, leaves)
                r1 = merkle.mth(leaves[:m])

                def con(stratum, *, size1=m, size2=n, root1=r1, root2=root, prf=proof):
                    add(stratum, {"kind": "consistency", "size1": size1, "size2": size2, "root1": b64e(root1),
                                  "root2": b64e(root2), "proof": [b64e(p) for p in prf]})

                con("consistency-valid")
                con("consistency-wrong-root1", root1=other_root if m != n else merkle.leaf_hash(b"x"))
                con("consistency-wrong-root2", root2=other_root if other_root != r1 else merkle.leaf_hash(b"y"))
                if proof:
                    con("consistency-truncated", prf=proof[:-1])
        return cases

    def compare(self, case, output):
        return (isinstance(output, dict) and output.get("outcome") == case.expected["outcome"],
                f"got {output} expected {case.expected}")

    def metrics(self, cases, results) -> dict:
        truth = [c.expected["outcome"] == "VALID" for c in cases]
        pred = [bool((r := results.get(c.case_id)) and r.ok and r.output.get("outcome") == "VALID") for c in cases]
        cm = Confusion.from_labels(truth, pred)
        sizes = [c.meta["proofNodes"] for c in cases if c.stratum == "valid"]
        return {"acceptance": cm.to_json(), "falseAcceptances": cm.fp, "falseRejections": cm.fn,
                "validProofNodes": {"min": min(sizes), "max": max(sizes)} if sizes else None,
                "note": "positive class = VALID verdict"}

    def engine_checks(self, cases):
        adapter = package_c_adapter("package-c:engine-E-merkle", "veritrace_d01.engines.package_c:merkle_inclusion")

        def eligible(c: Case) -> bool:
            # same trust inputs only: Package C takes one trusted root and has no pre-hash bound
            return (c.input["kind"] == "inclusion" and len(c.input["trustedRoots"]) <= 1
                    and c.stratum != "oversized-proof-bounded")

        def compare(case, out):
            return ((out.get("outcome") == "VALID") == (case.expected["outcome"] == "VALID"),
                    f"engine {out} oracle {case.expected}")

        return [EngineCheck(adapter, eligible, "Package C engine E inclusion, comparable trust inputs only "
                            "(single trusted root, unbounded); success vs non-success", compare)]

    def extra_checks(self) -> list[dict]:
        return [pkg_0016_diagnostic(), pkg_0013_diagnostic()]

    def historical(self) -> list[dict]:
        return [{"package": "A", "commit": PACKAGE_A_COMMIT,
                 "claim": "96 Package C runs vs browser verifier: 1568 comparable check cells, 1562 identical, 6 differ "
                          "(PKG-SYN-0016 merkle_inclusion); dispositions differ in 12 of 96 runs (7 POL-SYN-ANCHORED x "
                          "TC-SYN-CONFLICT runs from differing inputs; 5 PKG-SYN-0016 runs). No difference yields "
                          "success in either engine.",
                 "rerunHere": False, "evidenceLevel": "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE", "equivalenceClaimed": False}]


def _package_a_fixtures() -> dict:
    data = repo.show_bytes(PACKAGE_A_COMMIT, PACKAGE_A_FIXTURES)
    if sha256_hex(data) != PACKAGE_A_FIXTURES_SHA256:
        raise RuntimeError("Package A fixture digest mismatch")
    return json.loads(data)


def pkg_0016_diagnostic() -> dict:
    """Re-run the oversized PKG-SYN-0016 proof under both policies with the D01 oracle and,
    if available, the live Package C engine; compare classification, not algorithm."""
    if not repo.commit_exists(PACKAGE_A_COMMIT):
        return {"id": "EXP04-PKG-0016", "status": Status.BLOCKED, "reason": "Package A commit not fetched"}
    fx = _package_a_fixtures()
    pkg = json.loads(next(p for p in fx["packages"] if p["id"] == "PKG-SYN-0016")["text"])
    m = pkg["merkle"]
    h_m = bytes.fromhex(jcs.canonical_sha256(pkg["manifest"]["text"]))
    leaf = merkle.leaf_hash(h_m)
    proof = [bytes.fromhex(p) for p in m["proof"]]
    root = bytes.fromhex(m["root"])
    strict = merkle.verify_inclusion(leaf, m["leafIndex"], m["treeSize"], proof, [root])
    bounded = merkle.verify_inclusion(leaf, m["leafIndex"], m["treeSize"], proof, [root], max_proof_nodes=64)
    need = merkle.expected_inclusion_length(m["leafIndex"], m["treeSize"])
    prefix = merkle.verify_inclusion(leaf, m["leafIndex"], m["treeSize"], proof[:need], [root])
    # positive control: same leaf derivation on the valid PKG-SYN-0001 package must verify
    p1 = json.loads(next(p for p in fx["packages"] if p["id"] == "PKG-SYN-0001")["text"])
    control = merkle.verify_inclusion(merkle.leaf_hash(bytes.fromhex(jcs.canonical_sha256(p1["manifest"]["text"]))),
                                      p1["merkle"]["leafIndex"], p1["merkle"]["treeSize"],
                                      [bytes.fromhex(x) for x in p1["merkle"]["proof"]],
                                      [bytes.fromhex(p1["merkle"]["root"])])
    live_c = None
    adapter = package_c_adapter("package-c:engine-E-merkle", "veritrace_d01.engines.package_c:merkle_inclusion")
    from ..adapters import Limits  # noqa: PLC0415
    from ..vocab import Availability  # noqa: PLC0415

    if adapter.availability()[0] == Availability.AVAILABLE:
        rec = adapter.execute([{"caseId": "PKG-SYN-0016", "input": {
            "leafHash": b64e(leaf), "index": m["leafIndex"], "size": m["treeSize"], "proof": [b64e(p) for p in proof],
            "trustedRoots": [b64e(root)]}}], Limits(60, 1024, 60))
        live_c = rec.results["PKG-SYN-0016"].output
    historical = {"browser": ["INDETERMINATE", "BOUND_EXCEEDED"], "packageC": ["INVALID", "INVALID_PROOF"]}
    both_non_success = strict.outcome != "VALID" and bounded.outcome != "VALID" and control.outcome == "VALID"
    reproduced = (bounded.outcome == historical["browser"][0]
                  and (live_c or {}).get("outcome") == historical["packageC"][0])
    return {
        "id": "EXP04-PKG-0016", "status": Status.PASS if both_non_success and reproduced else Status.FAIL,
        "evidenceLevel": "NEWLY_EXECUTED_REFERENCE_ENGINE_CHECK on published synthetic fixture",
        "fixture": {"commit": PACKAGE_A_COMMIT, "path": PACKAGE_A_FIXTURES, "sha256": PACKAGE_A_FIXTURES_SHA256},
        "proofNodes": len(proof), "requiredNodes": need, "treeSize": m["treeSize"], "leafIndex": m["leafIndex"],
        "d01StrictUnbounded": strict.to_json(), "d01Bounded64": bounded.to_json(),
        "d01RequiredPrefixOnly": prefix.to_json(), "positiveControlPKG0001": control.to_json(), "packageCLive": live_c, "historical": historical,
        "classification": "Invalid oversized proof: both policies are non-success. The difference is a resource-"
                          "policy classification (INDETERMINATE/BOUND_EXCEEDED before hashing vs INVALID after "
                          "length check), not an algorithmic disagreement. Disposition alignment is open (OD-A04-03).",
    }


def pkg_0013_diagnostic() -> dict:
    """Show that runs over TC-SYN-CONFLICT are not comparable: the two verifiers received different trust inputs."""
    if not repo.commit_exists(PACKAGE_A_COMMIT):
        return {"id": "EXP04-PKG-0013", "status": Status.BLOCKED, "reason": "Package A commit not fetched"}
    fx = _package_a_fixtures()
    tc = next(t for t in fx["trustConfigurations"] if t["configId"] == "TC-SYN-CONFLICT")
    browser_inputs = {"external": tc["external"]}
    package_c_inputs = {"external": tc["external"][:1]}  # documented: Package C receives only the first reference
    run_browser = {"trustInputDigest": manifest_digest(browser_inputs), "policyDigest": "POL-SYN-ANCHORED"}
    run_c = {"trustInputDigest": manifest_digest(package_c_inputs), "policyDigest": "POL-SYN-ANCHORED"}
    comparable, why = merkle.comparable(run_browser, run_c)
    same = merkle.comparable(run_browser, dict(run_browser))
    a04 = json.loads(repo.show_bytes(PACKAGE_A_COMMIT, PACKAGE_A_RESULTS))
    precision = json.dumps(a04).count("Dispositions differ in 12 of 96 runs")
    return {
        "id": "EXP04-PKG-0013", "status": Status.PASS if not comparable and same[0] and precision else Status.FAIL,
        "externalReferencesInConfig": len(tc["external"]), "browserReceived": len(browser_inputs["external"]),
        "packageCReceived": len(package_c_inputs["external"]), "comparability": why,
        "historicalRecordFound": bool(precision),
        "preserved": "12/96 disposition differences (7 TC-SYN-CONFLICT runs from differing inputs; 5 PKG-SYN-0016)",
        "classification": "Outputs from different trust inputs are excluded from algorithmic-equivalence comparison; "
                          "full equivalence of Package A and Package C is not claimed.",
    }



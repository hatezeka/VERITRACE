"""EXP-07 Evidence Provenance and Chain of Custody (harness).

Oracle independence: cycles (Tarjan), ancestry (BFS), path counts (topological DP) and custody
sequences use separate algorithms from the reference SUT. Endpoint, tenant-scope, identity and
support classification share code between oracle mode and the SUT; that shared part is checked
against generator truth (what each family injects) in the oracle self-check. Residual
correlation is disclosed in D01_THREATS_TO_VALIDITY.md.
"""
from __future__ import annotations

import random

from ..hashing import b64d, b64e, manifest_bytes
from ..metrics import Confusion
from ..oracles import ed25519 as sig
from ..oracles import graph as oracle
from .base import Case, Experiment, ParamSpec

ACTORS = ("actor-collector", "actor-analyst", "actor-custodian")


def _actor_keys() -> dict[str, bytes]:
    return {a: sig.public_raw(sig.test_key(a)) for a in ACTORS}


def _sign(actor: str, body: dict) -> str:
    return b64e(sig.test_key(actor).sign(b"VERITRACE/D01-CUSTODY-FIXTURE/v0\x00" + manifest_bytes(body)))


def _verify(keys: dict, actor: str, body_bytes: bytes, signature_b64: str | None) -> bool:
    if signature_b64 is None or actor not in keys:
        return False
    ok, _ = sig.verify_signature(keys[actor], b"VERITRACE/D01-CUSTODY-FIXTURE/v0\x00" + body_bytes, b64d(signature_b64))
    return ok == "VALID"


def analyse(inp: dict, *, cycles_all_types=False, ignore_tenant=False, declared_is_verified=False,
            ignore_missing_custody=False, truncation_complete=False, oracle_mode=False) -> dict:
    keys = _actor_keys()
    nodes = {}
    identity_conflicts = set()
    for n in inp["nodes"]:
        if n["id"] in nodes and nodes[n["id"]]["digest"] != n["digest"]:
            identity_conflicts.add(n["id"])
        nodes.setdefault(n["id"], n)
    violations: set[tuple[str, str]] = {("conflicting-identity", i) for i in identity_conflicts}
    edges = inp["edges"]
    for e in edges:
        for end in (e["src"], e["dst"]):
            if end not in nodes:
                violations.add(("missing-reference", f"{e['id']}:{end}"))
        if not ignore_tenant and e["src"] in nodes and e["dst"] in nodes and (
                nodes[e["src"]]["tenant"] != nodes[e["dst"]]["tenant"] or nodes[e["src"]]["tenant"] != e["tenant"]):
            violations.add(("cross-scope", e["id"]))
    cyclic_types = ("derived_from", "custody_successor", "correlates_with") if cycles_all_types else oracle.ACYCLIC
    cyc_nodes: set[str] = set()
    for t in cyclic_types:
        te = [(e["src"], e["dst"]) for e in edges if e["type"] == t]
        found = oracle.tarjan_cyclic_nodes(sorted(nodes), te) if oracle_mode else _dfs_cycles(te)
        for nid in found:
            violations.add((f"forbidden-cycle:{t}", nid))
            cyc_nodes.add(nid)
    allowed_cycle_nodes = []
    if not cycles_all_types:
        te = [(e["src"], e["dst"]) for e in edges if e["type"] == "correlates_with"]
        allowed_cycle_nodes = sorted(oracle.tarjan_cyclic_nodes(sorted(nodes), te) if oracle_mode else _dfs_cycles(te))
    bad_edges = {v[1] for v in violations if v[0] == "cross-scope"} | {
        v[1].split(":")[0] for v in violations if v[0] == "missing-reference"}
    support = {}
    for e in edges:
        body = {k: e[k] for k in ("id", "src", "type", "dst", "tenant", "actor")}
        ok = (_verify(keys, e["actor"], manifest_bytes(body), e.get("signature")) and e["id"] not in bad_edges
              and e["src"] not in cyc_nodes and e["dst"] not in identity_conflicts and e["src"] not in identity_conflicts)
        support[e["id"]] = "VERIFIED" if ok or declared_is_verified else "DECLARED"
    custody = {}
    for ev_id, events in sorted(inp["custody"].items()):
        def check(e):
            return _verify(keys, e["actor"], e["body"].encode(), e.get("signature"))
        f = oracle.custody_findings(events, check) if oracle_mode else _custody(events, check)
        if ignore_missing_custody:
            f["missingSeq"] = []
            f["continuity"] = "CONTINUOUS" if not (f["conflictingSeq"] or f["invalidSignatureSeq"]) else "BROKEN"
        custody[ev_id] = f
    q = inp["query"]
    derivation = [(e["src"], e["dst"]) for e in edges if e["type"] == "derived_from" and e["id"] not in bad_edges]
    lineage, paths = None, None
    if q["evidence"] not in cyc_nodes:
        lineage = oracle.ancestors_bfs(q["evidence"], derivation) if oracle_mode else _dfs_ancestors(q["evidence"], derivation)
        try:
            paths = oracle.count_paths_dp(q["evidence"], derivation) if oracle_mode else _dfs_paths(q["evidence"], derivation)
        except ValueError:
            paths = None
    limit = q["projectionLimit"]
    projection = {"status": "PARTIAL" if lineage is not None and len(lineage) > limit and not truncation_complete
                  else "COMPLETE" if lineage is not None else "NOT_AVAILABLE",
                  "returned": None if lineage is None else min(len(lineage), limit)}
    return {"violations": sorted([list(v) for v in violations]), "allowedCycleNodes": allowed_cycle_nodes,
            "edgeSupport": dict(sorted(support.items())), "custody": custody, "lineage": lineage,
            "derivationPaths": paths, "projection": projection,
            "scope": "relationship and custody consistency only; not legal or forensic admissibility"}


def _dfs_cycles(edges):
    adj: dict[str, list[str]] = {}
    for a, b in edges:
        adj.setdefault(a, []).append(b)
        adj.setdefault(b, [])
    color, out = {}, set()
    for root in sorted(adj):
        if root in color:
            continue
        stack = [(root, iter(adj[root]))]
        path = [root]
        color[root] = 1
        while stack:
            v, it = stack[-1]
            w = next(it, None)
            if w is None:
                color[v] = 2
                stack.pop()
                path.pop()
                continue
            if color.get(w) == 1:
                out.update(path[path.index(w):])
            elif w not in color:
                color[w] = 1
                stack.append((w, iter(adj[w])))
                path.append(w)
    # nodes on any cycle: also include nodes in cycles reachable through finished nodes
    changed = True
    while changed:
        changed = False
        for a, b in edges:
            if a not in out and b in out and _reaches(b, a, adj):
                out.add(a)
                changed = True
    return out


def _reaches(src, dst, adj):
    seen, stack = {src}, [src]
    while stack:
        v = stack.pop()
        if v == dst:
            return True
        for w in adj.get(v, []):
            if w not in seen:
                seen.add(w)
                stack.append(w)
    return False


def _dfs_ancestors(start, edges):
    adj: dict[str, list[str]] = {}
    for a, b in edges:
        adj.setdefault(a, []).append(b)
    seen = set()

    def go(v):
        for w in adj.get(v, []):
            if w not in seen:
                seen.add(w)
                go(w)
    go(start)
    seen.discard(start)
    return sorted(seen)


def _dfs_paths(start, edges, limit=100000):
    adj: dict[str, list[str]] = {}
    for a, b in edges:
        adj.setdefault(a, []).append(b)
    count = 0
    stack = [(start, (start,))]
    while stack:
        v, trail = stack.pop()
        succ = adj.get(v, [])
        if not succ:
            count += 1
            if count > limit:
                raise ValueError("path bound exceeded")
            continue
        for w in succ:
            if w in trail:
                raise ValueError("cycle")
            stack.append((w, trail + (w,)))
    return count


def _custody(events, check):
    seqs = sorted({e["seq"] for e in events})
    missing = sorted(set(range(1, max(seqs) + 1)) - set(seqs)) if seqs else []
    dup, conf = [], []
    for s in seqs:
        es = [e for e in events if e["seq"] == s]
        bodies = [e["body"] for e in es]
        if len(es) > 1 and len(set(bodies)) == 1:
            dup.append(s)
        elif len(set(bodies)) > 1:
            conf.append(s)
    inv = sorted({e["seq"] for e in events if not check(e)})
    return {"missingSeq": missing, "duplicateSeq": dup, "conflictingSeq": conf, "invalidSignatureSeq": inv,
            "continuity": "CONTINUOUS" if not (missing or conf or inv) else "BROKEN"}


def reference_sut(inp):
    return analyse(inp)


def fault_correlation_cycles_forbidden(inp):
    return analyse(inp, cycles_all_types=True)


def fault_ignore_tenant_scope(inp):
    return analyse(inp, ignore_tenant=True)


def fault_declared_equals_verified(inp):
    return analyse(inp, declared_is_verified=True)


def fault_ignore_missing_custody(inp):
    return analyse(inp, ignore_missing_custody=True)


def fault_truncation_reported_complete(inp):
    return analyse(inp, truncation_complete=True)


FAMILIES = ("valid", "missing-reference", "conflicting-identity", "multiple-derivation-paths", "forbidden-cycle",
            "allowed-correlation-cycle", "cross-scope", "custody-valid", "custody-missing", "custody-duplicate",
            "custody-conflict", "custody-invalid-signature", "unsigned-declared-edge", "incomplete-projection")


class Exp07(Experiment):
    id = "EXP-07"
    harness_scope = "Typed provenance-graph invariants and custody-sequence checks over synthetic graph families"
    params = {"graphsPerFamily": ParamSpec(int, 3, 1, 100, "graphs per family"),
              "chainLength": ParamSpec(int, 6, 3, 200, "derivation chain length")}
    reference_sut = "veritrace_d01.experiments.exp07:reference_sut"
    faults = {
        "correlation-cycles-forbidden": "veritrace_d01.experiments.exp07:fault_correlation_cycles_forbidden",
        "ignores-tenant-scope": "veritrace_d01.experiments.exp07:fault_ignore_tenant_scope",
        "declared-equals-verified": "veritrace_d01.experiments.exp07:fault_declared_equals_verified",
        "ignores-missing-custody": "veritrace_d01.experiments.exp07:fault_ignore_missing_custody",
        "truncation-reported-complete": "veritrace_d01.experiments.exp07:fault_truncation_reported_complete",
    }
    oracle_modules = [oracle]

    def definition(self) -> dict:
        return {
            "independentVariables": ["edges", "chronology/sequence", "actor and signature", "omissions", "tenant"],
            "dependentVariables": ["invariant violations", "lineage (path recall)", "derivation path count",
                                   "edge support DECLARED/VERIFIED", "custody continuity", "projection completeness"],
            "controlled": ["tenant and input snapshot", "test keys (ephemeral)"],
            "baseline": "flat ledger comparator (canonical) — not implemented by the harness; comparative benefit is a "
                        "formal-experiment question",
            "metrics": ["violation detection precision/recall", "lineage exact agreement", "support classification "
                        "agreement", "custody finding agreement"],
            "failureConditions": ["forbidden cycle accepted", "declared relationship reported as verified",
                                  "truncated projection reported complete"],
            "formalPrerequisites": ["M10/M11/M22 implementation with persistence (P20/P21)",
                                    "approved custody attestation encoding", "hand-labelled path recovery set",
                                    "flat-ledger comparator", "independent evaluator"],
            "acceptanceThreshold": "canonical: 'All invariants and declared comparative benefit' - no comparative benefit is declared; none invented",
            "scopeLimit": "Relationship and custody consistency only; not legal or forensic admissibility.",
            "openDecisions": ["OD-G-1..6 (endpoint types etc.)", "custody attestation encoding",
                              "AC-P06-09 recipient verification of exported custody history"],
        }

    def oracle_self_check(self) -> list[dict]:
        checks = []
        cyc = oracle.tarjan_cyclic_nodes(["a", "b", "c", "d"], [("a", "b"), ("b", "c"), ("c", "a"), ("c", "d")])
        checks.append({"vector": "hand: 3-cycle plus tail", "pass": cyc == {"a", "b", "c"}})
        checks.append({"vector": "hand: self loop", "pass": oracle.tarjan_cyclic_nodes(["a"], [("a", "a")]) == {"a"}})
        checks.append({"vector": "hand: DAG has no cycle", "pass":
                       oracle.tarjan_cyclic_nodes(["a", "b", "c"], [("a", "b"), ("a", "c"), ("b", "c")]) == set()})
        diamond = [("x", "l"), ("x", "r"), ("l", "s"), ("r", "s")]
        checks.append({"vector": "hand: diamond has 2 paths", "pass": oracle.count_paths_dp("x", diamond) == 2})
        checks.append({"vector": "hand: ancestors", "pass": oracle.ancestors_bfs("x", diamond) == ["l", "r", "s"]})
        f = oracle.custody_findings([{"seq": 1, "body": "a"}, {"seq": 3, "body": "c"}, {"seq": 3, "body": "c"}],
                                    lambda e: True)
        checks.append({"vector": "hand: custody gap and duplicate", "pass": f["missingSeq"] == [2]
                       and f["duplicateSeq"] == [3] and f["continuity"] == "BROKEN"})
        # generator-truth agreement: what each family injects is known independently of analyse()
        truth = {"valid": set(), "missing-reference": {"missing-reference"}, "conflicting-identity":
                 {"conflicting-identity"}, "forbidden-cycle": {"forbidden-cycle:derived_from"},
                 "cross-scope": {"cross-scope"}, "allowed-correlation-cycle": set(), "multiple-derivation-paths": set()}
        for fam, kinds in truth.items():
            inp = _family(random.Random(f"selfcheck/{fam}"), fam, 6)
            got = {v[0] for v in analyse(inp, oracle_mode=True)["violations"]}
            checks.append({"vector": f"generator-truth/{fam}", "pass": got == kinds, "expected": sorted(kinds),
                           "oracle": sorted(got)})
        inp = _family(random.Random("selfcheck/paths"), "multiple-derivation-paths", 6)
        checks.append({"vector": "generator-truth/two derivation paths", "pass":
                       analyse(inp, oracle_mode=True)["derivationPaths"] == 2})
        inp = _family(random.Random("selfcheck/unsigned"), "unsigned-declared-edge", 6)
        checks.append({"vector": "generator-truth/unsigned edge is DECLARED", "pass":
                       analyse(inp, oracle_mode=True)["edgeSupport"]["e0"] == "DECLARED"})
        return checks

    def generate(self, seed: int, params: dict) -> list[Case]:
        cases = []
        for fam in FAMILIES:
            for k in range(params["graphsPerFamily"]):
                rng = random.Random(f"{seed}/{fam}/{k}")
                inp = _family(rng, fam, params["chainLength"])
                exp = analyse(inp, oracle_mode=True)
                cases.append(Case(f"EXP07-{fam}-{k}", inp, exp, fam))
        return cases

    def metrics(self, cases, results) -> dict:
        truth, pred, support_ok, support_n = [], [], 0, 0
        for c in cases:
            r = results.get(c.case_id)
            got = {tuple(v) for v in r.output["violations"]} if r and r.ok else set()
            want = {tuple(v) for v in c.expected["violations"]}
            universe = got | want
            for v in sorted(universe):
                truth.append(v in want)
                pred.append(v in got)
            if not want:
                truth.append(False)
                pred.append(bool(got))
            if r and r.ok:
                for eid, s in c.expected["edgeSupport"].items():
                    support_n += 1
                    support_ok += r.output["edgeSupport"].get(eid) == s
        cm = Confusion.from_labels(truth, pred)
        lineage_ok = sum(1 for c in cases if (r := results.get(c.case_id)) and r.ok
                         and r.output["lineage"] == c.expected["lineage"])
        return {"violationDetection": cm.to_json(), "lineageExactAgreement": f"{lineage_ok}/{len(cases)}",
                "edgeSupportAgreement": f"{support_ok}/{support_n}",
                "note": "violation population = union of expected and reported violations per graph, plus one "
                        "negative slot per clean graph"}

    def historical(self) -> list[dict]:
        return [{"package": "C", "commit": "abc5b7a4b4e5594502e04742524b4d075ae79ffb",
                 "claim": "Engine G provenance graph (C02, 245 tests, 24/24 mutants); traversals COMPLETE/PARTIAL/"
                          "NOT_VISIBLE", "rerunHere": False, "evidenceLevel": "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE",
                 "d01EngineCheck": "NOT_EXECUTED: engine G append-only API (expected_revision, availability records) "
                                   "needs an interface mapping that is an open decision (OD-G-*)"}]


def _family(rng: random.Random, fam: str, length: int) -> dict:
    tenant = "tenant-a"
    nodes = [{"id": f"ev-{i}", "tenant": tenant, "type": "evidence-revision", "digest": f"h{i}"} for i in range(length)]
    edges = []

    def edge(src, typ, dst, actor="actor-analyst", ten=tenant, signed=True):
        e = {"id": f"e{len(edges)}", "src": src, "type": typ, "dst": dst, "tenant": ten, "actor": actor}
        if signed:
            e["signature"] = _sign(actor, {k: e[k] for k in ("id", "src", "type", "dst", "tenant", "actor")})
        edges.append(e)

    for i in range(length - 1):
        edge(f"ev-{i}", "derived_from", f"ev-{i + 1}")

    def custody_events(n, actor="actor-custodian"):
        evs = []
        for s in range(1, n + 1):
            body = f"custody|ev-0|{s}|transfer-{rng.randrange(1000)}"
            evs.append({"seq": s, "actor": actor, "body": body,
                        "signature": b64e(sig.test_key(actor).sign(b"VERITRACE/D01-CUSTODY-FIXTURE/v0\x00" + body.encode()))})
        return evs

    custody = {"ev-0": custody_events(4)}
    limit = length + 5
    if fam == "missing-reference":
        edge("ev-1", "derived_from", "ev-missing")
    elif fam == "conflicting-identity":
        nodes.append({"id": "ev-2", "tenant": tenant, "type": "evidence-revision", "digest": "h-other"})
    elif fam == "multiple-derivation-paths":
        nodes.append({"id": "ev-alt", "tenant": tenant, "type": "evidence-revision", "digest": "halt"})
        edge("ev-0", "derived_from", "ev-alt")
        edge("ev-alt", "derived_from", f"ev-{length - 1}")
    elif fam == "forbidden-cycle":
        edge(f"ev-{length - 1}", "derived_from", f"ev-{rng.randrange(0, length - 1)}")
    elif fam == "allowed-correlation-cycle":
        edge("ev-1", "correlates_with", "ev-2")
        edge("ev-2", "correlates_with", "ev-1")
    elif fam == "cross-scope":
        nodes.append({"id": "ev-b", "tenant": "tenant-b", "type": "evidence-revision", "digest": "hb"})
        edge(f"ev-{length - 1}", "derived_from", "ev-b")
    elif fam == "custody-missing":
        custody["ev-0"] = [e for e in custody_events(5) if e["seq"] != 3]
    elif fam == "custody-duplicate":
        evs = custody_events(4)
        custody["ev-0"] = evs + [dict(evs[1])]
    elif fam == "custody-conflict":
        evs = custody_events(4)
        alt = dict(evs[2])
        alt["body"] = alt["body"] + "-altered"
        alt["signature"] = b64e(sig.test_key("actor-custodian").sign(
            b"VERITRACE/D01-CUSTODY-FIXTURE/v0\x00" + alt["body"].encode()))
        custody["ev-0"] = evs + [alt]
    elif fam == "custody-invalid-signature":
        evs = custody_events(4)
        evs[1] = dict(evs[1], body=evs[1]["body"] + "-tampered")
        custody["ev-0"] = evs
    elif fam == "unsigned-declared-edge":
        edges[0].pop("signature")
    elif fam == "incomplete-projection":
        limit = max(1, length // 2)
    return {"nodes": nodes, "edges": edges, "custody": custody, "query": {"evidence": "ev-0", "projectionLimit": limit}}

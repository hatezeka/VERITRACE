"""Generic interpreter for combined Engine G + Engine H scenarios (fixtures hold INPUTS only).

    PYTHONPATH=src:../src python -m veritrace_c02.scenarios [fixtures/combined_scenarios.json]

Every outcome printed or returned here is computed by the engines from the
fixture inputs. Fixtures contain no expected outcomes; the tests hold
independently written expectations.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from veritrace_math.raw import sha256_bytes

from . import consistency
from .common import Interval
from .gaps import (AdaptiveGracePolicy, DelaySample, EpochRecord, FixedGracePolicy, Heartbeat, HeartbeatPolicy,
                   MissingEvidenceDetector, Observation, Scope, SequenceSemantics, StreamKey, StreamProfile,
                   TrustedCheckpoint)
from .graph import (Availability, Budget, ConfidenceBasis, Edge, EdgeType, Node, NodeId, NodeType, Origin, ParentRef,
                    ProvenanceGraph)
from veritrace_math.outcomes import Outcome

DEFAULT_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "combined_scenarios.json"


class ScenarioRun:
    def __init__(self, spec: dict[str, Any]) -> None:
        self.spec = spec
        self.tenant: str = spec["tenant"]
        self.budget = Budget(*spec["budget"])
        self.graph = ProvenanceGraph()
        self.detector = MissingEvidenceDetector(max_open_gaps_per_epoch=spec.get("maxOpenGaps", 10_000))
        self.content: dict[NodeId, bytes] = {}
        self.supplied: dict[NodeId, bytes] = {}
        self.manifest_digests: dict[tuple[str, int], bytes] = {}
        self.observations: dict[str, Observation] = {}
        self.results: list[dict[str, Any]] = []

    # ------------------------------------------------------------------ helpers

    def nid(self, ref: list) -> NodeId:
        tenant = ref[3] if len(ref) > 3 else self.tenant
        return NodeId(tenant, NodeType(ref[0]), ref[1], ref[2])

    def scope(self, s: list) -> Scope:
        return Scope(*s) if len(s) == 4 else Scope(self.tenant, *s)

    def key(self, s: list) -> StreamKey:
        return StreamKey(*s) if len(s) == 3 else StreamKey(self.tenant, *s)

    # -------------------------------------------------------------------- steps

    def step(self, st: dict[str, Any]) -> dict[str, Any]:
        op = st["op"]
        return getattr(self, "op_" + op)(st)

    def op_node(self, st):
        nid = self.nid([st["type"], st["key"], st["version"]] + ([st["tenant"]] if "tenant" in st else []))
        content = st.get("content", "").encode()
        digest_src = st.get("recordedDigestOf", st.get("content"))
        digest = sha256_bytes(digest_src.encode()) if digest_src is not None else None
        def parent_digest(p: dict) -> bytes | None:
            if "digestOf" in p:  # digest recorded at derivation time over the given bytes
                return sha256_bytes(p["digestOf"].encode())
            recorded = self.graph.node(self.tenant, self.nid(p["ref"]))
            return recorded.digest if recorded is not None else None  # the parent's recorded digest

        parents = tuple(ParentRef(self.nid(p["ref"]), parent_digest(p)) for p in st.get("parents", []))
        subject = self.nid(st["subject"]) if "subject" in st else None
        node = Node(nid, digest, Interval(*st["interval"]) if "interval" in st else None,
                    Availability(st.get("availability", "AVAILABLE")),
                    Origin(*st["origin"]) if "origin" in st else None, parents, subject,
                    sha256_bytes(st["subjectDigestOf"].encode()) if "subjectDigestOf" in st else None,
                    Outcome(st["outcome"]) if "outcome" in st else None)
        if "content" in st:
            self.content.setdefault(nid, content)
            if st.get("supplyContent", True):
                self.supplied.setdefault(nid, content)
        r = self.graph.add_node(node)
        return {"op": "node", "node": str(nid), "disposition": r.disposition.value, "reason": r.reason.value}

    def op_availability(self, st):
        r = self.graph.record_availability(self.tenant, self.nid(st["node"]), Availability(st["availability"]),
                                           st["actor"], st["reason"])
        self.supplied.pop(self.nid(st["node"]), None) if st["availability"] != "AVAILABLE" else None
        return {"op": "availability", "disposition": r.disposition.value, "reason": r.reason.value}

    def op_edge(self, st):
        e = Edge(st["id"], st.get("version", 1), st.get("tenant", self.tenant), EdgeType(st["type"]),
                 self.nid(st["source"]), self.nid(st["target"]), st["actor"], ConfidenceBasis(st.get("basis", "DECLARED")),
                 st["receipt"], Interval(*st["interval"]) if "interval" in st else None,
                 self.nid(st["evidence"]) if "evidence" in st else None)
        r = self.graph.add_edge(e, expected_revision=st.get("expectedRevision"))
        return {"op": "edge", "edge": st["id"], "disposition": r.disposition.value, "reason": r.reason.value,
                "conflicts": list(r.conflict_ids), "witness": [str(w) for w in r.witness]}

    def op_profile(self, st):
        self.detector.register_profile(StreamProfile(self.key(st["stream"]), SequenceSemantics(st["semantics"]),
                                                     st["profileVersion"]))
        return {"op": "profile"}

    def op_epoch(self, st):
        self.detector.register_epoch(EpochRecord(self.scope(st["scope"]), st["authenticated"], st.get("start"),
                                                 st.get("basisRef")))
        return {"op": "epoch"}

    def op_heartbeat_policy(self, st):
        self.detector.register_heartbeat_policy(self.key(st["stream"]), HeartbeatPolicy(*st["policy"]))
        return {"op": "heartbeat_policy"}

    def op_heartbeats(self, st):
        k = self.key(st["stream"])
        outcomes = [self.detector.record_heartbeat(Heartbeat(k, st["epoch"], t, f"hb-{k.stream}-{st['epoch']}-{t}",
                                                             st.get("authenticated", True))).value
                    for t in range(st["from"], st["to"] + 1, st["every"])]
        return {"op": "heartbeats", "count": len(outcomes), "outcomes": sorted(set(outcomes))}

    def op_observe(self, st):
        sc = self.scope(st["scope"])
        content = st["content"].encode()
        obs = Observation(sc, st.get("seq"), st["evidence"], sha256_bytes(content), st["t"], st["id"])
        self.observations[st["id"]] = obs
        if "manifest" in st:
            self.manifest_digests[(str(sc), st["seq"])] = sha256_bytes(st["manifest"].encode())
        r = self.detector.observe(obs)
        return {"op": "observe", "obs": st["id"], "seq": st.get("seq"), "arrival": r.arrival.value,
                "opened": list(r.gaps_opened),
                "transitions": [[g, t.frm.value if t.frm else None, t.to.value if t.to else None, t.reason]
                                for g, t in r.transitions],
                "epochTransition": r.epoch_transition}

    def op_checkpoint(self, st):
        sc = self.scope(st["scope"])
        head = None
        if st.get("chainHeadFromManifests"):
            from veritrace_math.hashchain import chain_head
            head = chain_head([sha256_bytes(m.encode()) for m in st["chainHeadFromManifests"]])
        cp = TrustedCheckpoint(sc, st["last"], st["ref"], st["trusted"], st["t"], head)
        r = self.detector.apply_checkpoint(cp)
        self._last_cp = cp
        return {"op": "checkpoint", "arrival": r.arrival.value, "opened": list(r.gaps_opened), "detail": r.detail}

    def op_evaluate(self, st):
        grace = {}
        for s, g in st["grace"].items():
            k = self.key(s.split("/"))
            if g["kind"] == "fixed":
                grace[k] = FixedGracePolicy(g["window"], g["policy"]).decide()
            else:
                pol = AdaptiveGracePolicy(g["wMin"], g["wMax"], g["q"], g["clockMargin"], g["policy"])
                grace[k] = pol.decide([DelaySample(d) for d in g["history"]])
        clock = {self.key(s.split("/")): v for s, v in st["clock"].items()}
        out = self.detector.evaluate(st["now"], grace, clock_qualified=clock)
        return {"op": "evaluate", "now": st["now"],
                "transitions": [[g, t.frm.value if t.frm else None, t.to.value, t.reason] for g, t in out]}

    def op_query(self, st):
        kind = st["kind"]
        n = self.nid(st["node"]) if "node" in st else None
        if kind == "origins":
            r = self.graph.origins(self.tenant, n, self.budget)
            return {"op": "query", "kind": kind, "completeness": r.completeness.value,
                    "originals": [str(x) for x in r.originals], "unresolved": [str(x) for x in r.unresolved_derived],
                    "missingParents": [[str(a), str(b)] for a, b in r.missing_parents],
                    "unavailable": [str(x) for x in r.unavailable_originals]}
        if kind == "descendants":
            r = self.graph.descendants(self.tenant, n, self.budget)
            return {"op": "query", "kind": kind, "completeness": r.completeness.value,
                    "nodes": [str(x) for x in r.reached()]}
        if kind == "impact":
            r = self.graph.impact_of(self.tenant, n, self.budget)
            return {"op": "query", "kind": kind, "completeness": r.completeness.value,
                    "classification": {str(k): v for k, v in sorted(r.classification.items())}}
        if kind == "paths":
            r = self.graph.provenance_paths(self.tenant, n, self.budget)
            return {"op": "query", "kind": kind, "completeness": r.completeness.value,
                    "paths": [[str(x) for x in p] for p in r.paths]}
        if kind == "support":
            r = self.graph.support_status(self.tenant, st["edge"])
            return {"op": "query", "kind": kind, "edge": st["edge"], "status": r.status}
        if kind == "missingReferences":
            return {"op": "query", "kind": kind,
                    "refs": [[m.kind, m.holder, m.reference] for m in self.graph.missing_references(self.tenant)]}
        if kind == "consistency":
            from .graph import verify_snapshot
            rep = verify_snapshot(*self.graph.snapshot(self.tenant), self.tenant)
            return {"op": "query", "kind": kind, "consistent": rep.consistent,
                    "violations": [[v.kind, list(v.refs)] for v in rep.violations]}
        if kind == "gaps":
            sc = self.scope(st["scope"])
            return {"op": "query", "kind": kind, "scope": str(sc),
                    "missing": [[lo, hi, s.value] for lo, hi, s in self.detector.missing_intervals(sc)],
                    "resolved": [[g.lo, g.hi] for g in self.detector.gaps(sc) if g.state.value == "DELAYED_RESOLVED"],
                    "hwm": self.detector.high_water_mark(sc), "accepted": self.detector.accepted_count(sc),
                    "stats": self.detector.stats(sc)}
        if kind == "binding":
            r = consistency.verify_observation_binding(self.graph, self.observations[st["obs"]], n)
            return {"op": "query", "kind": kind, "outcome": r.outcome.value, "reason": r.reason.value}
        if kind == "chain":
            sc = self.scope(st["scope"])
            digests = {seq: d for (s, seq), d in self.manifest_digests.items() if s == str(sc)}
            r = consistency.verify_sequence_chain(self.detector, sc, self._last_cp, digests,
                                                  chain_order_equals_sequence=st["chainOrderEqualsSequence"])
            return {"op": "query", "kind": kind, "outcome": r.outcome.value, "reason": r.reason.value}
        raise ValueError(f"unknown query kind {kind}")

    def op_assess(self, st):
        a = consistency.assess_lineage(self.graph, self.tenant, self.nid(st["node"]), self.supplied, self.budget)
        return {"op": "assess", "node": str(self.nid(st["node"])), "outcome": a.outcome.value,
                "conclusion": a.conclusion, "reasons": list(a.reasons),
                "checks": [[c.check, c.outcome.value, c.reason.value] for c in a.checks],
                "originals": [str(o) for o in a.originals]}

    def run(self) -> dict[str, Any]:
        for st in self.spec["steps"]:
            self.results.append(self.step(st))
        return {"id": self.spec["id"], "title": self.spec["title"], "steps": self.results,
                "graphRevision": self.graph.revision, "graphConflicts": len(self.graph.conflicts(self.tenant)),
                "detectorConflicts": len(self.detector.conflicts), "projectionDigest": self.graph.projection_digest(self.tenant)}


def load(path: Path = DEFAULT_FIXTURES) -> list[dict[str, Any]]:
    return json.loads(path.read_text(encoding="utf-8"))["scenarios"]


def run_all(path: Path = DEFAULT_FIXTURES) -> list[dict[str, Any]]:
    return [ScenarioRun(s).run() for s in load(path)]


def main(argv: list[str] | None = None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    path = Path(argv[0]) if argv else DEFAULT_FIXTURES
    for r in run_all(path):
        print(f"== Scenario {r['id']}: {r['title']}")
        for s in r["steps"]:
            if s["op"] in ("profile", "epoch", "heartbeat_policy"):
                continue
            print("  ", json.dumps(s, sort_keys=True))
    print("\nAll outcomes above were computed from fixture inputs. Prototype only; no phase, EXP or BB status.")


if __name__ == "__main__":
    main()

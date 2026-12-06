"""Combined offline C01-C03 reference workflow joining all eleven reference engines.

  C01  A raw SHA-256 · B RFC 8785 JCS · C Registry checksum representations · D hash chain ·
       E Merkle · F Ed25519
  C02  G provenance graph · H missing-evidence detection
  C03  I trust vector · J adaptive Merkle batching · K independent verification

Everything is SYNTHETIC except the Registry-boundary stage, which reads the genuine P04.01
evidence already preserved in this repository (docs/evidence/P04.01). Every trust assumption is
listed in the output. This is NOT an integrated VERITRACE system: there is no database, API,
authentication, Compellio registration, live blockchain read or AI inference.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from veritrace_c02.common import Interval
from veritrace_c02.gaps import (EpochRecord, MissingEvidenceDetector, Observation, Scope, SequenceSemantics,
                                StreamKey, StreamProfile, TrustedCheckpoint)
from veritrace_c02.graph import (Budget, ConfidenceBasis, Edge, EdgeType, Node, NodeId, NodeType, ParentRef,
                                 ProvenanceGraph)
from veritrace_math import hashchain, jcs, raw, signature
from veritrace_math.registry import Representation

from . import batching, trust, verifier
from .common import ok
from .trustconfig import (KeyTrustStore, SigningTime, TrustConfiguration, TrustedChainCheckpoint,
                          TrustedExternalReference, TrustedKeyBinding, TrustedMerkleCheckpoint)

REPO_ROOT = Path(__file__).resolve().parents[5]
P0401 = REPO_ROOT / "docs" / "evidence" / "P04.01"

TENANT = "tenant-demo"
SOURCE, STREAM, EPOCH = "collector-1", "auth-log", "epoch-1"
KEY_REF = "synthetic-key-1"
PURPOSE = "manifest-signing"
SYNTHETIC = "SYNTHETIC test fixture: generated in-process, never a genuine trust anchor"
FULL_LOCAL_CHECKS = frozenset({"package_format", "raw_sha256", "manifest_digest", "ed25519_signature", "signer_trust",
                               "merkle_inclusion", "hash_chain", "chain_membership", "provenance_lineage",
                               "custody_continuity", "sequence_completeness"})
INTEGRITY_FOR_TRUST = frozenset({"raw_sha256", "manifest_digest", "merkle_inclusion", "hash_chain", "chain_membership",
                                 "provenance_lineage", "registry_contract", "external_chain_identity",
                                 "external_contract_binding"})
EXTERNAL_CHECKS = frozenset({"package_format", "external_chain_identity", "external_contract_binding",
                             "registry_contract"})


def _seed(label: str) -> bytes:
    return hashlib.sha256(f"veritrace-c03/{label}".encode()).digest()


@dataclass
class World:
    """A synthetic, internally consistent evidence world (labelled SYNTHETIC throughout)."""

    n: int
    evidence: list[bytes]
    manifests: list[bytes]
    h_e: list[bytes]
    h_m: list[bytes]
    sigs: list[bytes]
    seed: bytes
    public_key: bytes
    chain: list[hashchain.ChainEntry]
    scheduler: batching.BatchScheduler
    batches: list[batching.SealedBatch]
    member_of: dict[str, tuple[batching.SealedBatch, int]]
    graph_nodes: list[Node]
    graph_edges: list[Edge]
    custody_heads: list[NodeId]
    observations: list[Observation]
    scope: Scope
    profile: StreamProfile
    epoch: EpochRecord
    checkpoint: TrustedCheckpoint
    notes: list[str] = field(default_factory=list)

    def evidence_node(self, i: int) -> NodeId:
        return NodeId(TENANT, NodeType.EVIDENCE, f"ev-{i}", 1)


def _manifest(i: int, data: bytes) -> bytes:
    # Synthetic manifest: NOT the approved strict I-JSON schema (P16). Non-canonical text on purpose.
    m = {"schema": "synthetic-c03/0", "tenant": TENANT, "source": SOURCE, "stream": STREAM, "epoch": EPOCH,
         "sequence": i, "evidenceId": f"ev-{i}", "rawSha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    return json.dumps(m, indent=1).encode("utf-8")


def build_world(n: int = 8, *, batch_cap: int = 4) -> World:
    seed = _seed("signing-seed")
    pub = signature.public_key_from_seed(seed)
    evidence = [f"synthetic auth event {i}\n".encode() + bytes([i % 256]) * (i + 1) for i in range(n)]
    manifests = [_manifest(i, e) for i, e in enumerate(evidence)]
    h_e = [raw.sha256_bytes(e) for e in evidence]                       # Engine A
    h_m = [jcs.jcs_sha256(m) for m in manifests]                        # Engine B
    sigs = [signature.sign_manifest_digest_for_testing(seed, d) for d in h_m]  # Engine F (synthetic key)
    chain = hashchain.build_chain(h_m)                                  # Engine D
    sched = batching.BatchScheduler(                                    # Engine J (+ E)
        policy=batching.AdaptiveDeadlinePolicy(service_bound=50, anchor_cost=10.0, latency_weight=0.0),
        limits=batching.Limits(max_batch=batch_cap, max_backlog=10_000), service_bound=50, simulated=True)
    for i in range(n):
        sched.admit(batching.BatchItem(TENANT, f"ev-{i}", h_m[i], arrival=i * 10, deadline=10_000,
                                       source=SOURCE, stream=STREAM, epoch=EPOCH), i * 10)
        sched.step(i * 10)
    sched.close(n * 10, final="SEAL_PARTIAL")
    batches = list(sched.batches.values())
    member_of = {m.evidence_ref: (b, m.index) for b in batches for m in b.members}

    # Engine G: evidence -> derived (normalized) revision; activity/agent; custody chain.
    nodes: list[Node] = []
    edges: list[Edge] = []
    agent = NodeId(TENANT, NodeType.AGENT, "collector-agent", 1)
    nodes.append(Node(agent))
    for i in range(n):
        ev = NodeId(TENANT, NodeType.EVIDENCE, f"ev-{i}", 1)
        act = NodeId(TENANT, NodeType.ACTIVITY, f"capture-{i}", 1)
        der = NodeId(TENANT, NodeType.DERIVED, f"norm-{i}", 1)
        norm = evidence[i].upper()
        nodes += [Node(ev, digest=h_e[i]), Node(act, interval=Interval(i * 10, i * 10 + 5)),
                  Node(der, digest=raw.sha256_bytes(norm), declared_parents=(ParentRef(ev, h_e[i]),))]
        edges += [Edge(f"gen-{i}", 1, TENANT, EdgeType.GENERATED_BY, ev, act, "collector-agent",
                       ConfidenceBasis.DECLARED, i * 10 + 6),
                  Edge(f"perf-{i}", 1, TENANT, EdgeType.PERFORMED_BY, act, agent, "collector-agent",
                       ConfidenceBasis.DECLARED, i * 10 + 6),
                  Edge(f"der-{i}", 1, TENANT, EdgeType.DERIVED_FROM, der, ev, "normalizer",
                       ConfidenceBasis.EVIDENCE_SUPPORTED, i * 10 + 7, evidence_ref=ev)]
    heads: list[NodeId] = []
    for i in range(n):  # three custody actions per evidence item (subject = that evidence version)
        ev = NodeId(TENANT, NodeType.EVIDENCE, f"ev-{i}", 1)
        prev = None
        for k in range(3):
            ca = NodeId(TENANT, NodeType.CUSTODY_ACTION, f"custody-{i}-{k}", 1)
            nodes.append(Node(ca, interval=Interval(100 + k, 100 + k), subject=ev, subject_digest=h_e[i]))
            if prev is not None:
                edges.append(Edge(f"cust-{i}-{k}", 1, TENANT, EdgeType.CUSTODY_SUCCESSOR, ca, prev, "custodian",
                                  ConfidenceBasis.DECLARED, 100 + k))
            prev = ca
        heads.append(prev)

    # Engine H: authenticated contiguous sequence 0..n-1 with a trusted boundary (synthetic).
    scope = Scope(TENANT, SOURCE, STREAM, EPOCH)
    profile = StreamProfile(StreamKey(TENANT, SOURCE, STREAM), SequenceSemantics.CONTIGUOUS, "synthetic-profile/0")
    epoch = EpochRecord(scope, True, 0, "synthetic-epoch-auth")
    obs = [Observation(scope, i, f"ev-{i}", h_e[i], i * 10, f"obs-{i}") for i in range(n)]
    cp = TrustedCheckpoint(scope, n - 1, "synthetic-seq-checkpoint", True, n * 10)
    return World(n, evidence, manifests, h_e, h_m, sigs, seed, pub, chain, sched, batches, member_of, nodes,
                 edges, heads, obs, scope, profile, epoch, cp,
                 notes=["evidence, manifests, keys, checkpoints and observations are SYNTHETIC"])


def reference_config(w: World, *, keys: bool = True, merkle_cp: bool = True, chain_cp: bool = True,
                     external: TrustedExternalReference | None = None) -> TrustConfiguration:
    """Independently configured trust for the synthetic world. Every statement is labelled SYNTHETIC."""
    store = KeyTrustStore((TrustedKeyBinding(KEY_REF, w.public_key, TENANT, frozenset({PURPOSE}),
                                             "synthetic-anchor-1", valid_from=0, valid_until=1_000_000),),
                          basis=SYNTHETIC) if keys else None
    mcps = tuple(TrustedMerkleCheckpoint(TENANT, b.batch_ref, b.tree_size, b.root,
                                         basis=f"{SYNTHETIC}; stands in for an independently verified anchor")
                 for b in w.batches) if merkle_cp else ()
    ccps = (TrustedChainCheckpoint(TENANT, STREAM, EPOCH, len(w.chain), w.chain[-1].head,
                                   basis=f"{SYNTHETIC}; stands in for a signed checkpoint (encoding undefined)"),) \
        if chain_cp else ()
    return TrustConfiguration("synthetic-config-1", store, mcps, ccps, external)


def reference_policy(w: World, *, required: frozenset[str] = FULL_LOCAL_CHECKS, **kw: Any) -> verifier.VerificationPolicy:
    return verifier.VerificationPolicy("synthetic-verify", "0", required, PURPOSE, manifest_raw_digest_field="rawSha256",
                                       sequence_profile=w.profile, sequence_epoch=w.epoch, sequence_checkpoint=w.checkpoint,
                                       **kw)


def package(w: World, i: int, **overrides: Any) -> verifier.VerificationPackage:
    b, idx = w.member_of[f"ev-{i}"]
    pkg = verifier.VerificationPackage(
        format=verifier.PACKAGE_FORMAT, tenant=TENANT, evidence_ref=f"ev-{i}", evidence_version="1",
        evidence_bytes=w.evidence[i], manifest_bytes=w.manifests[i], claimed_manifest_digest=w.h_m[i].hex(),
        signature=w.sigs[i], key_ref=KEY_REF, package_public_key=w.public_key,
        signing_time=SigningTime(Interval(i * 10, i * 10 + 1), True),
        chain=verifier.ChainClaim(TENANT, STREAM, EPOCH, tuple(w.chain), i + 1),
        merkle=verifier.MerkleClaim(b.batch_ref, idx, b.tree_size, b.proofs[idx], b.root),
        provenance=verifier.ProvenanceClaim(tuple(w.graph_nodes), tuple(w.graph_edges), w.evidence_node(i),
                                            {w.evidence_node(i): w.evidence[i]}, w.custody_heads[i]),
        sequence=verifier.SequenceClaim(w.scope, tuple(w.observations)))
    return dataclasses.replace(pkg, **overrides)


# ------------------------------------------------------------------ registry boundary


def load_p0401() -> dict[str, dict]:
    """Preserved genuine P04.01 evidence: inputs, stored root text, RPC checksum and binding records."""
    fx = json.loads((P0401 / "SYNTHETIC_FIXTURES.json").read_text(encoding="utf-8"))
    results = json.loads((P0401 / "RESULTS.json").read_text(encoding="utf-8"))
    rt = json.loads((P0401 / "RUNTIME_CHECKPOINT.json").read_text(encoding="utf-8"))
    rpc: dict[str, dict] = {}
    for line in (P0401 / "RPC_EVIDENCE.jsonl").read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        if rec["label"].endswith("-commitment") and rec["request"]["method"] == "eth_call":
            rpc[rec["label"][: -len("-commitment")]] = rec
    writes = {wr["fixture"]: wr for wr in results["writes"]}
    out: dict[str, dict] = {}
    for f in fx["valid"]:
        name = f["fixture"]
        call = rpc[name]
        params = call["request"]["params"][0]
        wr = writes[name]
        out[name] = {"input": f["inputUtf8"].encode("utf-8"), "stored": f["pinnedRootUtf8"].encode("utf-8"),
                     "onchain": call["response"]["result"], "contract": params["to"],
                     "observedIndex": int(params["data"][10:], 16), "recordedIndex": wr["tx"]["eventIndex"],
                     "version": wr["tar"]["version"], "txChainId": wr["tx"]["transactionChainId"]}
    out["_checkpoint"] = {"chainId": rt["chainId"], "genesisHash": rt["genesisHash"]}
    return out


def p0401_external(name: str, data: dict, *, source: verifier.ObservationSource =
                   verifier.ObservationSource.TRUSTED_REFERENCE_RECORD) -> tuple[verifier.VerificationPackage,
                                                                                TrustConfiguration]:
    rec, cp = data[name], data["_checkpoint"]
    ref = TrustedExternalReference(cp["chainId"], cp["genesisHash"][2:], rec["contract"].lower(),
                                   basis="P04.01 preserved native-laboratory checkpoint and contract record "
                                         "(developer-recorded; not re-read live)")
    claim = verifier.ExternalClaim(source, "P04.01 RPC_EVIDENCE.jsonl preserved eth_call record",
                                   submitted_bytes=rec["input"], stored_registry_text=rec["stored"],
                                   onchain_checksum=rec["onchain"], chain_id=rec["txChainId"],
                                   genesis_hash=cp["genesisHash"], contract_address=rec["contract"],
                                   version_index=rec["observedIndex"])
    pkg = verifier.VerificationPackage(verifier.PACKAGE_FORMAT, "tenant-p0401", name, str(rec["version"]),
                                       external=claim, expected_version_index=rec["recordedIndex"])
    return pkg, TrustConfiguration(f"p0401-{name}", external=ref)


def registry_boundary(approved: Representation | None = None) -> dict:
    """Engine K over all 17 preserved P04.01 commitments. No representation is approved by default."""
    data = load_p0401()
    pol = verifier.VerificationPolicy("p0401-boundary", "0", EXTERNAL_CHECKS, PURPOSE,
                                      approved_registry_representation=approved)
    per, counts = {}, {r.value: 0 for r in Representation}
    contract: dict[str, int] = {}
    for name in sorted(k for k in data if not k.startswith("_")):
        pkg, cfg = p0401_external(name, data)
        rep = verifier.verify_package(pkg, pol, cfg)
        by = rep.by_name()
        for r in Representation:
            counts[r.value] += by[f"{verifier.INFORMATIONAL_PREFIX}{r.value}]"].is_valid
        c = by["registry_contract"]
        contract[f"{c.outcome.value}/{c.reason}"] = contract.get(f"{c.outcome.value}/{c.reason}", 0) + 1
        per[name] = {"disposition": rep.disposition,
                     "checks": {k: f"{v.outcome.value}/{v.reason}" for k, v in by.items()}}
    return {"fixtures": len(per), "representationMatches": counts, "registryContract": contract,
            "perFixture": per, "approvedRepresentation": None if approved is None else approved.value,
            "scope": "comparison against preserved observations under a stated trust assumption; no live read"}


# --------------------------------------------------------------------- the demo


def assess(w: World, i: int, report: verifier.VerificationReport, *, models: tuple = ()) -> trust.TrustAssessment:
    """Engine I over the verifier's per-check results plus completeness, reliability and quality inputs."""
    det = MissingEvidenceDetector(max_open_gaps_per_epoch=1000)
    det.register_profile(w.profile)
    det.register_epoch(w.epoch)
    for o in w.observations:
        det.observe(o)
    det.apply_checkpoint(w.checkpoint)
    by = report.by_name()
    g = ProvenanceGraph()
    for n in w.graph_nodes:
        g.add_node(n)
    for e in w.graph_edges:
        g.add_edge(e)
    adjud = tuple(trust.Adjudication(SOURCE, f"past-{k}", "synthetic-cohort", k % 10 != 0, 50 + k, "synthetic-analyst")
                  for k in range(40))
    integrity = frozenset(report.required) & INTEGRITY_FOR_TRUST
    pol = trust.TrustPolicy("synthetic-trust", "0", integrity, PURPOSE, frozenset({trust.Dim.I, trust.Dim.A, trust.Dim.C}), reliability_min_sample=30,
        reliability_z=1.96, quality_max_age=1000)
    inp = trust.TrustInput(
        TENANT, f"ev-{i}", "1", 200, verifier.integrity_checks_for_trust(report), by.get("ed25519_signature"),
        by.get("signer_trust"), trust.completeness_from_detector(det, w.scope, w.profile, w.checkpoint),
        trust.ReliabilityEvidence(SOURCE, "synthetic-cohort", adjud),
        trust.QualityEvidence(True, i * 10, g.support_status(TENANT, f"der-{i}").status, (), 0.9),
        models, Interval(i * 10, i * 10 + 5))
    return trust.evaluate_trust(inp, pol)


def run_demo() -> dict:
    w = build_world()
    cfg = reference_config(w)
    pol = reference_policy(w)
    synthetic_ml = trust.ModelAssessment(trust.ModelKind.ML, "synthetic-anomaly-model/0", "calibrated_probability",
                                         0.99, True, True, ("INTEGRITY_VERIFIED",))
    stages: dict[str, Any] = {"batches": [b.projection() for b in w.batches],
                              "batchValidation": {b.batch_id: all(c.is_valid for c in batching.validate_batch(b))
                                                  for b in w.batches},
                              "conservation": dataclasses.asdict(w.scheduler.conservation())}
    i = 3
    clean = verifier.verify_package(package(w, i), pol, cfg)
    stages["clean"] = {"disposition": clean.disposition,
                       "checks": {c.check: c.outcome.value for c in clean.checks},
                       "trust": assess(w, i, clean, models=(synthetic_ml,)).to_dict()}
    data = bytearray(w.evidence[i])
    data[0] ^= 0x01
    t_rep = verifier.verify_package(package(w, i, evidence_bytes=bytes(data)), pol, cfg)
    t_trust = assess(w, i, t_rep, models=(synthetic_ml,))
    stages["tamperedEvidenceByte"] = {"disposition": t_rep.disposition,
                                      "raw": t_rep.by_name()["raw_sha256"].to_dict(),
                                      "proofGate": t_trust.proof_gate, "interpretation": t_trust.interpretation,
                                      "ignoredModelAssertions": list(t_trust.ignored_assertions)}
    stages["registryBoundary"] = {k: v for k, v in registry_boundary().items() if k != "perFixture"}
    return {"label": "OFFLINE REFERENCE DEMONSTRATION - not an integrated VERITRACE system",
            "engines": ["A raw", "B JCS", "C registry", "D hash chain", "E Merkle", "F Ed25519", "G provenance",
                        "H missing evidence", "I trust", "J batching", "K verifier"],
            "trustAssumptions": cfg.assumptions() + [
                "P04.01 chain checkpoint and contract records: developer-recorded native laboratory evidence"],
            "stages": stages}


def main() -> None:  # pragma: no cover - CLI convenience
    print(json.dumps(run_demo(), indent=1, sort_keys=True, default=str))


if __name__ == "__main__":  # pragma: no cover
    main()

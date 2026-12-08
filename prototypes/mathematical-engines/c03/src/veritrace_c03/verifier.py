"""Engine K — Independent Verification Toolkit (IN-04; P24 reference prototype, offline).

Canonical basis:
  * INDEPENDENT_VERIFIER_SPECIFICATION.md: deterministic verification sequence steps 1-5; the
    machine-readable outcome table VALID, INVALID, UNTRUSTED, MISSING, UNAVAILABLE, INDETERMINATE,
    NOT_APPLICABLE; "Report every check and required applicability independently. Use an
    invalid/untrusted failure disposition when those required checks fail, a distinct non-success
    disposition for unresolved required checks, and success only for the declared scope when all
    required applicable checks are valid; all inapplicable is indeterminate for required evidence."
  * INDEPENDENT_VERIFIER_CONTRACT.md: "A dependency outage does not establish tampering";
    "Unsupported canonicalization or an unresolved version mapping yields indeterminate"; trust keys
    and chain provenance independently of VERITRACE's reported status.
  * STATE_MACHINE_SPECIFICATION.md SM-02: CREATED, LOCAL_CHECKED, EXTERNAL_PENDING, COMPLETED, FAILED,
    ABORTED; "trusting an application verdict as proof, or marking full validity despite a required
    negative or unavailable check is invalid".
  * CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION.md: Registry checksum CONFLICTING_EVIDENCE preserved.

Reuses unchanged: C01 Engines A (raw), B (JCS), C (registry), D (hash chain), E (Merkle), F (Ed25519);
C02 Engines G (provenance graph + lineage assessment) and H (missing-evidence detector).

PROTOTYPE INPUT MODEL: `VerificationPackage` is a labelled in-memory model. It is NOT the P24 package
format, archive layout, wire schema, CLI or exit-code allocation (all owned by P24). The signed
checkpoint encoding (C01-07) and custody attestation encoding are NOT implemented. No live Registry,
RPC or blockchain read is performed: `external_live_read` is never VALID.

F01 additions (MEC04 obligations O1, O2 and discrepancy F01-K-01; all opt-in policy fields whose
defaults reproduce the C03 behaviour exactly):
  * O1  `manifest_raw_digest_pointer`: an RFC 6901 JSON Pointer (e.g. "/original/sha256") binding the
        raw digest at a nested member, for schema-aware manifests such as veritrace.evidence-manifest/v1.
  * O2  `require_canonical_manifest_bytes`: when True, manifest bytes that are not already their own
        RFC 8785 canonical form are INVALID, because byte-level commitments (Registry, package digest)
        would otherwise bind a different byte string than the one that was signed.
  * F01-K-01 `trusted_expected_version_index`: the expected Registry version index taken from the
        independently selected policy. The C03 rule compared the observed index with the PACKAGE's
        `expected_version_index`, a producer assertion a forger controls; when the policy value is set
        it is used and the package value is recorded only as a producer assertion.
  * O3  declaration: Engine K remains an OFFLINE comparator. Receipt, transaction, event, genesis-at-read
        and confirmation evidence (MEC04 contract section 2) are not modelled; `external_live_read` stays
        UNAVAILABLE and the product verifier is the only implementation of those checks.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Mapping

from veritrace_c02.consistency import assess_lineage
from veritrace_c02.gaps import (EpochRecord, MissingEvidenceDetector, Observation, Scope, StreamProfile,
                                TrustedCheckpoint)
from veritrace_c02.graph import Budget, Completeness, Disposition, Edge, EdgeType, GReason, Node, NodeId, \
    ProvenanceGraph
from veritrace_math import hashchain, jcs, merkle, raw, registry, signature
from veritrace_math.digest import MalformedDigest, parse_digest
from veritrace_math.registry import Representation

from .common import Check, Outcome, R, ValidationError, check, from_c01, ok, require_id, snapshot_digest
from .trustconfig import KeyResolution, SigningTime, TrustConfiguration

PACKAGE_FORMAT = "veritrace-c03-prototype-package/0"
VERIFIER_VERSION = "veritrace-c03-verifier/0.1-prototype"
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024

ALL_CHECKS = (
    "package_format", "raw_sha256", "manifest_digest", "ed25519_signature", "signer_trust", "merkle_inclusion",
    "merkle_consistency", "hash_chain", "chain_membership", "provenance_lineage", "custody_continuity",
    "custody_attestation", "sequence_completeness", "external_chain_identity", "external_contract_binding",
    "registry_contract", "external_live_read",
)
INFORMATIONAL_PREFIX = "registry_representation["  # three separate comparisons; never part of a disposition


# ----------------------------------------------------------------------- inputs


@dataclass(frozen=True)
class ChainClaim:
    tenant: str
    stream: str
    epoch: str
    entries: tuple[hashchain.ChainEntry, ...]
    manifest_position: int | None  # 1-based position of this evidence's manifest digest


@dataclass(frozen=True)
class MerkleClaim:
    batch_ref: str
    leaf_index: int
    tree_size: int
    proof: tuple[bytes, ...]
    root: bytes


@dataclass(frozen=True)
class ConsistencyClaim:
    old_ref: str
    new_ref: str
    old_size: int
    old_root: bytes
    new_size: int
    new_root: bytes
    proof: tuple[bytes, ...]


@dataclass(frozen=True)
class ProvenanceClaim:
    nodes: tuple[Node, ...]
    edges: tuple[Edge, ...]
    evidence_node: NodeId
    contents: Mapping[NodeId, bytes] = field(default_factory=dict)
    custody_head: NodeId | None = None


@dataclass(frozen=True)
class SequenceClaim:
    scope: Scope
    observations: tuple[Observation, ...]


class ObservationSource(str, enum.Enum):
    TRUSTED_REFERENCE_RECORD = "TRUSTED_REFERENCE_RECORD"  # recorded by a party the policy trusts (stated basis)
    PACKAGE_ASSERTED = "PACKAGE_ASSERTED"  # supplied by the producer: never trusted
    UNAVAILABLE = "UNAVAILABLE"  # the external read could not be performed (outage / timeout)


@dataclass(frozen=True)
class ExternalClaim:
    source: ObservationSource
    basis: str
    submitted_bytes: bytes | None = None
    stored_registry_text: bytes | None = None
    onchain_checksum: str | None = None
    chain_id: int | None = None
    genesis_hash: str | None = None
    contract_address: str | None = None
    version_index: int | None = None


@dataclass(frozen=True)
class VerificationPackage:
    """PROTOTYPE input model (labelled). Producer assertions are recorded and never used as proof."""

    format: str
    tenant: str
    evidence_ref: str
    evidence_version: str
    evidence_bytes: bytes | None = None
    manifest_bytes: bytes | None = None
    claimed_manifest_digest: Any = None
    signature: bytes | None = None
    key_ref: str | None = None
    package_public_key: bytes | None = None
    signing_time: SigningTime | None = None
    chain: ChainClaim | None = None
    merkle: MerkleClaim | None = None
    consistency: ConsistencyClaim | None = None
    provenance: ProvenanceClaim | None = None
    sequence: SequenceClaim | None = None
    external: ExternalClaim | None = None
    expected_version_index: int | None = None
    producer_assertions: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class VerificationPolicy:
    """Independently selected verification policy. Numeric/semantic gaps stay explicit inputs."""

    policy_id: str
    version: str
    required_checks: frozenset[str]
    signing_purpose: str
    manifest_raw_digest_field: str | None = None
    approved_registry_representation: Representation | None = None  # None: contract unresolved
    sequence_profile: StreamProfile | None = None
    sequence_epoch: EpochRecord | None = None
    sequence_checkpoint: TrustedCheckpoint | None = None
    traversal_budget: Budget | None = None
    manifest_raw_digest_pointer: str | None = None  # F01 O1: RFC 6901 pointer
    require_canonical_manifest_bytes: bool = False  # F01 O2
    trusted_expected_version_index: int | None = None  # F01-K-01

    def __post_init__(self) -> None:
        require_id(self.policy_id, "policy_id")
        require_id(self.version, "version")
        if self.manifest_raw_digest_pointer is not None:
            if self.manifest_raw_digest_field is not None:
                raise ValidationError("name either manifest_raw_digest_field or manifest_raw_digest_pointer, not both")
            if not isinstance(self.manifest_raw_digest_pointer, str) or not self.manifest_raw_digest_pointer.startswith("/"):
                raise ValidationError("manifest_raw_digest_pointer must be an RFC 6901 pointer starting with '/'")
        if not isinstance(self.require_canonical_manifest_bytes, bool):
            raise ValidationError("require_canonical_manifest_bytes must be bool")
        v = self.trusted_expected_version_index
        if v is not None and (isinstance(v, bool) or not isinstance(v, int) or v < 0):
            raise ValidationError("trusted_expected_version_index must be a non-negative int")
        unknown = set(self.required_checks) - set(ALL_CHECKS)
        if unknown:
            raise ValidationError(f"unknown required checks: {sorted(unknown)}")


# ---------------------------------------------------------------------- SM-02


class RunState(str, enum.Enum):
    CREATED = "CREATED"
    LOCAL_CHECKED = "LOCAL_CHECKED"
    EXTERNAL_PENDING = "EXTERNAL_PENDING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    ABORTED = "ABORTED"


S = RunState
SM02: Mapping[RunState, frozenset[RunState]] = {
    S.CREATED: frozenset({S.LOCAL_CHECKED, S.FAILED, S.ABORTED}),
    S.LOCAL_CHECKED: frozenset({S.EXTERNAL_PENDING, S.COMPLETED, S.FAILED, S.ABORTED}),
    S.EXTERNAL_PENDING: frozenset({S.COMPLETED, S.FAILED, S.ABORTED}),
    S.COMPLETED: frozenset(), S.FAILED: frozenset(), S.ABORTED: frozenset(),
}


class InvalidRunTransition(ValueError):
    pass


@dataclass
class VerificationRun:
    run_id: str
    state: RunState = S.CREATED
    history: list[tuple[str, str, str]] = field(default_factory=list)

    def advance(self, to: RunState, reason: str) -> None:
        if to not in SM02[self.state]:
            raise InvalidRunTransition(f"{self.state.value} -> {to.value} is not an SM-02 transition")
        self.history.append((self.state.value, to.value, reason))
        self.state = to


@dataclass(frozen=True)
class VerificationReport:
    run_id: str
    run_state: RunState
    run_history: tuple[tuple[str, str, str], ...]
    verifier: str
    policy: Mapping[str, Any]
    trust_config: str
    trust_assumptions: tuple[str, ...]
    checks: tuple[Check, ...]
    required: tuple[str, ...]
    disposition: str
    ignored_producer_assertions: Mapping[str, Any]
    computed_manifest_digest: str | None

    SCOPE = ("Each VALID check asserts only its stated scope under the listed trust assumptions. No live Registry, "
             "RPC or blockchain read was performed. A matching hash establishes integrity relative to the chosen "
             "commitment, not content truth, completeness or authenticity.")

    def by_name(self) -> dict[str, Check]:
        return {c.check: c for c in self.checks}

    def to_dict(self) -> dict:
        return {"runId": self.run_id, "runState": self.run_state.value, "runHistory": [list(h) for h in self.run_history],
                "verifier": self.verifier, "policy": dict(self.policy), "trustConfig": self.trust_config,
                "trustAssumptions": list(self.trust_assumptions), "required": list(self.required),
                "disposition": self.disposition, "checks": [c.to_dict() for c in self.checks],
                "ignoredProducerAssertions": {k: repr(v) for k, v in self.ignored_producer_assertions.items()},
                "computedManifestDigest": self.computed_manifest_digest, "scope": self.SCOPE,
                "inputModel": f"{PACKAGE_FORMAT} (PROTOTYPE, not the P24 format)"}


# ------------------------------------------------------------------ composition


def compose_disposition(checks: tuple[Check, ...], required: frozenset[str]) -> str:
    """Canonical composition (verifier spec). Names are prototype labels (OD-K-1)."""
    req = [c for c in checks if c.check in required]
    if any(c.outcome is Outcome.INVALID for c in req):
        return "FAILED_INVALID"
    if any(c.outcome is Outcome.UNTRUSTED for c in req):
        return "FAILED_UNTRUSTED"
    applicable = [c for c in req if c.outcome is not Outcome.NOT_APPLICABLE]
    if not applicable:
        return "INDETERMINATE_NO_APPLICABLE_REQUIRED_CHECK"
    if any(c.outcome is not Outcome.VALID for c in applicable):
        return "UNRESOLVED"
    return "VERIFIED_IN_DECLARED_SCOPE"


# ------------------------------------------------------------------- the checks


class _Ctx:
    def __init__(self, pkg: VerificationPackage, policy: VerificationPolicy, cfg: TrustConfiguration) -> None:
        self.pkg, self.policy, self.cfg = pkg, policy, cfg
        self.h_m: bytes | None = None
        self.manifest: Any = None
        self.checks: list[Check] = []

    def absent(self, name: str, what: str) -> Check:
        if name in self.policy.required_checks:
            return check(name, Outcome.MISSING, R.MISSING_EVIDENCE, f"{what} not supplied")
        return check(name, Outcome.NOT_APPLICABLE, R.POLICY_NOT_APPLICABLE, f"{what} not supplied; not required")

    def add(self, c: Check) -> None:
        self.checks.append(c)


def _check_format(x: _Ctx) -> bool:
    p = x.pkg
    if p.format != PACKAGE_FORMAT:
        x.add(check("package_format", Outcome.INDETERMINATE, R.UNSUPPORTED_FORMAT,
                    f"unsupported package format {p.format!r}"))
        return False
    problems = []
    if p.evidence_bytes is not None and len(p.evidence_bytes) > MAX_EVIDENCE_BYTES:
        problems.append("evidence exceeds bound")
    if p.manifest_bytes is not None and len(p.manifest_bytes) > MAX_MANIFEST_BYTES:
        problems.append("manifest exceeds bound")
    if problems:
        x.add(check("package_format", Outcome.INDETERMINATE, R.BOUND_EXCEEDED, "; ".join(problems)))
        return False
    x.add(ok("package_format", format=p.format))
    return True


def _check_manifest(x: _Ctx) -> None:
    p = x.pkg
    if p.manifest_bytes is None:
        x.add(x.absent("manifest_digest", "manifest"))
        return
    try:
        x.manifest = jcs.parse_strict(p.manifest_bytes)
        x.h_m = jcs.jcs_sha256(p.manifest_bytes)
    except jcs.JCSError as e:
        reason = R.MALFORMED_INPUT if isinstance(e, jcs.MalformedJSON) else R.UNSUPPORTED_REPRESENTATION
        x.add(check("manifest_digest", Outcome.INDETERMINATE, reason, str(e)))
        return
    if x.policy.require_canonical_manifest_bytes and jcs.canonicalize(p.manifest_bytes) != bytes(p.manifest_bytes):
        x.add(check("manifest_digest", Outcome.INVALID, R.CONTENT_MISMATCH,
                    "manifest bytes are not their own RFC 8785 canonical form (policy requires canonical bytes)",
                    representationCanonical=False))
        return
    x.add(from_c01(jcs.verify_jcs_digest(p.manifest_bytes, p.claimed_manifest_digest), name="manifest_digest"))


_MISSING = object()


def _json_pointer(doc: Any, pointer: str) -> Any:
    """RFC 6901 evaluation over parsed JSON; returns _MISSING when a reference token does not resolve."""
    cur = doc
    for raw_tok in pointer.split("/")[1:]:
        tok = raw_tok.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict):
            if tok not in cur:
                return _MISSING
            cur = cur[tok]
        elif isinstance(cur, list):
            if tok == "-" or not tok.isdigit() or (len(tok) > 1 and tok[0] == "0") or int(tok) >= len(cur):
                return _MISSING
            cur = cur[int(tok)]
        else:
            return _MISSING
    return cur


def _check_raw(x: _Ctx) -> None:
    p = x.pkg
    if p.evidence_bytes is None:
        x.add(x.absent("raw_sha256", "original evidence bytes (withheld or absent)"))
        return
    field_name = x.policy.manifest_raw_digest_field
    pointer = x.policy.manifest_raw_digest_pointer
    if field_name is None and pointer is None:
        x.add(check("raw_sha256", Outcome.INDETERMINATE, R.CONTRACT_UNRESOLVED,
                    "policy names no manifest field binding the raw digest (manifest schema is P16-owned)"))
        return
    if not isinstance(x.manifest, dict):
        x.add(check("raw_sha256", Outcome.INDETERMINATE, R.MISSING_REFERENCE,
                    "no parseable manifest to supply the expected raw digest"))
        return
    if pointer is not None:
        expected = _json_pointer(x.manifest, pointer)
        if expected is _MISSING:
            x.add(check("raw_sha256", Outcome.INDETERMINATE, R.MALFORMED_REFERENCE,
                        f"manifest has no member at {pointer!r}"))
            return
        x.add(from_c01(raw.verify_bytes(p.evidence_bytes, expected), name="raw_sha256"))
        return
    if field_name not in x.manifest:
        x.add(check("raw_sha256", Outcome.INDETERMINATE, R.MALFORMED_REFERENCE,
                    f"manifest has no {field_name!r} member"))
        return
    x.add(from_c01(raw.verify_bytes(p.evidence_bytes, x.manifest[field_name]), name="raw_sha256"))


def _check_signature(x: _Ctx) -> None:
    p = x.pkg
    store = x.cfg.keys
    res: KeyResolution | None = None
    if store is not None:
        res = store.resolve(p.key_ref, p.tenant, x.policy.signing_purpose, p.signing_time)
    if p.signature is None:
        x.add(x.absent("ed25519_signature", "detached signature"))
    elif x.h_m is None:
        x.add(check("ed25519_signature", Outcome.INDETERMINATE, R.MISSING_REFERENCE,
                    "no canonical manifest digest to verify against"))
    else:
        key = res.bound_key if res is not None and res.bound_key is not None else p.package_public_key
        if key is None:
            x.add(check("ed25519_signature", Outcome.INDETERMINATE, R.MISSING_REFERENCE, "no public key available"))
        else:
            c = from_c01(signature.verify_manifest_signature(key, x.h_m, p.signature), name="ed25519_signature")
            key_src = "independently configured binding" if res is not None and res.bound_key is not None \
                else "package-supplied key (inspected only; not trusted)"
            pkg_mismatch = p.package_public_key is not None and key != p.package_public_key
            x.add(Check(c.check, c.outcome, c.reason, f"{c.detail}; key source: {key_src}",
                        {**dict(c.observed), "keySource": key_src, "packageKeyDiffersFromBinding": pkg_mismatch}))
    if store is None:
        x.add(check("signer_trust", Outcome.INDETERMINATE, R.TRUST_NOT_CONFIGURED,
                    "no independently configured key trust store (PD-04 policy unresolved)"))
    elif res.outcome is Outcome.VALID:
        x.add(ok("signer_trust", res.detail, anchors=list(res.anchors), basis=store.basis))
    else:
        x.add(check("signer_trust", res.outcome, res.reason, res.detail, anchors=list(res.anchors)))


def _check_merkle(x: _Ctx) -> None:
    m = x.pkg.merkle
    if m is None:
        x.add(x.absent("merkle_inclusion", "Merkle inclusion proof"))
        return
    if x.h_m is None:
        x.add(check("merkle_inclusion", Outcome.INDETERMINATE, R.MISSING_REFERENCE, "no manifest digest for the leaf"))
        return
    look = x.cfg.merkle_checkpoint(x.pkg.tenant, m.batch_ref)
    if look.status == "CONFLICTING":
        x.add(check("merkle_inclusion", Outcome.INDETERMINATE, R.CONFLICTING_EVIDENCE,
                    "trusted checkpoints disagree for this batch"))
        return
    if look.status == "FOUND":
        cp = look.value
        if m.tree_size != cp.tree_size:
            x.add(check("merkle_inclusion", Outcome.INVALID, R.TREE_SIZE_MISMATCH,
                        f"claimed size {m.tree_size} != trusted size {cp.tree_size}"))
            return
        try:
            claimed_root = parse_digest(m.root)
        except (MalformedDigest, TypeError):
            claimed_root = None
        if claimed_root != cp.root:
            x.add(check("merkle_inclusion", Outcome.INVALID, R.ROOT_MISMATCH,
                        "claimed root differs from the trusted checkpoint root"))
            return
        r = merkle.verify_manifest_inclusion(manifest_digest=x.h_m, leaf_index=m.leaf_index, tree_size=cp.tree_size,
                                             proof=list(m.proof), root=cp.root)
        c = from_c01(r, name="merkle_inclusion")
        x.add(Check(c.check, c.outcome, c.reason, c.detail, {**dict(c.observed), "basis": cp.basis}))
        return
    r = merkle.verify_manifest_inclusion(manifest_digest=x.h_m, leaf_index=m.leaf_index, tree_size=m.tree_size,
                                         proof=list(m.proof), root=m.root)
    if r.is_valid:
        x.add(check("merkle_inclusion", Outcome.UNTRUSTED, R.UNTRUSTED_ROOT,
                    "proof verifies only against a package-supplied root and size; no trusted checkpoint"))
    else:
        x.add(from_c01(r, name="merkle_inclusion"))


def _check_consistency(x: _Ctx) -> None:
    c = x.pkg.consistency
    if c is None:
        x.add(x.absent("merkle_consistency", "Merkle consistency proof"))
        return
    old = x.cfg.merkle_checkpoint(x.pkg.tenant, c.old_ref)
    new = x.cfg.merkle_checkpoint(x.pkg.tenant, c.new_ref)
    if "CONFLICTING" in (old.status, new.status):
        x.add(check("merkle_consistency", Outcome.INDETERMINATE, R.CONFLICTING_EVIDENCE, "trusted checkpoints disagree"))
        return
    trusted = old.status == "FOUND" and new.status == "FOUND"
    o_size, o_root = (old.value.tree_size, old.value.root) if old.status == "FOUND" else (c.old_size, c.old_root)
    n_size, n_root = (new.value.tree_size, new.value.root) if new.status == "FOUND" else (c.new_size, c.new_root)
    r = from_c01(merkle.verify_consistency(first_size=o_size, second_size=n_size, first_root=o_root,
                                           second_root=n_root, proof=list(c.proof)), name="merkle_consistency")
    if r.is_valid and not trusted:
        r = check("merkle_consistency", Outcome.UNTRUSTED, R.UNTRUSTED_ROOT,
                  "consistency verifies only against package-supplied sizes/roots")
    x.add(r)


def _check_chain(x: _Ctx) -> None:
    ch = x.pkg.chain
    if ch is None:
        x.add(x.absent("hash_chain", "hash-chain segment"))
        x.add(x.absent("chain_membership", "hash-chain position"))
        return
    if ch.tenant != x.pkg.tenant:
        x.add(check("hash_chain", Outcome.INVALID, R.WRONG_CHAIN_IDENTITY, "chain segment belongs to another tenant"))
    else:
        look = x.cfg.chain_checkpoint(ch.tenant, ch.stream, ch.epoch)
        if look.status == "CONFLICTING":
            x.add(check("hash_chain", Outcome.INDETERMINATE, R.CONFLICTING_EVIDENCE, "trusted chain heads disagree"))
        else:
            cp = look.value if look.status == "FOUND" else None
            rep = hashchain.verify_chain(list(ch.entries), trusted_head=cp.head if cp else None,
                                         trusted_length=cp.length if cp else None)
            c = from_c01(rep.overall, name="hash_chain")
            obs = {**dict(c.observed), "scope": f"{ch.tenant}/{ch.stream}/{ch.epoch}",
                   "firstFailure": rep.first_failure_position, "basis": cp.basis if cp else None}
            x.add(Check(c.check, c.outcome, c.reason, c.detail, obs))
    pos = ch.manifest_position
    if pos is None:
        x.add(x.absent("chain_membership", "manifest position in the chain"))
    elif x.h_m is None:
        x.add(check("chain_membership", Outcome.INDETERMINATE, R.MISSING_REFERENCE, "no manifest digest"))
    elif not 1 <= pos <= len(ch.entries):
        x.add(check("chain_membership", Outcome.INVALID, R.INVALID_REFERENCE, "position outside the segment"))
    else:
        try:
            at = parse_digest(ch.entries[pos - 1].manifest_digest)
        except MalformedDigest:
            at = None
        x.add(ok("chain_membership", position=pos) if at == x.h_m else
              check("chain_membership", Outcome.INVALID, R.CONTENT_MISMATCH,
                    "chain entry at the claimed position does not carry this manifest digest"))


def _check_provenance(x: _Ctx) -> None:
    pc = x.pkg.provenance
    if pc is None:
        x.add(x.absent("provenance_lineage", "provenance graph"))
        x.add(x.absent("custody_continuity", "custody statements"))
        return
    budget = x.policy.traversal_budget or Budget(max_depth=64, max_nodes=10_000, max_fanout=1_000)
    g = ProvenanceGraph(cycle_check_max_nodes=budget.max_nodes)
    identity_conflicts, rejected = [], []
    for n in pc.nodes:
        r = g.add_node(n)
        if r.disposition is Disposition.CONFLICT:
            identity_conflicts.append(str(n.id))
        elif not r.accepted and r.disposition is not Disposition.DUPLICATE:
            rejected.append((str(getattr(n, "id", "?")), r.reason.value))
    for e in pc.edges:
        r = g.add_edge(e)
        if r.disposition is Disposition.CONFLICT:
            identity_conflicts.append(e.edge_id)
        elif not r.accepted and r.disposition is not Disposition.DUPLICATE:
            rejected.append((e.edge_id, r.reason.value))
    tenant = x.pkg.tenant
    if identity_conflicts:
        x.add(check("provenance_lineage", Outcome.INDETERMINATE, R.CONFLICTING_EVIDENCE,
                    "conflicting graph identities in the package", conflicts=sorted(identity_conflicts)))
    elif any(reason == GReason.MALFORMED.value for _, reason in rejected):
        # Root cause first: later NOT_VISIBLE rejections may only be consequences of a malformed node.
        x.add(check("provenance_lineage", Outcome.INDETERMINATE, R.MALFORMED_INPUT,
                    "malformed provenance statements", rejected=sorted(rejected)))
    elif any(reason == GReason.NOT_VISIBLE.value for _, reason in rejected):
        x.add(check("provenance_lineage", Outcome.MISSING, R.MISSING_REFERENCE,
                    "provenance references a node that is not present in the package scope",
                    rejected=sorted(rejected)))
    elif rejected:
        x.add(check("provenance_lineage", Outcome.INVALID, R.INVALID_REFERENCE,
                    "provenance statements rejected by graph validation", rejected=sorted(rejected)))
    else:
        la = assess_lineage(g, tenant, pc.evidence_node, dict(pc.contents), budget)
        reason = {"LINEAGE_INTEGRITY_VERIFIED": R.MATCH, "INVALID_LINEAGE": R.CONTENT_MISMATCH,
                  "NOT_VISIBLE": R.MISSING_REFERENCE, "ORIGINAL_UNAVAILABLE": R.EXTERNAL_UNAVAILABLE,
                  "CONFLICTED_LINEAGE": R.CONFLICTING_EVIDENCE,
                  "INCOMPLETE_PROVENANCE": R.MISSING_EVIDENCE}[la.conclusion]
        support: dict[str, int] = {}
        _, edges = g.snapshot(tenant)
        for e in edges:
            if e.edge_type is EdgeType.DERIVED_FROM:
                s = g.support_status(tenant, e.edge_id).status
                support[s] = support.get(s, 0) + 1
        x.add(check("provenance_lineage", la.outcome, reason,
                    f"{la.conclusion}: lineage digest consistency only; declared relationships are not "
                    f"independently verified provenance", reasons=list(la.reasons), derivedFromSupport=support))
    if pc.custody_head is None:
        x.add(x.absent("custody_continuity", "custody head"))
    else:
        tr = g.custody_history(tenant, pc.custody_head, budget)
        touched = g.conflicts_touching([str(n) for n in tr.nodes] + list(tr.edges))
        if tr.completeness is Completeness.NOT_VISIBLE:
            x.add(check("custody_continuity", Outcome.MISSING, R.MISSING_REFERENCE, "custody head not visible"))
        elif touched:
            x.add(check("custody_continuity", Outcome.INDETERMINATE, R.CONFLICTING_EVIDENCE,
                        "conflicting custody statements recorded", conflicts=list(touched)))
        elif tr.completeness is not Completeness.COMPLETE:
            x.add(check("custody_continuity", Outcome.INDETERMINATE, R.BOUND_EXCEEDED, "custody traversal truncated"))
        else:
            x.add(ok("custody_continuity", actions=len(tr.nodes),
                     note="structural custody links only; attestation signatures are not verified"))


def _check_custody_attestation(x: _Ctx) -> None:
    if "custody_attestation" in x.policy.required_checks:
        x.add(check("custody_attestation", Outcome.INDETERMINATE, R.CONTRACT_UNRESOLVED,
                    "custody attestation encoding and signing are not canonically defined"))
    else:
        x.add(check("custody_attestation", Outcome.NOT_APPLICABLE, R.POLICY_NOT_APPLICABLE, "not required"))


def _check_sequence(x: _Ctx) -> None:
    sc = x.pkg.sequence
    pol = x.policy
    if sc is None:
        x.add(x.absent("sequence_completeness", "sequence observations"))
        return
    if pol.sequence_profile is None or pol.sequence_epoch is None:
        x.add(check("sequence_completeness", Outcome.INDETERMINATE, R.MISSING_REFERENCE,
                    "policy supplies no trusted sequence contract or epoch"))
        return
    if pol.sequence_epoch.scope != sc.scope or pol.sequence_profile.key != sc.scope.key:
        x.add(check("sequence_completeness", Outcome.INVALID, R.WRONG_CHAIN_IDENTITY,
                    "package sequence scope differs from the trusted scope"))
        return
    det = MissingEvidenceDetector(max_open_gaps_per_epoch=10_000)
    det.register_profile(pol.sequence_profile)
    det.register_epoch(pol.sequence_epoch)
    statuses: dict[str, int] = {}
    for o in sc.observations:
        st = det.observe(o).arrival.value
        statuses[st] = statuses.get(st, 0) + 1
    if det.conflicts:
        x.add(check("sequence_completeness", Outcome.INDETERMINATE, R.CONFLICTING_EVIDENCE,
                    "conflicting observations for one sequence position", conflicts=len(det.conflicts)))
        return
    cp = pol.sequence_checkpoint
    if cp is None or cp.trusted is not True or cp.scope != sc.scope:
        x.add(check("sequence_completeness", Outcome.MISSING, R.MISSING_REFERENCE,
                    "no trusted sequence boundary: tail absence cannot be excluded", arrivals=statuses))
        return
    det.apply_checkpoint(cp)
    missing = [(lo, hi) for lo, hi, _ in det.missing_intervals(sc.scope)]
    coarse = [(g.lo, g.hi) for g in det.gaps(sc.scope, include_terminal=False) if g.coarse]
    if missing or coarse:
        x.add(check("sequence_completeness", Outcome.MISSING, R.MISSING_EVIDENCE,
                    "expected sequence ranges are absent from the package", ranges=missing + coarse,
                    arrivals=statuses))
    else:
        x.add(ok("sequence_completeness", last=cp.last_sequence, arrivals=statuses, basis=cp.reference_id))


def _check_external(x: _Ctx) -> list[Check]:
    """Returns informational representation comparisons separately (never part of the disposition)."""
    ext = x.pkg.external
    info: list[Check] = []
    names = ("external_chain_identity", "external_contract_binding", "registry_contract")
    if ext is None:
        for n in names:
            x.add(x.absent(n, "external commitment observation"))
        return info
    if ext.source is ObservationSource.UNAVAILABLE:
        for n in names:
            x.add(check(n, Outcome.UNAVAILABLE, R.EXTERNAL_UNAVAILABLE,
                        "external observation could not be obtained; this does not establish tampering",
                        basis=ext.basis))
        return info
    # (1) Checksum comparison against SUPPLIED evidence: three separate representations (C01 Engine C).
    if ext.onchain_checksum is not None:
        for rep, r in registry.compare_representations(onchain_checksum=ext.onchain_checksum,
                                                       original_bytes=ext.submitted_bytes,
                                                       stored_registry_text=ext.stored_registry_text).items():
            c = from_c01(r, name=f"{INFORMATIONAL_PREFIX}{rep.value}]")
            info.append(Check(c.check, c.outcome, c.reason, c.detail,
                              {**dict(c.observed), "comparison": "against supplied checksum",
                               "source": ext.source.value}))
    trusted_source = ext.source is ObservationSource.TRUSTED_REFERENCE_RECORD
    ref = x.cfg.external
    # (2) Verification against a TRUSTED external reference.
    if ref is None:
        x.add(check("external_chain_identity", Outcome.MISSING, R.MISSING_REFERENCE, "no trusted chain reference"))
    elif ext.chain_id is None or ext.genesis_hash is None:
        x.add(check("external_chain_identity", Outcome.MISSING, R.MISSING_EVIDENCE, "chain identity not observed"))
    else:
        try:
            genesis = parse_digest(ext.genesis_hash[2:] if ext.genesis_hash.startswith("0x") else ext.genesis_hash)
        except (MalformedDigest, AttributeError):
            genesis = None
        if ext.chain_id != ref.chain_id or genesis != ref.genesis_hash:
            x.add(check("external_chain_identity", Outcome.INVALID, R.WRONG_CHAIN,
                        "observed chain ID or genesis hash differs from the trusted reference",
                        observedChainId=ext.chain_id))
        elif not trusted_source:
            x.add(check("external_chain_identity", Outcome.UNTRUSTED, R.UNTRUSTED_OBSERVATION,
                        "chain identity matches but was asserted by the package"))
        else:
            x.add(ok("external_chain_identity", chainId=ext.chain_id, basis=ref.basis))
    if ref is None:
        x.add(check("external_contract_binding", Outcome.MISSING, R.MISSING_REFERENCE, "no trusted contract reference"))
    elif ext.contract_address is None or ext.version_index is None or _expected_index(x) is None:
        x.add(check("external_contract_binding", Outcome.MISSING, R.MISSING_EVIDENCE,
                    "contract address, observed version index or expected version index absent"))
    elif ext.contract_address.lower() != ref.contract_address:
        x.add(check("external_contract_binding", Outcome.INVALID, R.WRONG_CHAIN, "contract address differs"))
    elif ext.version_index != _expected_index(x):
        x.add(check("external_contract_binding", Outcome.INVALID, R.WRONG_VERSION,
                    f"observed index {ext.version_index} != expected {_expected_index(x)}"))
    elif not trusted_source:
        x.add(check("external_contract_binding", Outcome.UNTRUSTED, R.UNTRUSTED_OBSERVATION,
                    "binding asserted by the package"))
    else:
        x.add(ok("external_contract_binding", index=ext.version_index))
    if ext.onchain_checksum is None:
        x.add(check("registry_contract", Outcome.MISSING, R.MISSING_REFERENCE, "no on-chain checksum observation"))
    else:
        rep = x.policy.approved_registry_representation
        cand = None if rep is None else (ext.stored_registry_text if rep is Representation.REGISTRY_STORED_TEXT
                                         else ext.submitted_bytes)
        c = from_c01(registry.verify_registry_contract(onchain_checksum=ext.onchain_checksum,
                                                       approved_representation=rep, candidate=cand),
                     name="registry_contract")
        if c.is_valid and not trusted_source:
            c = check("registry_contract", Outcome.UNTRUSTED, R.UNTRUSTED_OBSERVATION,
                      "on-chain checksum asserted by the package, not observed from a trusted reference")
        x.add(c)
    return info


def _expected_index(x: _Ctx) -> int | None:
    """F01-K-01: prefer the independently selected policy value over the package's producer assertion."""
    if x.policy.trusted_expected_version_index is not None:
        return x.policy.trusted_expected_version_index
    return x.pkg.expected_version_index


def _check_live(x: _Ctx) -> None:
    if "external_live_read" in x.policy.required_checks:
        x.add(check("external_live_read", Outcome.UNAVAILABLE, R.LIVE_READ_NOT_PERFORMED,
                    "offline prototype: no live Registry, RPC or blockchain retrieval"))
    else:
        x.add(check("external_live_read", Outcome.NOT_APPLICABLE, R.POLICY_NOT_APPLICABLE,
                    "live retrieval not required by this policy"))


# ------------------------------------------------------------------ orchestrator


def verify_package(pkg: object, policy: VerificationPolicy, cfg: TrustConfiguration) -> VerificationReport:
    """Run SM-02 over one package. The producer's own verdicts are recorded and never consulted."""
    if not isinstance(policy, VerificationPolicy) or not isinstance(cfg, TrustConfiguration):
        raise ValidationError("policy and trust configuration are required")
    pol = {"policy": policy.policy_id, "version": policy.version, "required": sorted(policy.required_checks),
           "approvedRegistryRepresentation": None if policy.approved_registry_representation is None
           else policy.approved_registry_representation.value}
    if not isinstance(pkg, VerificationPackage):
        run = VerificationRun(snapshot_digest({"unreadable": repr(type(pkg)), "policy": pol}))
        run.advance(S.FAILED, "unreadable input: not a verification package")
        return VerificationReport(run.run_id, run.state, tuple(run.history), VERIFIER_VERSION, pol, cfg.config_id,
                                  tuple(cfg.assumptions()), (), tuple(sorted(policy.required_checks)), "FAILED_INPUT",
                                  {}, None)
    run_id = snapshot_digest({"package": repr(pkg), "policy": pol, "config": cfg.config_id})
    run = VerificationRun(run_id)
    x = _Ctx(pkg, policy, cfg)
    info: list[Check] = []
    try:
        if _check_format(x):
            _check_manifest(x)
            _check_raw(x)
            _check_signature(x)
            _check_merkle(x)
            _check_consistency(x)
            _check_chain(x)
            _check_provenance(x)
            _check_custody_attestation(x)
            _check_sequence(x)
            run.advance(S.LOCAL_CHECKED, "local checks recorded")
            run.advance(S.EXTERNAL_PENDING, "external comparison against supplied and trusted references")
            info = _check_external(x)
            _check_live(x)
            run.advance(S.COMPLETED, "all checks recorded")
        else:
            for n in ALL_CHECKS[1:]:
                x.add(check(n, Outcome.INDETERMINATE, R.UNSUPPORTED_FORMAT, "package format not supported"))
            run.advance(S.LOCAL_CHECKED, "format refused before extraction")
            run.advance(S.COMPLETED, "unsupported format recorded")
    except (ValidationError, TypeError, ValueError, AttributeError, KeyError, IndexError) as e:
        # Unreadable or wrongly typed component: the run FAILS; completion is never fabricated.
        run.advance(S.FAILED, f"unreadable input: {type(e).__name__}: {e}")
    checks = tuple(x.checks) + tuple(info)
    disposition = "FAILED_INPUT" if run.state is S.FAILED else compose_disposition(tuple(x.checks),
                                                                                  policy.required_checks)
    return VerificationReport(run_id, run.state, tuple(run.history), VERIFIER_VERSION, pol, cfg.config_id,
                              tuple(cfg.assumptions()), checks, tuple(sorted(policy.required_checks)), disposition,
                              dict(pkg.producer_assertions), x.h_m.hex() if x.h_m else None)


def integrity_checks_for_trust(report: VerificationReport) -> tuple[Check, ...]:
    """Map verifier checks onto Engine I integrity inputs (deterministic content/proof checks only)."""
    names = {"raw_sha256", "manifest_digest", "merkle_inclusion", "merkle_consistency", "hash_chain",
             "chain_membership", "provenance_lineage", "registry_contract", "external_chain_identity",
             "external_contract_binding"}
    return tuple(c for c in report.checks if c.check in names and
                 (c.check in report.required or c.outcome is not Outcome.NOT_APPLICABLE))

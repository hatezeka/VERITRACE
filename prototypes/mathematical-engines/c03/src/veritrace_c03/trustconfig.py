"""Independently configured trust inputs shared by Engines I and K.

Canonical basis: INDEPENDENT_VERIFIER_SPECIFICATION.md ("independently obtained trust
configuration"; "A package-supplied key may be inspected, with trust based on
independent configuration or authorized issuer"), TRUST_ENGINE_PRODUCT_SPECIFICATION.md
(A: "Validate signature, independent trust in issuer/key and intended scope ...
trusted signing time/revocation"), CAP-07-02 ("Cryptographic validity and trust in
key/actor scope are distinct. Independent trust is acquired outside the package").

This module does NOT define how trust is distributed, rotated or encoded (PD-04, P16/P24).
It only evaluates caller-supplied trust statements. Every trusted reference carries a
mandatory, human-readable `basis` naming the explicit trust assumption under which the
caller supplied it. Nothing here is a trusted key or checkpoint by itself: tests and the
demonstration construct SYNTHETIC trust statements and label them as such.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from veritrace_c02.common import Interval

from .common import Outcome, R, ValidationError, require_digest, require_id, require_int, require_text

PUBLIC_KEY_SIZE = 32
_ADDRESS = re.compile(r"0x[0-9a-f]{40}")


# --------------------------------------------------------------------------- keys


@dataclass(frozen=True)
class TrustedKeyBinding:
    """One trust statement: key bytes bound to a key reference, tenant, purposes and time window."""

    key_ref: str
    public_key: bytes
    tenant: str
    purposes: frozenset[str]
    anchor_id: str
    valid_from: int | None = None
    valid_until: int | None = None  # exclusive
    revoked_at: int | None = None

    def __post_init__(self) -> None:
        require_id(self.key_ref, "key_ref")
        require_id(self.tenant, "tenant")
        require_id(self.anchor_id, "anchor_id")
        if not isinstance(self.public_key, bytes) or len(self.public_key) != PUBLIC_KEY_SIZE:
            raise ValidationError("public_key must be 32 raw bytes")
        if not isinstance(self.purposes, frozenset) or not self.purposes:
            raise ValidationError("purposes must be a non-empty frozenset")
        for p in self.purposes:
            require_id(p, "purpose")
        for name in ("valid_from", "valid_until", "revoked_at"):
            v = getattr(self, name)
            if v is not None:
                require_int(v, name)
        if self.valid_from is not None and self.valid_until is not None and self.valid_until <= self.valid_from:
            raise ValidationError("valid_until must be > valid_from")


@dataclass(frozen=True)
class SigningTime:
    """Claimed signing time as an interval, with whether that time is itself trusted."""

    interval: Interval
    trusted: bool

    def __post_init__(self) -> None:
        if not isinstance(self.interval, Interval):
            raise ValidationError("interval must be an Interval")
        if not isinstance(self.trusted, bool):
            raise ValidationError("trusted must be a bool")


@dataclass(frozen=True)
class KeyResolution:
    """Outcome VALID (trusted for this use), UNTRUSTED or INDETERMINATE. Never decides the signature."""

    outcome: Outcome
    reason: str
    trusted_key: bytes | None
    detail: str
    conflicting: bool = False
    anchors: tuple[str, ...] = ()
    bound_key: bytes | None = None  # key bytes bound to the reference (any outcome); None if absent/ambiguous


def _evaluate_binding(b: TrustedKeyBinding, tenant: str, purpose: str, when: SigningTime | None
                      ) -> tuple[Outcome, R, str]:
    if b.tenant != tenant:
        return Outcome.UNTRUSTED, R.KEY_OUT_OF_SCOPE, "key bound to a different tenant"
    if purpose not in b.purposes:
        return Outcome.UNTRUSTED, R.KEY_OUT_OF_SCOPE, f"key not bound for purpose {purpose!r}"
    constrained = b.valid_from is not None or b.valid_until is not None or b.revoked_at is not None
    if not constrained:
        return Outcome.VALID, R.MATCH, "unconstrained binding for tenant and purpose"
    if when is None:
        return Outcome.INDETERMINATE, R.TRUST_TIME_AMBIGUOUS, "binding is time-constrained; no signing time supplied"
    lo, hi = when.interval.lo, when.interval.hi
    if b.revoked_at is not None:
        if not when.trusted:
            # An untrusted claimed time cannot exclude back-dating after revocation.
            return Outcome.INDETERMINATE, R.TRUST_TIME_AMBIGUOUS, "key revoked and signing time is not trusted"
        if lo >= b.revoked_at:
            return Outcome.UNTRUSTED, R.KEY_REVOKED, "signed at or after revocation"
        if hi >= b.revoked_at:
            return Outcome.INDETERMINATE, R.TRUST_TIME_AMBIGUOUS, "signing interval straddles revocation"
    if b.valid_from is not None:
        if hi < b.valid_from:
            return Outcome.UNTRUSTED, R.KEY_OUT_OF_SCOPE, "signed before the key validity window"
        if lo < b.valid_from:
            return Outcome.INDETERMINATE, R.TRUST_TIME_AMBIGUOUS, "signing interval straddles valid_from"
    if b.valid_until is not None:
        if lo >= b.valid_until:
            return Outcome.UNTRUSTED, R.KEY_OUT_OF_SCOPE, "signed after the key validity window"
        if hi >= b.valid_until:
            return Outcome.INDETERMINATE, R.TRUST_TIME_AMBIGUOUS, "signing interval straddles valid_until"
    if not when.trusted and (b.valid_from is not None or b.valid_until is not None):
        return Outcome.INDETERMINATE, R.TRUST_TIME_AMBIGUOUS, "validity window applies but signing time is not trusted"
    return Outcome.VALID, R.MATCH, "trusted binding covers tenant, purpose and signing time"


@dataclass(frozen=True)
class KeyTrustStore:
    """Caller-supplied trust statements. `basis` names the explicit trust assumption."""

    bindings: tuple[TrustedKeyBinding, ...]
    basis: str

    def __post_init__(self) -> None:
        require_text(self.basis, "basis")
        if not isinstance(self.bindings, tuple) or any(not isinstance(b, TrustedKeyBinding) for b in self.bindings):
            raise ValidationError("bindings must be a tuple of TrustedKeyBinding")

    def resolve(self, key_ref: str | None, tenant: str, purpose: str, when: SigningTime | None) -> KeyResolution:
        if key_ref is None:
            return KeyResolution(Outcome.INDETERMINATE, R.MISSING_REFERENCE.value, None, "no key reference supplied")
        found = [b for b in self.bindings if b.key_ref == key_ref]
        if not found:
            return KeyResolution(Outcome.UNTRUSTED, R.UNTRUSTED_KEY.value, None,
                                 "no independently configured binding for this key reference")
        anchors = tuple(sorted({b.anchor_id for b in found}))
        if len({b.public_key for b in found}) > 1:
            return KeyResolution(Outcome.INDETERMINATE, R.CONFLICTING_EVIDENCE.value, None,
                                 "trust statements bind different public keys to one reference", True, anchors)
        verdicts = {_evaluate_binding(b, tenant, purpose, when) for b in found}
        outcomes = {v[0] for v in verdicts}
        if len(outcomes) > 1:
            return KeyResolution(Outcome.INDETERMINATE, R.CONFLICTING_EVIDENCE.value, None,
                                 "independent trust statements disagree for this use", True, anchors,
                                 found[0].public_key)
        outcome = outcomes.pop()
        reason, detail = sorted((v[1].value, v[2]) for v in verdicts)[0]
        return KeyResolution(outcome, reason, found[0].public_key if outcome is Outcome.VALID else None,
                             detail, False, anchors, found[0].public_key)


# ------------------------------------------------------------------ checkpoints


@dataclass(frozen=True)
class TrustedMerkleCheckpoint:
    """Trusted (tenant, batch reference) -> tree size and root. Size and root come from ONE statement."""

    tenant: str
    batch_ref: str
    tree_size: int
    root: bytes
    basis: str

    def __post_init__(self) -> None:
        require_id(self.tenant, "tenant")
        require_id(self.batch_ref, "batch_ref")
        require_int(self.tree_size, "tree_size", minimum=1)
        object.__setattr__(self, "root", require_digest(self.root, "root"))
        require_text(self.basis, "basis")


@dataclass(frozen=True)
class TrustedChainCheckpoint:
    """Trusted (tenant, stream, epoch) -> chain length and head. Its signed encoding is NOT defined (C01-07)."""

    tenant: str
    stream: str
    epoch: str
    length: int
    head: bytes
    basis: str

    def __post_init__(self) -> None:
        for n in ("tenant", "stream", "epoch"):
            require_id(getattr(self, n), n)
        require_int(self.length, "length", minimum=0)
        object.__setattr__(self, "head", require_digest(self.head, "head"))
        require_text(self.basis, "basis")


@dataclass(frozen=True)
class TrustedExternalReference:
    """Trusted blockchain identity for external commitment comparison (no live read is performed)."""

    chain_id: int
    genesis_hash: bytes
    contract_address: str
    basis: str

    def __post_init__(self) -> None:
        require_int(self.chain_id, "chain_id", minimum=1)
        object.__setattr__(self, "genesis_hash", require_digest(self.genesis_hash, "genesis_hash"))
        if not isinstance(self.contract_address, str) or _ADDRESS.fullmatch(self.contract_address) is None:
            raise ValidationError("contract_address must be lowercase 0x + 40 hex digits")
        require_text(self.basis, "basis")


@dataclass(frozen=True)
class Lookup:
    """Result of a trusted-reference lookup: FOUND, ABSENT or CONFLICTING (never silently picks one)."""

    status: str
    value: object | None = None


def _lookup(items: Iterable, pred) -> Lookup:
    found = [i for i in items if pred(i)]
    if not found:
        return Lookup("ABSENT")
    distinct = {tuple((k, v) for k, v in vars(i).items() if k != "basis") for i in found}
    if len(distinct) > 1:
        return Lookup("CONFLICTING", tuple(found))
    return Lookup("FOUND", found[0])


@dataclass(frozen=True)
class TrustConfiguration:
    """The verifier's independently obtained trust configuration. All members are optional inputs."""

    config_id: str
    keys: KeyTrustStore | None = None
    merkle_checkpoints: tuple[TrustedMerkleCheckpoint, ...] = ()
    chain_checkpoints: tuple[TrustedChainCheckpoint, ...] = ()
    external: TrustedExternalReference | None = None
    notes: tuple[str, ...] = field(default=())

    def __post_init__(self) -> None:
        require_id(self.config_id, "config_id")

    def merkle_checkpoint(self, tenant: str, batch_ref: str) -> Lookup:
        return _lookup(self.merkle_checkpoints, lambda c: c.tenant == tenant and c.batch_ref == batch_ref)

    def chain_checkpoint(self, tenant: str, stream: str, epoch: str) -> Lookup:
        return _lookup(self.chain_checkpoints,
                       lambda c: (c.tenant, c.stream, c.epoch) == (tenant, stream, epoch))

    def assumptions(self) -> list[str]:
        """Every explicit trust assumption this configuration introduces."""
        out = [f"config {self.config_id}"]
        if self.keys is not None:
            out.append(f"keys: {self.keys.basis}")
        out += [f"merkle {c.tenant}/{c.batch_ref}: {c.basis}" for c in self.merkle_checkpoints]
        out += [f"chain {c.tenant}/{c.stream}/{c.epoch}: {c.basis}" for c in self.chain_checkpoints]
        if self.external is not None:
            out.append(f"external chain {self.external.chain_id}: {self.external.basis}")
        return out + list(self.notes)

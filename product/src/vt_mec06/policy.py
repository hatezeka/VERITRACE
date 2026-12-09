"""Unresolved product decisions that gate MEC06 behaviour, expressed as executable fail-closed gates.

The canonical open decisions are PD-02 (retention and controlled disclosure), PD-03 (source protocol
profiles) and PD-04 (signature and trust distribution). MEC06 must not invent their content. Each gate here
returns a typed ``PolicyHold`` instead of choosing a value, and every caller treats the hold as a refusal of
the irreversible or trust-establishing effect.

What MEC06 *does* fix are laboratory safety bounds (sizes, counts, clocks). They are bounds on input the
component will process, not product policy, and are listed in ``LAB_BOUNDS`` so they can be reviewed in one
place. None of them is a retention period, a key lifetime or a transport choice.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PolicyHold:
    decision: str          # PD-02 / PD-03 / PD-04
    reason: str            # stable code
    effect_refused: str    # what was not done

    def as_dict(self) -> dict:
        return {"policy_decision": self.decision, "reason": self.reason, "effect_refused": self.effect_refused}


class PolicyDecisionRequired(Exception):
    def __init__(self, hold: PolicyHold):
        super().__init__(f"{hold.decision}:{hold.reason}")
        self.hold = hold


# ------------------------------------------------------------------ PD-03 source protocol profiles
# PD-03 is OPEN. The *schema* of a profile is fixed here so fixtures can prove sequence, epoch, heartbeat,
# buffering and scope assumptions; which transports and sources are *supported* is not decided.
PD03 = "PD-03"
#: The only transport this component accepts: an Ed25519-signed envelope carried over the product's
#: authenticated session. It is a laboratory fixture transport and is *not* a PD-03 transport approval.
LAB_TRANSPORT = "LAB_SIGNED_ENVELOPE_V1"
SEQUENCE_SEMANTICS = ("CONTIGUOUS", "MONOTONIC", "UNSUPPORTED")
CLOCK_POLICIES = ("SOURCE_CLAIMED_UNVERIFIED", "COLLECTOR_CLAIMED_UNVERIFIED", "NONE")
HEARTBEAT_MODES = ("NONE", "DECLARED_INTERVAL")
#: Epoch changes: PD-03 has not approved automatic acceptance of collector-asserted restarts, so a restart
#: is recorded PENDING_AUTHORIZATION and a *separate* principal must authorize it.
EPOCH_AUTHORIZATION = "SEPARATE_PRINCIPAL_REQUIRED"


def require_lab_transport(transport: str) -> None:
    if transport != LAB_TRANSPORT:
        raise PolicyDecisionRequired(PolicyHold(PD03, "TRANSPORT_NOT_APPROVED", "enrollment or profile activation"))


# ------------------------------------------------------------------ PD-02 retention, hold and disposal
PD02 = "PD-02"


def disposal_gate(*_, **__) -> PolicyHold:
    """No retention class, period, hold rule or disposal approval chain is approved. Every disposal is held."""
    return PolicyHold(PD02, "RETENTION_POLICY_NOT_APPROVED", "disposal, expiry or tombstoning of vault content")


def hold_gate(*_, **__) -> PolicyHold:
    """Legal or business holds need an approved hold authority and scope rule (PD-02)."""
    return PolicyHold(PD02, "HOLD_AUTHORITY_NOT_APPROVED", "recording or releasing a legal/business hold")


# ------------------------------------------------------------------ PD-04 key and encryption policy
PD04 = "PD-04"


def encryption_gate(*_, **__) -> PolicyHold:
    """Production encryption at rest needs PD-04 key custody, rotation, revocation and escrow. The laboratory
    profile can encrypt objects with ``vault_crypt`` (LAB_ONLY_NOT_PD04); that does not satisfy this gate."""
    return PolicyHold(PD04, "KEY_MANAGEMENT_POLICY_NOT_APPROVED", "encryption at rest of vault objects")


ENCRYPTION_STATUS = "NOT_APPLIED_PD04_OPEN"  # plaintext profile; see vault_crypt.status() for the active one

# ------------------------------------------------------------------ laboratory safety bounds (not policy)
LAB_BOUNDS = {
    "envelope_max_bytes": 16 * 1024,            # signed submission envelope (JSON), not the payload
    "payload_max_bytes": 64 * 1024 * 1024,      # per acquisition, still capped by product max_evidence_bytes
    "restart_evidence_max_bytes": 8 * 1024,
    "profile_max_bytes": 8 * 1024,
    "spool_max_entries": 10_000,
    "spool_max_bytes": 1 << 30,
    "sequence_max": (1 << 53) - 1,             # I-JSON exact integer range (JCS)
    "gap_record_max_span": 1 << 32,             # a larger jump is recorded as a gap of unknown size
    "clock_skew_note_seconds": 300,             # recorded as uncertainty, never used to reject or rewrite
    "retry_max_attempts": 12,
    "retry_max_backoff_seconds": 300,
    "archive_max_entries": 256,
    "archive_max_total": 256 << 20,
    "archive_max_ratio": 200.0,
    "archive_max_entry": 64 << 20,
    "vault_read_max_bytes": 64 * 1024 * 1024,
}

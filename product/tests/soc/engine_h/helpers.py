"""Shared test helpers (imported by test modules; not part of the engines)."""

from __future__ import annotations

import hashlib
from pathlib import Path


from veritrace_c02.gaps import (EpochRecord, Heartbeat, HeartbeatPolicy, MissingEvidenceDetector, Observation, Scope,
                                SequenceSemantics, StreamKey, StreamProfile)

C02_ROOT = Path(__file__).resolve().parents[1]
C01_ROOT = C02_ROOT.parent
REPO_ROOT = C01_ROOT.parents[1]

def h(x: object) -> bytes:
    return hashlib.sha256(repr(x).encode()).digest()


def contiguous_detector(scope: Scope, *, start: int | None = 0, cap: int = 100_000,
                        heartbeat: tuple[int, int, int] | None = (10, 0, 0), hb_until: int = 0,
                        authenticated: bool = True) -> MissingEvidenceDetector:
    d = MissingEvidenceDetector(max_open_gaps_per_epoch=cap)
    d.register_profile(StreamProfile(scope.key, SequenceSemantics.CONTIGUOUS, "pv-test"))
    d.register_epoch(EpochRecord(scope, authenticated, start, "auth-ref" if authenticated else None))
    if heartbeat is not None:
        d.register_heartbeat_policy(scope.key, HeartbeatPolicy(*heartbeat))
        for t in range(0, hb_until + 1, heartbeat[0]):
            d.record_heartbeat(Heartbeat(scope.key, scope.epoch, t, f"hb-{t}", True))
    return d


def obs(scope: Scope, seq, t: int = 0, *, evidence: str | None = None, digest: bytes | None = None,
        oid: str | None = None) -> Observation:
    ev = evidence if evidence is not None else f"ev-{scope.stream}-{scope.epoch}-{seq}"
    return Observation(scope, seq, ev, digest if digest is not None else h((str(scope), seq)), t,
                       oid or f"o-{scope}-{seq}-{t}")


SCOPE = Scope("tenant-a", "src-1", "stream-1", "ep-1")
KEY = StreamKey("tenant-a", "src-1", "stream-1")

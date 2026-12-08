"""SOC-CTI.01 shared test data and fixtures (re-exported by conftest.py). Synthetic data only: RFC 5737/3849 addresses and RFC 2606 domains."""

from __future__ import annotations

import datetime as dt
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
REPO = ROOT.parent
sys.path.insert(0, str(ROOT / "src"))

from veritrace_c02 import gaps as H  # noqa: E402
from veritrace_soc.events import RawRecord, SourceProfile  # noqa: E402
from veritrace_soc.missing import StreamConfig  # noqa: E402
from veritrace_soc.model import Actor  # noqa: E402
from veritrace_soc.service import SocCti  # noqa: E402

UTC = dt.timezone.utc
T0 = dt.datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
TA, TB = "t-alpha", "t-bravo"


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, **kw):
        self.t = self.t + dt.timedelta(**kw)
        return self.t


def actors(tenant: str) -> dict[str, Actor]:
    mk = lambda pid, role, kind="HUMAN": Actor(f"{tenant}:{pid}", tenant, (role,), pid, kind)  # noqa: E731
    return {"mgr": mk("mgr", "ACT-SOC-MANAGER"), "an": mk("an", "ACT-ANALYST"), "an2": mk("an2", "ACT-ANALYST"),
            "inc": mk("inc", "ACT-INCIDENT"), "inc2": mk("inc2", "ACT-INCIDENT"), "for": mk("for", "ACT-FORENSIC"),
            "cus": mk("cus", "ACT-CUSTODIAN"), "cus2": mk("cus2", "ACT-CUSTODIAN"), "cti": mk("cti", "ACT-CTI"),
            "cti2": mk("cti2", "ACT-CTI"), "aud": mk("aud", "ACT-AUDITOR"), "adm": mk("adm", "ACT-ORG-ADMIN"),
            "col": mk("col", "ACT-COLLECTOR"), "wk": mk("wk", "ACT-WORKER", "SERVICE"),
            "int": mk("int", "ACT-INTEGRATION", "SERVICE"), "ver": mk("ver", "ACT-VERIFIER")}


PROFILE_FIELDS = {"event.type": "type", "event.outcome": "outcome", "user.name": "user", "source.ip": "ip",
                  "dns.question.name": "q", "file.sha256": "sha", "host.name": "host",
                  "integrity.outcome": "integrity"}


def profile(tenant=TA, source="src-auth", version="1", stream=True, clock="SYNCHRONIZED", **kw) -> SourceProfile:
    return SourceProfile(tenant, source, f"{source}-json", version, dict(PROFILE_FIELDS), "ts", "rfc3339", clock,
                         5000, asset_path="host", asset_aliases={"web-01": "asset-web-01"},
                         stream_id="s1" if stream else None, sequence_path="seq" if stream else None, **kw)


def payload(t: dt.datetime, seq: int | None = None, **fields) -> bytes:
    body = {"type": "authentication", "outcome": "failure", "user": "alice", "ip": "192.0.2.7", "host": "web-01",
            "ts": t.isoformat().replace("+00:00", "Z")}
    if seq is not None:
        body["seq"] = seq
    body.update(fields)
    return json.dumps({k: v for k, v in body.items() if v is not None}).encode()


def raw(tenant, oid, t, body, source="src-auth"):
    return RawRecord(tenant, source, oid, t, body)


RULE_FAIL = {"rule_id": "r-auth-fail", "version": 1, "title": "Authentication failure", "family": "EVENT_SIGNATURE",
             "severity": "MEDIUM", "severity_basis": "single failed authentication",
             "scope": {"event_types": ["authentication"]},
             "condition": {"all": [{"field": "event.outcome", "op": "eq", "value": "failure"}]},
             "dedup": {"key_fields": ["user.name"], "window_seconds": 3600}}
RULE_BRUTE = {"rule_id": "r-brute", "version": 1, "title": "Repeated failures", "family": "BEHAVIOR",
              "severity": "HIGH", "severity_basis": ">=3 failures per user in window",
              "scope": {"event_types": ["authentication"]},
              "condition": {"field": "event.outcome", "op": "eq", "value": "failure"},
              "aggregate": {"group_by": ["user.name"], "window_seconds": 600, "threshold": 3},
              "dedup": {"key_fields": ["user.name"], "window_seconds": 600}}
RULE_INTEGRITY = {"rule_id": "r-integrity", "version": 1, "title": "Integrity check failed", "family": "EVIDENCE_TRUST",
                  "severity": "CRITICAL", "severity_basis": "deterministic verifier INVALID",
                  "condition": {"field": "integrity.outcome", "op": "in", "value": ["INVALID", "UNTRUSTED"]},
                  "dedup": {"key_fields": ["host.name"], "window_seconds": 3600}}


def activate_rule(p: SocCti, a: dict, definition: dict) -> dict:
    r = p.rules.prepare(a["an"], definition, correlation_id="t")
    r = p.rules.approve(a["mgr"], r["rule_id"], r["version"], expected_revision=r["revision"], correlation_id="t")
    return p.rules.activate(a["mgr"], r["rule_id"], r["version"], expected_revision=r["revision"], correlation_id="t")


def configure_stream(p: SocCti, a: dict, *, tenant=TA, source="src-auth", grace_ms=120_000, heartbeat=(60_000, 0, 0),
                     contiguous=True, clock_ok=True, epoch="e1", authenticated=True):
    p.gaps.configure_stream(a["cus"], StreamConfig(tenant, source, "s1", "pv1", contiguous, heartbeat,
                                                   H.FixedGracePolicy(grace_ms, f"fixed-{grace_ms}"), clock_ok),
                            correlation_id="t")
    p.gaps.register_epoch(a["cus"], source_id=source, stream_id="s1", epoch=epoch, authenticated=authenticated,
                          start_sequence=0, basis_ref="restart-evidence-1" if authenticated else None,
                          correlation_id="t")


def heartbeats(p, a, start, minutes, *, source="src-auth", epoch="e1", every_s=60):
    for i in range(0, minutes * 60 + 1, every_s):
        p.gaps.heartbeat(a["wk"], source_id=source, stream_id="s1", epoch=epoch,
                         receipt_time=start + dt.timedelta(seconds=i), heartbeat_id=f"hb-{source}-{start}-{i}",
                         authenticated=True)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def plat(clock):
    return SocCti(clock=clock)


@pytest.fixture
def A():
    return actors(TA)


@pytest.fixture
def B():
    return actors(TB)


@pytest.fixture
def ready(plat, A, B):
    for t, a in ((TA, A), (TB, B)):
        plat.events.register_profile(a["mgr"], profile(t), correlation_id="t")
        configure_stream(plat, a, tenant=t)
        activate_rule(plat, a, RULE_FAIL)
    return plat


def recorded_evidence() -> tuple[list[dict], dict]:
    ev = REPO / "docs" / "evidence" / "P04.02.02"
    rows = [json.loads(line) for line in (ev / "HTTP_EVIDENCE.jsonl").read_text().splitlines() if line.strip()]
    return rows, json.loads((ev / "TAXII_READ_CONTRACT.json").read_text())

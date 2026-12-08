"""Shared black-box context: credentials, sealed expectations, observations and scoring.

Expectations are declarative (field -> value | {"in": [...]} | {"not": v} | {"not_in": [...]}) and are placed in
D02 ``SealedReferences`` at generation time. Scoring happens only after every scenario in the run has finished
executing, through ``score_all``.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..client import Client, DoubleControl
from ..vocab import BLOCKED, FAIL, NOT_VERIFIED, PASS


@dataclass
class Case:
    scenario: str
    token: str
    category: str
    evidence_class: str
    observed: dict = field(default_factory=dict)
    error: str | None = None
    blocked_reason: str | None = None  # set => BLOCKED, never executed
    not_verified_reason: str | None = None


class Ctx:
    def __init__(self, lab, holdout, out_dir: Path, *, product_dir: Path):
        self.lab, self.holdout, self.out = lab, holdout, out_dir
        self.product = product_dir
        self.c = Client()
        self.dbl = DoubleControl()
        self.creds = lab.credentials()
        self.cases: list[Case] = []
        self._expect: dict[str, dict] = {}
        self._tok: dict[tuple, str] = {}
        self.notes: dict[str, list[str]] = {}
        self.expectation_chain = "00" * 32

    # identities -------------------------------------------------------------------------------
    def tok(self, user: str, tenant: str = "lab-alpha") -> str:
        k = (tenant, user)
        if k not in self._tok:
            self._tok[k] = self.c.login(self.creds, tenant, user)
        return self._tok[k]

    def tenant_id(self, tenant="lab-alpha") -> str:
        return self.creds["tenants"][tenant]["tenant_id"]

    def trust(self, tenant="lab-alpha") -> dict:
        return json.loads(self.lab.trust_file(tenant).read_text())

    # cases ------------------------------------------------------------------------------------
    def case(self, scenario: str, gen, category: str, evidence_class: str, expected: dict) -> Case:
        c = Case(scenario, gen.token(), category, evidence_class)
        self._expect[c.token] = expected
        # expectation is fixed before the case executes: extend the pre-execution expectation chain
        self.expectation_chain = hashlib.sha256(
            bytes.fromhex(self.expectation_chain) + c.token.encode() +
            json.dumps(expected, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.cases.append(c)
        return c

    def blocked(self, scenario: str, category: str, reason: str) -> Case:
        c = Case(scenario, "blocked-" + secrets.token_hex(6), category, "NO_EXECUTION", blocked_reason=reason)
        self.cases.append(c)
        return c

    def not_verified(self, scenario: str, category: str, reason: str, observed: dict | None = None) -> Case:
        c = Case(scenario, "nv-" + secrets.token_hex(6), category, "NO_ORACLE", observed=observed or {},
                 not_verified_reason=reason)
        self.cases.append(c)
        return c

    def note(self, scenario: str, text: str) -> None:
        self.notes.setdefault(scenario, []).append(text)

    def seal(self):
        from veritrace_d02.sealing import SealedReferences  # D02 at pinned commit
        self._sealed = SealedReferences(self._expect, secrets.token_bytes(32))
        return self._sealed.commitment

    # product helpers --------------------------------------------------------------------------
    def submit(self, data: bytes, *, user="forensic", tenant="lab-alpha", source="f05-src", media="application/octet-stream",
               filename=None, key=None):
        q = f"/api/v1/evidence?source_id={source}&media_type={media}" + (f"&filename={filename}" if filename else "")
        return self.c.raw("POST", q, token=self.tok(user, tenant), body=data,
                          headers={"Idempotency-Key": key or ("f05-" + secrets.token_hex(12))})

    def evidence(self, eid, user="custodian", tenant="lab-alpha"):
        return self.c.call("GET", f"/api/v1/evidence/{eid}", self.tok(user, tenant))

    def wait_published(self, eid, timeout=60):
        return self.c.wait(lambda: self.evidence(eid).json() or {}, lambda d: d.get("state") == "PUBLISHED", timeout)

    def commit(self, eid, timeout=60):
        r = self.c.call("POST", f"/api/v1/evidence/{eid}/commitments", self.tok("custodian"))
        if r.status != 202:
            return r.status, None
        iid = r.json()["intent_id"]
        d = self.c.wait(lambda: self.c.call("GET", f"/api/v1/registry/intents/{iid}", self.tok("custodian")).json() or {},
                        lambda d: d.get("state") in ("VERIFIED", "INVALID", "REJECTED", "MANUAL_REVIEW", "AMBIGUOUS"),
                        timeout)
        return 202, d

    def wait_batch(self, eid, timeout=60):
        return self.c.wait(lambda: self.evidence(eid).json() or {},
                           lambda d: bool(d.get("batch")) and any(i["subject_type"] == "MERKLE_BATCH" and
                                                                  i["state"] == "VERIFIED"
                                                                  for i in d.get("registry_intents", [])), timeout)

    def evidence_node(self, eid) -> str | None:
        """Evidence provenance nodes are created lazily by custody or forensic scope; establish custody to create one."""
        if "custodian-2" not in self.creds["tenants"]["lab-alpha"]["principals"]:
            return None  # candidate without the MEC05 second custodian (and without custody routes)
        c1, c2 = self.tok("custodian"), self.tok("custodian-2")
        n = (self.c.call("GET", f"/api/v1/provenance/lookup?type=EVIDENCE&key={eid}", c1).json() or {}).get("node_id")
        if n:
            return n
        r = self.c.call("POST", f"/api/v1/evidence/{eid}/custody", c1,
                        {"kind": "ESTABLISH", "reason": "F05 establish custody for provenance node"},
                        headers={"Idempotency-Key": "f05-n-" + secrets.token_hex(8)})
        aid = (r.json() or {}).get("action_id")
        self.c.call("POST", f"/api/v1/custody/actions/{aid}/decision", c2,
                    {"decision": "APPROVED", "reason": "F05 evaluator approval for node"})
        self.c.call("POST", f"/api/v1/custody/actions/{aid}/record", c1, {})
        return (self.c.call("GET", f"/api/v1/provenance/lookup?type=EVIDENCE&key={eid}", c1).json() or {}).get("node_id")

    def package(self, eid) -> bytes | None:
        r = self.c.call("POST", f"/api/v1/evidence/{eid}/packages", self.tok("custodian"))
        if r.status != 201:
            return None
        pid = r.json()["package_id"]
        self.c.call("POST", f"/api/v1/packages/{pid}/approve", self.tok("orgadmin"))
        d = self.c.call("GET", f"/api/v1/packages/{pid}/download", self.tok("custodian"))
        return d.body if d.status == 200 else None

    def full_package(self, data: bytes, **kw) -> tuple[str, bytes | None]:
        r = self.submit(data, **kw)
        eid = r.json()["evidence_id"]
        self.wait_published(eid)
        self.commit(eid)
        self.wait_batch(eid)
        return eid, self.package(eid)


def _match(exp, got) -> bool:
    if isinstance(exp, dict) and set(exp) <= {"in", "not", "not_in"}:
        if "in" in exp and got not in exp["in"]:
            return False
        if "not" in exp and got == exp["not"]:
            return False
        if "not_in" in exp and got in exp["not_in"]:
            return False
        return True
    return exp == got


def score_all(ctx: Ctx) -> list[dict]:
    """Open the seal (all executions finished) and score every case."""
    ctx._sealed.open(executions_complete=True)
    out = []
    for c in ctx.cases:
        rec = {"scenario": c.scenario, "case": c.token, "category": c.category, "evidenceClass": c.evidence_class}
        if c.blocked_reason:
            rec.update(status=BLOCKED, reason=c.blocked_reason)
        elif c.not_verified_reason:
            rec.update(status=NOT_VERIFIED, reason=c.not_verified_reason, observed=c.observed)
        elif c.error:
            rec.update(status=FAIL, reason=f"execution error: {c.error}", observed=c.observed,
                       expected=ctx._sealed.get(c.token) if c.token in ctx._expect else None)
        else:
            exp = ctx._sealed.get(c.token)
            mism = {k: {"expected": v, "observed": c.observed.get(k)} for k, v in exp.items()
                    if not _match(v, c.observed.get(k))}
            rec.update(status=PASS if not mism else FAIL, expected=exp, observed=c.observed)
            if mism:
                rec["mismatches"] = mism
        out.append(rec)
    return out


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

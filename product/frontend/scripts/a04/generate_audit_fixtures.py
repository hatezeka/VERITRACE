"""Generate SYNTHETIC A04 audit segments with recorded hash-chain integrity references.

Recorded values are computed here with Python `rfc8785` + hashlib (independent of the browser code):

    entryDigest_i = SHA-256(JCS(entry_i without integrity fields))
    head_i        = SHA-256(head_(i-1) || entryDigest_i),   head_0 = 32 zero bytes

This is a PROTOTYPE audit-segment model for DASH-12 display only. The production audit record
encoding, chain scope and checkpoint signing are NOT defined (ENT-AUDIT; P11/P23 own them). After the
honest chain is recorded, deliberate defects are applied to illustrate each integrity class.

Usage (from prototypes/frontend):  <venv>/bin/python -I scripts/a04/generate_audit_fixtures.py
"""
from __future__ import annotations

import copy
import hashlib
import json
import pathlib

import rfc8785

FRONTEND = pathlib.Path(__file__).resolve().parent.parent.parent
OUT = FRONTEND / "src/data/adapters/synthetic/a04/auditFixtures.json"

ACTORS = {
    "PRN-SYN-FORENSIC-1": "ACT-FORENSIC", "PRN-SYN-INCIDENT-1": "ACT-INCIDENT", "PRN-SYN-CUSTODIAN-1": "ACT-CUSTODIAN",
    "PRN-SYN-ANALYST-1": "ACT-ANALYST", "PRN-SYN-SOCMGR-1": "ACT-SOC-MANAGER", "PRN-SYN-AUDITOR-1": "ACT-AUDITOR",
    "PRN-SYN-VERIFIER-1": "ACT-VERIFIER", "PRN-SYN-PLATFORM-1": "ACT-PLATFORM", "PRN-SYN-ALPHA-ADMIN": "ACT-ORG-ADMIN",
    "PRN-SYN-SOCMGR-B": "ACT-SOC-MANAGER", "SVC-SYN-WORKER-01": "ACT-WORKER",
}

# (principal, action, target, outcomeKind, purpose, policy, beforeRef, afterRef, detail)
SCRIPT = {
    "AUD-SEG-ALPHA-01": ("TEN-SYN-ALPHA", "continuous", [
        ("PRN-SYN-FORENSIC-1", "evidence.version.read", "EV-SYN-000310@3", "RECORDED", "incident triage", "POL-SYN-ACCESS-2", None, None, "Exact version opened in the evidence workspace."),
        ("PRN-SYN-CUSTODIAN-1", "custody.transfer.request", "EV-SYN-000310@3", "RECORDED", "external verification", "POL-SYN-CUSTODY-1", "CUS-SYN-0310-3-04", "CUS-SYN-0310-3-05", "Transfer to external verifier requested."),
        ("PRN-SYN-SOCMGR-1", "custody.transfer.approve", "EV-SYN-000310@3", "RECORDED", "external verification", "POL-SYN-CUSTODY-1", "CUS-SYN-0310-3-05", "CUS-SYN-0310-3-06", "Distinct approver recorded (SoD)."),
        ("PRN-SYN-VERIFIER-1", "verification.package.read", "PKG-SYN-0001", "RECORDED", "independent verification", "POL-SYN-DISCLOSE-1", None, None, "Package metadata read in recipient scope."),
        ("PRN-SYN-ANALYST-1", "evidence.version.read", "EV-SYN-000511@1", "DENIED", "alert enrichment", "POL-SYN-ACCESS-2", None, None, "Denied: purpose not covered by current grant. No content disclosed."),
        ("PRN-SYN-INCIDENT-1", "report.prepare", "RPT-SYN-0003@1", "RECORDED", "incident reporting", "POL-SYN-REPORT-1", None, "RPT-SYN-0003@1", "Draft report version created."),
        ("PRN-SYN-CUSTODIAN-1", "report.review", "RPT-SYN-0003@1", "RECORDED", "incident reporting", "POL-SYN-REPORT-1", "RPT-SYN-0003@1", "RPT-SYN-0003@1", "Review decision recorded: changes requested."),
        ("SVC-SYN-WORKER-01", "registry.submit", "REG-SYN-0004", "FAILED", "commitment", "POL-SYN-REGISTRY-1", None, None, "Integration unavailable; nothing was committed. Outbox entry retained."),
        ("PRN-SYN-AUDITOR-1", "audit.segment.read", "AUD-SEG-ALPHA-01", "RECORDED", "periodic audit", "POL-SYN-AUDIT-1", None, None, "Audit view read."),
        ("PRN-SYN-PLATFORM-1", "health.recovery.request", "SVC-SYN-OUTBOX", "SIMULATED", "operations drill", "POL-SYN-OPS-1", None, None, "Simulated request in the prototype; no operation executed."),
    ]),
    "AUD-SEG-ALPHA-02": ("TEN-SYN-ALPHA", "gap", [
        ("PRN-SYN-FORENSIC-1", "evidence.derive.request", "EV-SYN-000420@1", "RECORDED", "forensic analysis", "POL-SYN-ACCESS-2", None, None, "Derived artifact requested."),
        ("SVC-SYN-WORKER-01", "evidence.derive.execute", "EV-SYN-000420@1", "RECORDED", "forensic analysis", "POL-SYN-ACCESS-2", None, "EV-SYN-000420@2", "Derived version created with lineage."),
        ("PRN-SYN-FORENSIC-1", "evidence.version.read", "EV-SYN-000420@2", "RECORDED", "forensic analysis", "POL-SYN-ACCESS-2", None, None, "Derived version opened."),
        ("PRN-SYN-INCIDENT-1", "incident.link.evidence", "INC-SYN-0007", "RECORDED", "incident triage", "POL-SYN-INCIDENT-1", None, None, "Evidence linked to incident."),
        ("PRN-SYN-SOCMGR-1", "incident.state.change", "INC-SYN-0007", "ATTEMPTED", "incident triage", "POL-SYN-INCIDENT-1", "TRIAGE", "TRIAGE", "Attempted closure blocked: open evidence gap."),
        ("PRN-SYN-AUDITOR-1", "audit.export.request", "AUD-SEG-ALPHA-02", "DENIED", "periodic audit", "POL-SYN-AUDIT-1", None, None, "Denied: export requires separate approval."),
    ]),
    "AUD-SEG-ALPHA-03": ("TEN-SYN-ALPHA", "duplicate", [
        ("PRN-SYN-ALPHA-ADMIN", "membership.role.assign", "PRN-SYN-ANALYST-1", "RECORDED", "access administration", "POL-SYN-IAM-1", "ROLE-NONE", "ROLE-ANALYST", "Role assignment recorded."),
        ("PRN-SYN-ALPHA-ADMIN", "membership.role.assign", "PRN-SYN-AUDITOR-1", "RECORDED", "access administration", "POL-SYN-IAM-1", "ROLE-NONE", "ROLE-AUDITOR", "Role assignment recorded."),
        ("PRN-SYN-AUDITOR-1", "audit.segment.read", "AUD-SEG-ALPHA-03", "RECORDED", "periodic audit", "POL-SYN-AUDIT-1", None, None, "Audit view read."),
        ("PRN-SYN-ALPHA-ADMIN", "policy.version.publish", "POL-SYN-ACCESS-2", "RECORDED", "policy maintenance", "POL-SYN-IAM-1", "POL-SYN-ACCESS-1", "POL-SYN-ACCESS-2", "Policy version published."),
        ("PRN-SYN-ANALYST-1", "evidence.version.read", "EV-SYN-000901@1", "RECORDED", "phishing review", "POL-SYN-ACCESS-2", None, None, "Untrusted email content opened as text."),
    ]),
    "AUD-SEG-ALPHA-04": ("TEN-SYN-ALPHA", "conflict", [
        ("PRN-SYN-CUSTODIAN-1", "custody.seal.verify", "EV-SYN-000310@2", "RECORDED", "custody review", "POL-SYN-CUSTODY-1", None, None, "Seal check recorded."),
        ("PRN-SYN-CUSTODIAN-1", "custody.quarantine", "EV-SYN-000310@2", "RECORDED", "custody review", "POL-SYN-CUSTODY-1", "SEALED", "QUARANTINED", "Digest mismatch: version quarantined."),
        ("PRN-SYN-INCIDENT-1", "evidence.reacquire.request", "EV-SYN-000310", "RECORDED", "incident triage", "POL-SYN-ACCESS-2", None, "EV-SYN-000310@3", "Re-acquisition requested."),
        ("PRN-SYN-SOCMGR-1", "evidence.reacquire.approve", "EV-SYN-000310", "RECORDED", "incident triage", "POL-SYN-ACCESS-2", None, None, "Re-acquisition approved."),
    ]),
    "AUD-SEG-ALPHA-05": ("TEN-SYN-ALPHA", "invalid", [
        ("PRN-SYN-VERIFIER-1", "verification.run", "PKG-SYN-0002", "RECORDED", "independent verification", "POL-SYN-DISCLOSE-1", None, None, "Verification run recorded: FAILED_INVALID."),
        ("PRN-SYN-VERIFIER-1", "verification.report.export", "PKG-SYN-0002", "RECORDED", "independent verification", "POL-SYN-DISCLOSE-1", None, None, "Verification report exported (local file)."),
        ("PRN-SYN-CUSTODIAN-1", "report.release.request", "RPT-SYN-0005@2", "ATTEMPTED", "release", "POL-SYN-REPORT-1", None, None, "Release held: approval stale."),
        ("PRN-SYN-SOCMGR-1", "report.approve", "RPT-SYN-0002@2", "RECORDED", "incident reporting", "POL-SYN-REPORT-1", "REVIEWED", "RELEASED", "Report version released."),
        ("PRN-SYN-AUDITOR-1", "audit.segment.read", "AUD-SEG-ALPHA-05", "RECORDED", "periodic audit", "POL-SYN-AUDIT-1", None, None, "Audit view read."),
    ]),
    "AUD-SEG-ALPHA-06": ("TEN-SYN-ALPHA", "unavailable", []),
    "AUD-SEG-ALPHA-07": ("TEN-SYN-ALPHA", "partial", [
        ("PRN-SYN-PLATFORM-1", "service.health.observe", "SVC-SYN-VAULT", "RECORDED", "operations", "POL-SYN-OPS-1", None, None, "Health observation recorded."),
        ("PRN-SYN-CUSTODIAN-1", "backup.restore.approve", "BKP-SYN-0003", "SIMULATED", "continuity drill", "POL-SYN-OPS-1", None, None, "Simulated approval; no restore executed."),
        ("PRN-SYN-FORENSIC-1", "evidence.version.read", "EV-SYN-000310@3", "RECORDED", "forensic analysis", "POL-SYN-ACCESS-2", None, None, "Exact version opened."),
        ("PRN-SYN-PLATFORM-1", "queue.reconcile.request", "SVC-SYN-OUTBOX", "SIMULATED", "operations drill", "POL-SYN-OPS-1", None, None, "Simulated reconciliation request."),
        ("PRN-SYN-INCIDENT-1", "incident.note.add", "INC-SYN-0009", "RECORDED", "incident triage", "POL-SYN-INCIDENT-1", None, None, "Note added."),
        ("PRN-SYN-AUDITOR-1", "audit.segment.read", "AUD-SEG-ALPHA-07", "RECORDED", "periodic audit", "POL-SYN-AUDIT-1", None, None, "Audit view read."),
    ]),
    "AUD-SEG-BRAVO-01": ("TEN-SYN-BRAVO", "continuous", [
        ("PRN-SYN-SOCMGR-B", "incident.state.change", "INC-SYN-0011", "RECORDED", "incident triage", "POL-SYN-INCIDENT-1", "OPEN", "TRIAGE", "Bravo-tenant incident triaged."),
        ("PRN-SYN-SOCMGR-B", "report.prepare", "RPT-SYN-0009@1", "RECORDED", "incident reporting", "POL-SYN-REPORT-1", None, "RPT-SYN-0009@1", "Draft created."),
        ("PRN-SYN-SOCMGR-B", "evidence.version.read", "EV-SYN-000610@1", "DENIED", "incident triage", "POL-SYN-ACCESS-2", None, None, "Denied: not in scope."),
    ]),
}


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def build() -> dict:
    segments, entries, checkpoints = [], [], []
    base_minute = 0
    for seg_id, (tenant, kind, script) in SCRIPT.items():
        prev = b"\x00" * 32
        seg_entries = []
        for i, (prn, action, target, outcome, purpose, policy, before, after, detail) in enumerate(script, start=1):
            base_minute += 7
            hh, mm = divmod(base_minute, 60)
            e = {
                "auditId": f"AUD-SYN-{seg_id[-8:].replace('-', '')}-{i:03d}",
                "segment": seg_id, "sequence": i, "tenant": tenant,
                "time": f"2026-12-0{5 + (6 + hh) // 24}T{(6 + hh) % 24:02d}:{mm:02d}:00Z",
                "actorPrincipal": prn, "actorRole": ACTORS[prn], "action": action, "target": target,
                "purpose": purpose, "policy": policy, "outcomeKind": outcome,
                "correlationId": f"corr-syn-a04-{hashlib.sha256(f'{seg_id}/{i}'.encode()).hexdigest()[:12]}",
                "beforeRef": before, "afterRef": after, "detail": detail,
            }
            d = sha(rfc8785.dumps(e))
            head = sha(prev + d)
            seg_entries.append({**e, "integrity": {"entryDigest": d.hex(), "previousHead": prev.hex(), "recordedHead": head.hex(), "redacted": False}})
            prev = head
        honest_head, n = prev.hex(), len(seg_entries)
        # Apply deliberate defects AFTER recording the honest chain.
        if kind == "gap":
            seg_entries = [e for e in seg_entries if e["sequence"] != 4]
        elif kind == "duplicate":
            seg_entries.insert(3, copy.deepcopy(seg_entries[2]))
        elif kind == "conflict":
            alt = copy.deepcopy(seg_entries[1])
            alt["detail"] = "Digest mismatch: version released (conflicting record)."
            alt["afterRef"] = "RELEASED"
            alt["auditId"] = alt["auditId"] + "-B"
            # A self-consistent competing record for the same position (a fork): both digests verify.
            body = {k: v for k, v in alt.items() if k != "integrity"}
            ad = sha(rfc8785.dumps(body))
            alt["integrity"] = {"entryDigest": ad.hex(), "previousHead": alt["integrity"]["previousHead"],
                                "recordedHead": sha(bytes.fromhex(alt["integrity"]["previousHead"]) + ad).hex(), "redacted": False}
            seg_entries.insert(2, alt)
        elif kind == "invalid":
            seg_entries[2]["detail"] = "Release approved."  # content altered after its digest was recorded
            seg_entries[2]["outcomeKind"] = "RECORDED"
        elif kind == "partial":
            for e in seg_entries:
                if e["sequence"] in (2, 4):
                    for k in ("actorPrincipal", "action", "target", "purpose", "policy", "beforeRef", "afterRef", "detail", "correlationId"):
                        e[k] = None
                    e["integrity"]["redacted"] = True
        segments.append({"segmentId": seg_id, "tenant": tenant, "illustrates": kind,
                         "availability": "UNAVAILABLE" if kind == "unavailable" else "AVAILABLE",
                         "declaredLength": n if kind != "unavailable" else None,
                         "stream": f"audit/{tenant}/{seg_id[-2:]}"})
        if kind in ("continuous", "gap", "invalid") and tenant == "TEN-SYN-ALPHA":
            checkpoints.append({"segmentId": seg_id, "length": n, "head": honest_head,
                                "basis": "synthetic audit checkpoint recorded in this prototype fixture (not a signed production checkpoint)"})
        entries.extend(seg_entries)
    return {
        "generatedBy": "scripts/a04/generate_audit_fixtures.py",
        "label": "SYNTHETIC audit segments. Prototype integrity model only; not the production audit encoding.",
        "model": "entryDigest = SHA-256(JCS(entry without 'integrity')); head_i = SHA-256(head_(i-1) || entryDigest_i); head_0 = 0^32",
        "segments": segments, "entries": entries, "checkpoints": checkpoints,
    }


if __name__ == "__main__":
    data = build()
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT.relative_to(FRONTEND)}: {len(data['segments'])} segments, {len(data['entries'])} entries")

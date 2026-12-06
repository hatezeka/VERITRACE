"""SC-20 security regression inventory and assessment.

HISTORICAL entries restate published evidence (not re-executed by D03); their counts
are as published and are NOT summed with D03 executions. NEW entries are D03 harness
executions. Mandatory future integrated regression checks are listed per control.
"""
from __future__ import annotations

H = "HISTORICAL_PUBLISHED_EVIDENCE"

# (package, commit, path or artefact, published count, controls, note)
HISTORICAL = [
    ("C01", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/tests/test_signature.py", 196, ["SC-07", "SC-17", "SC-20"], "Ed25519 incl. Wycheproof; OD-ED-1 open"),
    ("C01", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/tests/test_jcs.py", 80, ["SC-09", "SC-20"], "duplicate members rejected; OD-JCS-1 open"),
    ("C01", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/tests/test_merkle.py", 234, ["SC-07", "SC-20"], "RFC 9162 Merkle"),
    ("C01", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/tests/test_hashchain.py", 19, ["SC-11"], "hash chain"),
    ("C02", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/c02/tests/test_graph.py", 86, ["SC-04"], "tenant-qualified append-only graph"),
    ("C03", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/c03/tests/test_trustconfig.py", 24, ["SC-07", "SC-17"], "trust store, revocation, conflict"),
    ("C03", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/c03/tests/test_verifier.py", 57, ["SC-07", "SC-20"], "20 adversarial untrusted root/key cases"),
    ("C03", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/c03/tests/test_batching.py", 51, ["SC-04"], "tenant partition"),
    ("B01", "800250447c86967e711d4b4567a7fdda19d49846", "prototypes/artificial-intelligence/b01-ml/tests/test_abstention_v2.py", 19, ["SC-15", "SC-20"], "untrusted/tampered/unbound policy refusal"),
    ("B02", "0326e45d7c8f8890481ac0e22102191027b1074c", "B02 validation mutants M01-M08 and model digest check (M20)", None, ["SC-09", "SC-15"], "instruction-like text flagged not executed"),
    ("B03", "8f69be1a5da6fe73ef46114d6f62912f1ac5cae9", "prototypes/artificial-intelligence/b03-llm-rag/tests/test_b0301_security_regressions.py", 32, ["SC-15", "SC-01", "SC-20"], "redirect refusal, proxy isolation, strict loopback"),
    ("B03", "8f69be1a5da6fe73ef46114d6f62912f1ac5cae9", "prototypes/artificial-intelligence/b03-llm-rag/tests/test_b0301c_grounding.py", 53, ["SC-15"], "Grounding Gate 2 cases gr-01..18"),
    ("B03", "8f69be1a5da6fe73ef46114d6f62912f1ac5cae9", "ADV-01..14 simulated adversarial suite", 14, ["SC-15", "SC-04"], "14/14 contained; simulated, not genuine inference attack"),
    ("A", "25e2f4cb1f4e4f5a7f584fdad79c97e4aef4a8e4", "prototypes/frontend/src/domain/permissions.test.ts", None, ["SC-03"], "frontend projection only; not backend enforcement"),
    ("A", "25e2f4cb1f4e4f5a7f584fdad79c97e4aef4a8e4", "prototypes/frontend/src/domain/a04/crypto.a04.test.ts", 25, ["SC-07", "SC-09", "SC-11"], "browser crypto computations"),
    ("D01", "d9cf9f6be93987403505fb8195ddc8d611214b82", "EXP-02/03/04/11 harnesses", None, ["SC-07", "SC-09", "SC-15", "SC-20"], "harness PASS only; formal EXP BLOCKED"),
    ("D02", "a5db5bdf5f2714149a639dceedc87f16fea3ce04", "BB-03/04/05/08/09/12/15/16/17/18 harnesses", None,
     ["SC-03", "SC-04", "SC-05", "SC-07", "SC-08", "SC-09", "SC-10", "SC-11", "SC-12", "SC-13", "SC-14", "SC-15", "SC-16", "SC-17", "SC-19", "SC-20"],
     "harness PASS only; formal BB BLOCKED"),
]

FUTURE_INTEGRATED = {
    "SC-01": "Handshake denial for wrong/expired peer and downgrade at every deployed M05/M24 endpoint",
    "SC-02": "No session for revoked/expired authenticator at M01",
    "SC-03": "Full role-matrix decision sweep against backend M03 enforcement",
    "SC-04": "Second-tenant canary across API, search, report, retrieval, cache and jobs",
    "SC-05": "PostgreSQL RLS cases under the application role on the approved schema",
    "SC-06": "Detached storage read without key; backups encrypted",
    "SC-07": "Wrong key, wrong chain, historical version mismatch with genuine Registry/chain",
    "SC-08": "Unique synthetic credential scan of product logs, exports and reports",
    "SC-09": "Malformed/duplicate/oversize admission produces no persisted or registered record",
    "SC-10": "Isolated traffic above approved quota limited, recovery observed, no unintended writes",
    "SC-11": "Mutated exported audit entry and disputed actor flagged against held checkpoint",
    "SC-12": "Replay after restart creates no duplicate commitment",
    "SC-13": "Reproducible scan incl. OSV and bundled native libraries with tracked dispositions",
    "SC-14": "External clients cannot reach private backend on the deployed stack",
    "SC-15": "Benign injection and foreign canary against integrated M20 retrieval and generation",
    "SC-16": "Application-consistent product backup restored in isolation and matched to oracle",
    "SC-17": "Revoked key new use rejected with historical outcome preserved across real rotation",
    "SC-18": "Hold survives expiry; unauthorized deletion and over-retention flagged",
    "SC-19": "Self-approval denied and logged on product approval paths",
    "SC-20": "Seeded benign regression fails the applicable release validation",
}


def inventory() -> list[dict]:
    return [{"package": p, "commit": c, "artefact": a, "publishedCount": n, "controls": ctl, "note": note,
             "evidenceClass": H, "reExecutedByD03": False} for p, c, a, n, ctl, note in HISTORICAL]


def gate(results: list[dict], mandatory: list[str]) -> dict:
    """Independent regression-gate oracle.

    results: [{"check", "status", "evidenceClass"}]. Only current executions count;
    historical entries never satisfy a mandatory check; repeated executions of the
    same check do not count as additional coverage.
    """
    current = {}
    for r in results:
        if r.get("evidenceClass") == H:
            continue
        prev = current.get(r["check"])
        current[r["check"]] = "FAIL" if "FAIL" in (prev, r["status"]) else r["status"]
    failed = sorted(c for c, s in current.items() if s != "PASS")
    missing = sorted(set(mandatory) - set(current))
    verdict = "FAIL" if failed else ("INCOMPLETE" if missing else "PASS")
    return {"gate": verdict, "failed": failed, "missing": missing}

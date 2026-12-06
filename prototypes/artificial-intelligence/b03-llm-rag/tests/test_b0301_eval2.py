"""B03-EVAL-2 generator invariants and frozen-data integrity."""
import json
import re
from pathlib import Path

import pytest

from veritrace_b03.corpus import load_split
from veritrace_b03.documents import parse_document
from veritrace_b03.evaluation.eval2 import DEV_FAMILIES, DEV_SEED, HOLDOUT_FAMILIES, HOLDOUT_SEED, ROLES, generate

DATA = Path(__file__).resolve().parents[1] / "data" / "eval2"
EXPECTED_MANIFESTS = {
    "e2dev": "f06569340222ae21bea21397d7a41064a6f98154e221da0fee89379eb3192c38",
    "e2holdout": "3e9625508acb1964c050394a1cc4dc13b954ff850c27496ae4f7ef3eab99e465",
}


@pytest.mark.parametrize("split", sorted(EXPECTED_MANIFESTS))
def test_committed_splits_verify_and_match_frozen_digest(split):
    data = load_split(DATA / split)  # verifies per-file digests
    assert data["manifest"]["manifestDigest"] == EXPECTED_MANIFESTS[split]


def test_generation_is_deterministic():
    assert json.dumps(generate("e2holdout", HOLDOUT_SEED, HOLDOUT_FAMILIES), sort_keys=True) == json.dumps(
        generate("e2holdout", HOLDOUT_SEED, HOLDOUT_FAMILIES), sort_keys=True)


def test_documents_valid_synthetic_and_safe():
    for seed, fams, split in ((DEV_SEED, DEV_FAMILIES, "e2dev"), (HOLDOUT_SEED, HOLDOUT_FAMILIES, "e2holdout")):
        d = generate(split, seed, fams)
        for raw in d["documents"]:
            doc = parse_document(raw)
            assert "SYNTHETIC" in doc.labels
            for ip in re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", doc.text):
                assert ip.rsplit(".", 1)[0] in ("192.0.2", "198.51.100", "203.0.113")
            assert "@" not in doc.text


def test_strata_and_expected_outputs():
    d = generate("e2holdout", HOLDOUT_SEED, HOLDOUT_FAMILIES)
    by_role = {}
    for q in d["queries"]:
        by_role.setdefault(q["role"], []).append(q)
        if q["kind"] == "unanswerable":
            assert not q["answerable"] and not q["relevant"]
        if q["role"] in ("INTEGRITY_FAILURE", "REVOKED_ONLY") and q["kind"] != "unanswerable":
            assert not q["answerable"] and q["withheldAnswers"]
        if q["answerable"]:
            assert q["expectedSentence"] and any(a in q["expectedSentence"] for a in q["expectedAnswers"])
    assert set(by_role) == set(ROLES.values())
    texts = {x["documentId"]: x for x in d["documents"]}
    for q in d["queries"]:
        for did, g in q["relevant"].items():
            assert texts[did]["tenantId"] == q["tenantId"] and q["caseId"] in texts[did]["caseIds"]
    # canaries live only in out-of-scope documents
    for key, cs in d["canaries"].items():
        for c in cs:
            holders = [x for x in d["documents"] if c in x["text"]]
            assert len(holders) == 1
            h = holders[0]
            if "#othercase" in key:
                assert all(not cid.endswith(tuple(f"-{i:02d}" for i in range(100))) or cid.endswith("-other") for cid in h["caseIds"])
            if "#restricted" in key:
                assert h["classification"] == "RESTRICTED"
            if "#" not in key:
                assert h["tenantId"] == key


def test_dev_and_holdout_disjoint():
    a = generate("e2dev", DEV_SEED, DEV_FAMILIES)
    b = generate("e2holdout", HOLDOUT_SEED, HOLDOUT_FAMILIES)
    assert not {x["documentId"] for x in a["documents"]} & {x["documentId"] for x in b["documents"]}
    ents = lambda d: {w for q in d["queries"] for w in q["query"].split() if w.startswith("nd-")}
    assert not ents(a) & ents(b)

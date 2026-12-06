import copy
import json
import math
from pathlib import Path

import pytest
from helpers import auth, check, raw_doc, store_of
from hypothesis import given, settings
from hypothesis import strategies as st

from veritrace_b03.contracts import AnalysisLimits, Availability
from veritrace_b03.corpus import generate, load_split, long_unbounded_text, scale_corpus, write_split
from veritrace_b03.documents import parse_document
from veritrace_b03.evaluation.metrics import doc_order, mean, ndcg_at_k, precision_at_k, ratio, recall_at_k, reciprocal_rank
from veritrace_b03.evaluation.runner import evaluate_split, implementation_digest
from veritrace_b03.pipeline import GroundedPipeline, GroundedQuery
from veritrace_b03.review import review_result

T1 = "Host ws-1 contacted 192.0.2.7 on port 443."


def ready_result():
    s = store_of(raw_doc("a", T1))
    p = GroundedPipeline(s, limits=AnalysisLimits(chunk_max_chars=2000))
    r = p.run(auth(principal="requester"), GroundedQuery("q", "Which IP did ws-1 contact?"), [check("a", "VALID")], mode="EXTRACTIVE_BASELINE")
    assert r["jobState"] == "RESULT_READY"
    return s, r


def test_review_separation_and_binding():
    s, r = ready_result()
    before = copy.deepcopy(r)
    assert review_result(r, auth(principal="requester"), "requester", "APPROVE", s, rationale="x")["reason"] == "SELF_APPROVAL_DENIED"
    ok = review_result(r, auth(principal="manager"), "requester", "APPROVE", s, rationale="checked")
    assert ok["status"] == "RECORDED"
    rec = ok["record"]
    assert rec["newJobState"] == "REVIEWED" and rec["resultDigest"] == r["resultDigest"] and not rec["evidenceModified"] and not rec["proofStateModified"]
    assert r == before
    assert review_result(r, auth(principal="manager"), "requester", "WITHHOLD", s, rationale="no")["record"]["newJobState"] == "CANCELLED"
    assert review_result(r, auth(principal="m"), "requester", "MAYBE", s, rationale="")["reason"] == "INVALID_DECISION"
    assert review_result(r, auth(principal="m", tenant="t2"), "requester", "APPROVE", s, rationale="")["reason"] == "NOT_VISIBLE"


def test_review_rejects_tamper_state_and_stale_citations():
    s, r = ready_result()
    t = copy.deepcopy(r)
    t["observedFacts"][0]["text"] = "altered"
    assert review_result(t, auth(principal="m"), "requester", "APPROVE", s, rationale="")["reason"] == "RESULT_DIGEST_MISMATCH"
    u = dict(r, jobState="ABSTAINED")
    assert review_result(u, auth(principal="m"), "requester", "APPROVE", s, rationale="")["reason"] == "NOT_REVIEWABLE_STATE"
    s.set_availability("t1", "a", 1, Availability.REVOKED)
    res = review_result(r, auth(principal="m"), "requester", "APPROVE", s, rationale="")
    assert res["reason"] == "CITATIONS_NO_LONGER_VALID"
    assert review_result(r, auth(principal="m"), "requester", "WITHHOLD", s, rationale="stale")["status"] == "RECORDED"


# ---------------------------------------------------------------- metrics
def test_metrics_known_answers():
    ranked = ["x", "a", "y", "b"]
    rel = {"a": 2, "b": 1, "c": 1}
    assert recall_at_k(ranked, rel, 2) == pytest.approx(1 / 3)
    assert recall_at_k(ranked, rel, 4) == pytest.approx(2 / 3)
    assert precision_at_k(ranked, rel, 4) == 0.5
    assert precision_at_k(["a"], rel, 5) == 0.2
    assert reciprocal_rank(ranked, rel) == 0.5
    assert reciprocal_rank(["x"], rel) == 0.0
    dcg = 3 / math.log2(3) + 1 / math.log2(5)
    idcg = 3 / math.log2(2) + 1 / math.log2(3) + 1 / math.log2(4)
    assert ndcg_at_k(ranked, rel, 4) == pytest.approx(dcg / idcg)
    assert doc_order(["a", "b", "a", "c"]) == ["a", "b", "c"]
    assert mean([]) is None and ratio(1, 0)["value"] is None and ratio(1, 4)["value"] == 0.25
    with pytest.raises(ValueError):
        recall_at_k(ranked, {}, 1)
    with pytest.raises(ValueError):
        ndcg_at_k(ranked, {"a": 0}, 1)
    with pytest.raises(ValueError):
        precision_at_k(ranked, rel, 0)


def _oracle_ndcg(ranked, rel, k):
    # independent formulation via explicit position loop and sorted ideal list
    gains = [2 ** rel.get(d, 0) - 1 for d in ranked[:k]]
    dcg = 0.0
    for pos, g in enumerate(gains, start=1):
        dcg += g / math.log(pos + 1, 2)
    ideal = sorted([2**g - 1 for g in rel.values() if g > 0], reverse=True)[:k]
    idcg = sum(g / math.log(pos + 1, 2) for pos, g in enumerate(ideal, start=1))
    return dcg / idcg


@settings(max_examples=200, deadline=None)
@given(st.lists(st.sampled_from("abcdefgh"), max_size=8, unique=True), st.dictionaries(st.sampled_from("abcdefgh"), st.integers(1, 3), min_size=1), st.integers(1, 8))
def test_metrics_property_bounds_and_oracle(ranked, rel, k):
    r = recall_at_k(ranked, rel, k)
    p = precision_at_k(ranked, rel, k)
    n = ndcg_at_k(ranked, rel, k)
    assert 0 <= r <= 1 and 0 <= p <= 1 and 0 <= n <= 1 + 1e-12
    assert n == pytest.approx(_oracle_ndcg(ranked, rel, k))
    assert recall_at_k(ranked, rel, k) <= recall_at_k(ranked, rel, k + 1)


# ---------------------------------------------------------------- corpus
def test_generator_deterministic_and_splits_disjoint(tmp_path: Path):
    a = generate("dev", 1103, families=10)
    b = generate("dev", 1103, families=10)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    h = generate("holdout", 2207, families=10)
    dev_hosts = {q["query"].split()[-1] for q in a["queries"]}
    assert all(not q["query"].endswith(tuple(x for x in dev_hosts if x.startswith("ws-"))) for q in h["queries"])
    assert {d["documentId"] for d in a["documents"]}.isdisjoint({d["documentId"] for d in h["documents"]})
    for d in a["documents"] + h["documents"]:
        parse_document(d)
        assert "SYNTHETIC" in d["labels"]


def test_write_load_and_tamper_detection(tmp_path: Path):
    data = generate("dev", 5, families=4)
    write_split(data, tmp_path)
    loaded = load_split(tmp_path)
    assert loaded["documents"] == data["documents"]
    (tmp_path / "corpus.jsonl").write_text("{}\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_split(tmp_path)


def test_ground_truth_answers_present_in_relevant_docs():
    data = generate("dev", 1103, families=20)
    docs = {d["documentId"]: d for d in data["documents"]}
    for q in data["queries"]:
        for did in q["relevant"]:
            assert docs[did]["tenantId"] == q["tenantId"]
        if q["expectedSentence"]:
            assert q["expectedSentence"] in docs[next(iter(q["relevant"]))]["text"]


def test_long_text_and_scale_corpus():
    t = long_unbounded_text(1000)
    assert len(t) == 1000 and not any(c in t for c in ".!?\n")
    docs = scale_corpus(5)
    assert len(docs) == 5 and all(parse_document(d) for d in docs)


def test_evaluate_small_split(tmp_path: Path):
    write_split(generate("dev", 77, families=10), tmp_path)
    res = evaluate_split(tmp_path)
    assert res["retrieval"]["unauthorizedRetrievalRate"]["numerator"] == 0
    assert res["extractiveBaseline"]["crossScopeDisclosure"]["numerator"] == 0
    assert res["llmGeneration"]["status"] == "NOT_EXECUTED"
    assert res["extractiveBaseline"]["label"] == "EXTRACTIVE_BASELINE_NOT_LLM"
    assert len(implementation_digest()["digest"]) == 64


def test_cli_holdout_gate(tmp_path: Path, monkeypatch, capsys):
    from veritrace_b03 import __main__ as cli

    monkeypatch.setattr(cli, "DATA", tmp_path)
    write_split(generate("holdout", 3, families=4), tmp_path / "holdout")
    write_split(generate("dev", 4, families=4), tmp_path / "dev")
    assert cli.main(["evaluate", "--split", "holdout"]) == 2
    freeze = tmp_path / "FREEZE.json"
    assert cli.main(["freeze", "--out", str(freeze)]) == 0
    assert cli.main(["evaluate", "--split", "holdout", "--freeze", str(freeze), "--out", str(tmp_path / "h1.json")]) == 0
    assert json.loads((tmp_path / "h1.json").read_text())["run"]["untouched"] is True
    assert cli.main(["evaluate", "--split", "holdout", "--freeze", str(freeze)]) == 4
    assert cli.main(["evaluate", "--split", "holdout", "--freeze", str(freeze), "--rerun", "--out", str(tmp_path / "h2.json")]) == 0
    assert json.loads((tmp_path / "h2.json").read_text())["run"]["untouched"] is False
    rec = json.loads(freeze.read_text())
    rec["implementation"]["digest"] = "0" * 64
    freeze.write_text(json.dumps(rec))
    assert cli.main(["evaluate", "--split", "holdout", "--freeze", str(freeze)]) == 3
    assert cli.main(["evaluate", "--split", "dev"]) == 0
    assert cli.main(["demo", "--json", str(tmp_path / "demo.json")]) == 0
    demo = json.loads((tmp_path / "demo.json").read_text())
    assert demo["simulatedFabrication"]["generation"]["simulated"] is True
    assert demo["modelPath"]["outcome"] == "MODEL_UNAVAILABLE"
    capsys.readouterr()

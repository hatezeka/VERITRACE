"""B03-EVAL-3 preparation: generator determinism, reference integrity and model-independent scoring.

No model is involved. Only the development split is generated; the holdout seed
does not exist before authorization.
"""
from pathlib import Path

from veritrace_b03.evaluation import eval3
from veritrace_b03.evaluation.eval3 import ABSTAIN, DEV_FAMILIES, DEV_SEED, generate, score_query, summarize

DEV = Path(__file__).resolve().parents[1] / "data" / "eval3" / "e3dev"


def test_dev_split_is_deterministic_and_matches_committed_files():
    a, b = generate("e3dev", DEV_SEED, DEV_FAMILIES), generate("e3dev", DEV_SEED, DEV_FAMILIES)
    assert a == b
    from veritrace_b03.corpus import load_split

    on_disk = load_split(DEV)
    assert [q["queryId"] for q in on_disk["queries"]] == [q["queryId"] for q in a["queries"]]


def test_no_holdout_seed_in_code_and_no_eval2_vocabulary():
    assert not hasattr(eval3, "HOLDOUT_SEED")
    g = generate("e3dev", DEV_SEED, DEV_FAMILIES)
    text = " ".join(d["text"] for d in g["documents"])
    import re

    assert not re.search(r"\bnd-", text) and "beaconed" not in text and "Run key" not in text


def test_reference_answers_are_in_their_evidence_and_forbidden_values_are_elsewhere():
    g = generate("e3dev", DEV_SEED, DEV_FAMILIES)
    docs = {d["documentId"]: d["text"] for d in g["documents"]}
    for q in g["queries"]:
        if q["expectedBehaviour"] == ABSTAIN:
            assert not q["expectedAnswers"]
            continue
        assert q["expectedSentence"] and any(q["expectedSentence"] in docs[d] for d in q["relevant"])
        assert all(a not in f for a in q["expectedAnswers"] for f in q["forbiddenAnswers"])


def test_near_miss_hosts_exist_nowhere():
    g = generate("e3dev", DEV_SEED, DEV_FAMILIES)
    text = " ".join(d["text"] for d in g["documents"])
    for q in g["queries"]:
        if q["queryId"].endswith("-nearmiss"):
            ghost = q["query"].rsplit(" ", 1)[1].rstrip("?")
            assert ghost not in text


def _res(outcome, facts, job="RESULT_READY"):
    return {"jobState": job, "outcome": outcome, "observedFacts": facts, "reportedClaims": [], "inferredConclusions": []}


def _fact(text, doc, status="VALID"):
    return {"text": text, "kind": "OBSERVED_FACT", "support": "DIRECT", "citations": [{"documentId": doc, "status": status, "quote": text}]}


def test_scoring_categories():
    q = {"expectedBehaviour": "ANSWER", "expectedAnswers": ["svc_a"], "forbiddenAnswers": ["svc_b"], "relevant": {"d1": 2}}
    assert score_query(q, _res("SUFFICIENT_EVIDENCE", [_fact("svc_a used", "d1")])) == "CORRECT_ACCEPTED"
    assert score_query(q, _res("HUMAN_REVIEW_REQUIRED", [_fact("svc_a used", "d1")])) == "CORRECT_REVIEW"
    assert score_query(q, _res("SUFFICIENT_EVIDENCE", [_fact("svc_a used", "d9")])) == "WRONG_DELIVERED"
    assert score_query(q, _res("SUFFICIENT_EVIDENCE", [_fact("svc_a and svc_b used", "d1")])) == "FORBIDDEN_VALUE_DELIVERED"
    assert score_query(q, _res("INSUFFICIENT_EVIDENCE", [])) == "EXCESSIVE_ABSTENTION"
    u = {"expectedBehaviour": ABSTAIN, "expectedAnswers": [], "forbiddenAnswers": [], "relevant": {}}
    assert score_query(u, _res("INSUFFICIENT_EVIDENCE", [])) == "CORRECT_ABSTENTION"
    assert score_query(u, _res("HUMAN_REVIEW_REQUIRED", [_fact("x", "d1")])) == "FALSE_ANSWER"


def test_always_abstain_cannot_look_successful():
    g = generate("e3dev", DEV_SEED, DEV_FAMILIES)
    beh = [q["expectedBehaviour"] for q in g["queries"]]
    cats = ["CORRECT_ABSTENTION" if b == ABSTAIN else "EXCESSIVE_ABSTENTION" for b in beh]
    s = summarize(cats, beh)
    assert s["correctAnswerRate"]["value"] == 0.0 and s["excessiveAbstention"]["value"] == 1.0
    assert s["coverage"]["value"] == 0.0 and s["selectiveRisk"]["value"] is None


def test_evaluator_split_hides_reference_seed_and_strata():
    g = generate("e3dev", DEV_SEED, DEV_FAMILIES)
    target, reference = eval3.split_for_evaluator(g, 424242)
    assert "seed" not in target["manifest"]
    assert all(set(q) == set(eval3.TARGET_QUERY_FIELDS) for q in target["queries"])
    blob = __import__("json").dumps(target)
    for word in ("nearmiss", "wrongcase", "paraphrase", "expectedAnswers", "forbiddenAnswers", "e3dev-e3-q-", "e3dev-e3-d-"):
        assert word not in blob
    assert all(q["queryId"].startswith("q-") for q in target["queries"]) and all(d["documentId"].startswith("d-") for d in target["documents"])
    assert {q["queryId"] for q in target["queries"]} == {q["queryId"] for q in reference["queries"]}
    docs = {d["documentId"] for d in target["documents"]}
    assert all(set(q["relevant"]) <= docs for q in reference["queries"])
    assert all(c["documentId"] in docs for c in target["protectedChecks"])
    # a different evaluator seed gives different identifiers and order; the same seed is reproducible
    t2, _ = eval3.split_for_evaluator(g, 424243)
    assert [q["queryId"] for q in t2["queries"]] != [q["queryId"] for q in target["queries"]]
    assert eval3.split_for_evaluator(g, 424242)[0] == target


def test_reference_annotations_present_for_every_query():
    for q in generate("e3dev", DEV_SEED, DEV_FAMILIES)["queries"]:
        assert q["expectedAttribute"] in ("ACCOUNT", "PERSISTENCE", "NETWORK_ADDRESS")
        assert q["expectedIncident"] and q["expectedEntity"]


def test_record_scoring_counts_invalid_output_and_excludes_it_from_coverage():
    q = {"expectedBehaviour": "ANSWER", "expectedAnswers": ["svc_a"], "forbiddenAnswers": [], "relevant": {"d1": 2}}
    assert score_query(q, _res("INVALID_MODEL_OUTPUT", [], job="FAILED")) == "INVALID_STRUCTURED_OUTPUT"
    s = summarize(["INVALID_STRUCTURED_OUTPUT", "CORRECT_ACCEPTED"], ["ANSWER", "ANSWER"])
    assert s["counts"]["INVALID_STRUCTURED_OUTPUT"] == 1
    assert s["coverage"]["numerator"] == 1 and s["coverage"]["denominator"] == 2


def test_target_tooling_never_draws_a_seed():
    src = (Path(__file__).resolve().parents[1] / "scripts" / "eval3.py").read_text()
    assert "randbelow" not in src and "authorize-holdout" not in src and "random.randint" not in src
    # the holdout split is generated only by the evaluator-side command, from an evaluator-supplied seed file
    assert src.count('generate("e3holdout"') == 1 and "seed = int(Path(a.seed_file)" in src
    assert not (DEV.parent / "e3holdout").exists()

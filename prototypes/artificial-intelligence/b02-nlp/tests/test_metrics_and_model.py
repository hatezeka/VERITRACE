import json

import pytest
from hypothesis import given, settings, strategies as st

from tests.oracles import chunk_prf, conll_chunks
from veritrace_b02.metrics import aggregate, bootstrap, expected_calibration_error, match_counts, prf
from veritrace_b02.perceptron import Perceptron, bio_to_spans, token_features

TAG = st.sampled_from(["O", "B-A", "I-A", "B-B", "I-B"])


def test_prf_hand_values():
    assert prf(3, 1, 2) == {"tp": 3, "fp": 1, "fn": 2, "precision": 0.75, "recall": 0.6, "f1": pytest.approx(2 / 3)}
    assert prf(0, 0, 0)["f1"] == 0.0


def test_exact_vs_partial_hand_example():
    gold = [(0, 10, "MAL"), (20, 25, "ORG")]
    pred = [(0, 8, "MAL"), (20, 25, "SYS")]
    ex = aggregate([match_counts(gold, pred, "exact")])
    pa = aggregate([match_counts(gold, pred, "partial")])
    assert ex["micro"]["tp"] == 0 and ex["micro"]["fp"] == 2 and ex["micro"]["fn"] == 2
    assert pa["perType"]["MAL"]["tp"] == 1 and pa["perType"]["ORG"]["fn"] == 1 and pa["perType"]["SYS"]["fp"] == 1
    assert ex["macroF1"] == 0.0 and pa["macroF1"] == pytest.approx(1 / 3)


@settings(max_examples=300, deadline=None)
@given(st.lists(st.tuples(st.lists(TAG, min_size=1, max_size=12), st.lists(TAG, min_size=12, max_size=12)), min_size=1, max_size=8))
def test_exact_metric_agrees_with_independent_conll_oracle(pairs):
    golds, preds, units = [], [], []
    for g, p in pairs:
        p = p[:len(g)]
        golds.append(g)
        preds.append(p)
        units.append(match_counts(bio_to_spans(g), bio_to_spans(p)))
    agg = aggregate(units)
    tp, fp, fn, f1 = chunk_prf(golds, preds)
    assert (agg["micro"]["tp"], agg["micro"]["fp"], agg["micro"]["fn"]) == (tp, fp, fn)
    assert agg["micro"]["f1"] == pytest.approx(f1)


@settings(max_examples=200, deadline=None)
@given(st.lists(TAG, max_size=20))
def test_bio_to_spans_matches_oracle(tags):
    assert set(bio_to_spans(tags)) == conll_chunks(tags)


def test_bootstrap_is_deterministic_and_brackets_point():
    units = [match_counts([(0, 1, "A")], [(0, 1, "A")]) for _ in range(30)] + \
            [match_counts([(0, 1, "A")], []) for _ in range(10)]
    b1, b2 = bootstrap(units, ["A"], reps=200), bootstrap(units, ["A"], reps=200)
    assert b1 == b2
    lo, hi = b1["intervals"]["microF1"]
    assert lo <= aggregate(units, ["A"])["micro"]["f1"] <= hi


def test_ece_hand_value():
    r = expected_calibration_error([0.9, 0.9, 0.1, 0.1], [True, False, False, False], bins=10)
    assert r["ece"] == pytest.approx(0.5 * 0.4 + 0.5 * 0.1)


def _toy():
    sents = [("Paper Heron used Quillbot".split(), ["B-ACT", "I-ACT", "O", "B-MAL"]),
             ("Quillbot hit Acme".split(), ["B-MAL", "O", "B-ORG"]),
             ("Acme reported Mothbot".split(), ["B-ORG", "O", "B-MAL"]),
             ("Stone Owl used Mothbot".split(), ["B-ACT", "I-ACT", "O", "B-MAL"])] * 5
    labels = ["O", "B-ACT", "I-ACT", "B-MAL", "I-MAL", "B-ORG", "I-ORG"]
    data = [([token_features(t, i) for i in range(len(t))], g) for t, g in sents]
    return labels, data


def test_perceptron_learns_and_respects_bio_constraints():
    labels, data = _toy()
    m = Perceptron(labels)
    m.train(data, epochs=5, seed=1)
    for feats, gold in data[:4]:
        pred, margins = m.viterbi(feats)
        assert pred == gold and len(margins) == len(gold)
        assert all(not (t.startswith("I-") and (i == 0 or pred[i - 1][2:] != t[2:])) for i, t in enumerate(pred))


def test_artifact_digest_verified_before_parse(tmp_path):
    labels, data = _toy()
    m = Perceptron(labels)
    m.train(data, epochs=2, seed=1)
    blob = m.to_json({"test": True})
    p = tmp_path / "m.json"
    p.write_bytes(blob)
    import hashlib
    d = hashlib.sha256(blob).hexdigest()
    m2 = Perceptron.load(p, d)
    assert m2.viterbi(data[0][0])[0] == m.viterbi(data[0][0])[0]
    with pytest.raises(ValueError, match="digest mismatch"):
        Perceptron.load(p, "0" * 64)
    p.write_bytes(blob.replace(b'"O"', b'"Q"', 1))
    with pytest.raises(ValueError, match="digest"):
        Perceptron.load(p, d)
    bad = json.loads(blob)
    bad["labels"] = ["O", "__import__('os')"]
    raw = json.dumps(bad).encode()
    p.write_bytes(raw)
    with pytest.raises(ValueError, match="label"):
        Perceptron.load(p, hashlib.sha256(raw).hexdigest())
    p.write_bytes(b"\x80\x04pickle")
    with pytest.raises(Exception):
        Perceptron.load(p, hashlib.sha256(b"\x80\x04pickle").hexdigest())


def test_viterbi_enforces_bio_even_when_weights_prefer_invalid():
    # added after mutation survivor M19: weights strongly favour an orphan I-MAL after O
    m = Perceptron(["O", "B-MAL", "I-MAL"])
    m.w["w=x"] = {"I-MAL": 10.0, "B-MAL": 1.0}
    m.w["w=y"] = {"O": 5.0}
    tags, _ = m.viterbi([["w=y"], ["w=x"]])
    # unconstrained local argmax would be ["O", "I-MAL"]; the best *valid* path scores 0+10 vs 5+1
    assert tags == ["B-MAL", "I-MAL"]
    tags, _ = m.viterbi([["w=x"]])
    assert tags == ["B-MAL"]

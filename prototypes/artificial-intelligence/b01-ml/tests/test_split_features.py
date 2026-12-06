import numpy as np
import pytest
from hypothesis import given, settings, strategies as st

from veritrace_b01.dataset import UnitDataset
from veritrace_b01.features import FeaturePipeline
from veritrace_b01.leakage import single_feature_scan, vector_overlap
from veritrace_b01.split import SplitIntegrityError, SplitResult, chronological_split, verify_split


def test_split_known_answer_purge_and_embargo():
    t0 = np.arange(20, dtype=float) * 10
    t1 = t0.copy()
    t1[5] = 125  # straddles boundary 120 (train period ends at unit 12)
    ids = np.array([f"u{i}" for i in range(20)])
    sp = chronological_split(t0, t1, ids, fractions=(0.6, 0.4), names=("train", "test"), embargo_seconds=15)
    assert sp.boundaries == (120.0,)
    assert sp.purged == 1 and 5 not in sp.indices["train"]
    assert sp.embargoed == 2  # units starting at 120 and 130
    assert sp.indices["test"].tolist() == list(range(14, 20))


def test_verify_split_detects_injected_leakage():
    t = np.arange(10, dtype=float)
    ids = np.array([str(i) for i in range(10)])
    shared = SplitResult({"train": np.array([0, 1, 2]), "test": np.array([2, 3])}, (3.0,), 0, 0, 0)
    with pytest.raises(SplitIntegrityError, match="shared"):
        verify_split(shared, t, t, ids)
    overlap = SplitResult({"train": np.array([0, 5]), "test": np.array([3, 4])}, (3.0,), 0, 0, 0)
    with pytest.raises(SplitIntegrityError, match="temporal"):
        verify_split(overlap, t, t, ids)


def test_split_rejects_bad_fractions():
    t = np.arange(10.0)
    with pytest.raises(ValueError):
        chronological_split(t, t, t.astype(str), fractions=(0.5, 0.6), names=("a", "b"))


@settings(max_examples=60, deadline=None)
@given(st.lists(st.tuples(st.integers(0, 10_000), st.integers(0, 500)), min_size=8, max_size=200), st.integers(0, 300))
def test_property_split_is_disjoint_and_ordered(spans, emb):
    t0 = np.array([a for a, _ in spans], float)
    t1 = t0 + np.array([d for _, d in spans], float)
    ids = np.array([f"id{i}" for i in range(len(spans))])
    sp = chronological_split(t0, t1, ids, embargo_seconds=emb)
    names = list(sp.indices)
    for a, b in zip(names, names[1:]):
        ia, ib = sp.indices[a], sp.indices[b]
        if ia.size and ib.size:
            assert t1[ia].max() < t0[ib].min()
    allidx = np.concatenate(list(sp.indices.values()))
    assert np.unique(allidx).size == allidx.size
    assert allidx.size + sp.purged + sp.embargoed == len(spans)


def _ds(rows, labels, name="x"):
    keys = sorted({k for r in rows for k in r})
    kix = {k: i for i, k in enumerate(keys)}
    indptr, ind, cnt = [0], [], []
    for r in rows:
        for k in sorted(r, key=kix.get):
            ind.append(kix[k])
            cnt.append(r[k])
        indptr.append(len(ind))
    n = len(rows)
    return UnitDataset(name, np.array([f"u{i}" for i in range(n)]), np.arange(n, dtype=float), np.arange(n, dtype=float) + 2,
                       np.array(indptr), np.array(ind, np.int32), np.array(cnt, np.int32), keys, np.array(labels, np.int8))


def test_pipeline_vocabulary_from_training_only():
    train = _ds([{"a": 2, "b": 1}] * 6 + [{"a": 1, "rare": 1}], [0] * 7)
    test = _ds([{"a": 1, "z": 3, "b": 2}], [1])
    fp = FeaturePipeline(min_support=2).fit(train)
    assert fp.vocabulary == ["a", "b"]  # "rare" below support, "z" never seen in training
    X = fp.transform(test)
    names = fp.feature_names
    assert X[0, names.index("cnt::a")] == 1 and X[0, names.index("oov_events")] == 3
    assert X[0, names.index("oov_distinct")] == 1 and X[0, names.index("total_events")] == 6
    assert X[0, names.index("log_duration")] == pytest.approx(np.log1p(2))
    d_before = fp.digest()
    fp.transform(test)
    assert fp.digest() == d_before  # transform never refits


def test_training_only_fit_detects_test_contamination():
    train = _ds([{"a": 1}] * 6, [0] * 6)
    test = _ds([{"z": 1}] * 6, [1] * 6)
    clean = FeaturePipeline(min_support=1).fit(train)
    both = _ds([{"a": 1}] * 6 + [{"z": 1}] * 6, [0] * 6 + [1] * 6)
    leaked = FeaturePipeline(min_support=1).fit(both)
    assert "z" not in clean.vocabulary and "z" in leaked.vocabulary
    assert clean.digest() != leaked.digest()


def test_transform_paths_agree_and_json_roundtrip():
    train = _ds([{"a": 2, "b": 1}, {"a": 1}, {"b": 4, "c": 1}] * 3, [0, 0, 1] * 3)
    fp = FeaturePipeline(min_support=1).fit(train)
    X1 = fp.transform(train)
    rows = [train.unit_counts(i) for i in range(len(train))]
    X2 = fp.transform_counts(rows, train.t_end - train.t_start)
    np.testing.assert_array_equal(X1, X2)
    fp2 = FeaturePipeline.from_json(fp.to_json())
    assert fp2.digest() == fp.digest()
    np.testing.assert_array_equal(fp2.transform(train), X1)
    with pytest.raises(ValueError):
        FeaturePipeline.from_json('{"schema": "other"}')
    with pytest.raises(RuntimeError):
        FeaturePipeline().transform(train)


def test_leakage_scan_flags_label_copy_and_identifier():
    rng = np.random.default_rng(0)
    y = rng.integers(0, 2, 500)
    X = np.c_[rng.normal(size=500), y * 5.0, np.arange(500)]
    r = single_feature_scan(X, y, ["noise", "label_copy", "row_id"])
    assert [f["feature"] for f in r["nearSeparatingFeatures"]] == ["label_copy"]
    assert r["identifierLikeFeatures"] == ["noise", "row_id"]


def test_vector_overlap():
    Xr = np.array([[1.0, 0], [0, 1]])
    Xo = np.array([[1.0, 0], [2, 2]])
    out, novel = vector_overlap(Xr, Xo, np.array([1, 0]), np.array([0, 0]))
    assert out["identicalToReference"] == 1 and out["rowsWhoseReferenceLabelsDisagree"] == 1
    assert novel.tolist() == [False, True]


def test_split_manifest_counts_and_hashes():
    t = np.arange(40, dtype=float)
    ids = np.array([f"u{i:02d}" for i in range(40)])
    y = (np.arange(40) % 4 == 0).astype(int)
    sp = chronological_split(t, t, ids)
    m = sp.manifest(ids, y, t, t)
    assert sum(s["count"] for s in m["splits"].values()) == 40
    assert m["splits"]["train"]["count"] == 24 and m["splits"]["train"]["positives"] == 6
    assert m["splits"]["test"]["tStartMin"] > m["splits"]["calibration"]["tEndMax"]
    assert len({s["unitIdSetSha256"] for s in m["splits"].values()}) == 4
    sp2 = chronological_split(t[::-1].copy(), t[::-1].copy(), ids[::-1].copy())
    m2 = sp2.manifest(ids[::-1], y[::-1], t[::-1], t[::-1])
    assert [s["unitIdSetSha256"] for s in m2["splits"].values()] == [s["unitIdSetSha256"] for s in m["splits"].values()]

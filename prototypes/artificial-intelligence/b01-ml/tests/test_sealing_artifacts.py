import json
import pickle

import numpy as np
import pytest
import skops.io as sio
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import FunctionTransformer
from sklearn.pipeline import Pipeline

from veritrace_b01.artifacts import ArtifactIntegrityError, load_verified, save_bundle
from veritrace_b01.models import build
from veritrace_b01.sealing import SealedTestSet, SealViolation
from veritrace_b01.synthetic import tabular


def test_seal_requires_matching_freeze_record_and_opens_once(tmp_path):
    X, y = tabular(50, 3, 0.2)
    s = SealedTestSet(X, y, np.zeros(50), tmp_path / "log.jsonl")
    fr = tmp_path / "freeze.json"
    with pytest.raises(SealViolation, match="no freeze"):
        s.unseal(fr)
    fr.write_text(json.dumps({"models": {}, "featurePipelineSha256": "x"}))
    with pytest.raises(SealViolation, match="lacks"):
        s.unseal(fr)
    fr.write_text(json.dumps({"models": {}, "featurePipelineSha256": "x", "testContentSha256": "0" * 64}))
    with pytest.raises(SealViolation, match="different test"):
        s.unseal(fr)
    fr.write_text(json.dumps({"models": {}, "featurePipelineSha256": "x", "testContentSha256": s.content_sha256}))
    Xo, yo, _ = s.unseal(fr)
    assert np.array_equal(Xo, X) and np.array_equal(yo, y)
    with pytest.raises(SealViolation, match="already"):
        s.unseal(fr)
    assert len((tmp_path / "log.jsonl").read_text().splitlines()) == 1


@pytest.fixture
def bundle(tmp_path):
    X, y = tabular(400, 4, 0.3)
    m = build("LOGISTIC_REGRESSION", {"C": 1.0, "class_weight": None}).fit(X, y)
    msha = save_bundle(tmp_path / "b", m, '{"fp": 1}', {"kind": "LOGISTIC_REGRESSION"}, {"modelId": "t"})
    return tmp_path / "b", msha, m, X


def test_verified_load_roundtrip(bundle):
    d, msha, m, X = bundle
    manifest, model, fp, dec = load_verified(d, msha)
    np.testing.assert_array_equal(model.predict_proba(X), m.predict_proba(X))
    assert manifest["serialization"]["format"] == "skops" and fp == '{"fp": 1}'


def test_wrong_trusted_digest_refused(bundle):
    d, msha, *_ = bundle
    with pytest.raises(ArtifactIntegrityError, match="trusted"):
        load_verified(d, "f" * 64)


def test_tampered_model_refused(bundle):
    d, msha, *_ = bundle
    p = d / "model.skops"
    p.write_bytes(p.read_bytes() + b"\x00")
    with pytest.raises(ArtifactIntegrityError, match="model.skops digest"):
        load_verified(d, msha)


def test_tampered_decision_refused(bundle):
    d, msha, *_ = bundle
    (d / "decision.json").write_text('{"threshold": 0}')
    with pytest.raises(ArtifactIntegrityError, match="decision.json"):
        load_verified(d, msha)


def test_missing_files_refused(bundle):
    d, msha, *_ = bundle
    (d / "feature_pipeline.json").unlink()
    with pytest.raises(ArtifactIntegrityError, match="missing"):
        load_verified(d, msha)
    with pytest.raises(ArtifactIntegrityError, match="manifest missing"):
        load_verified(d / "nope", msha)


def _evil(x):  # an unreviewed callable inside an artifact
    return x


def test_untrusted_types_refused_even_with_valid_digests(tmp_path):
    X, y = tabular(100, 3, 0.3)
    m = Pipeline([("f", FunctionTransformer(_evil)), ("lr", LogisticRegression())]).fit(X, y)
    with pytest.raises(ArtifactIntegrityError, match="unreviewed"):
        save_bundle(tmp_path / "e", m, "{}", {}, {})
    # a bundle assembled by someone else with consistent digests is still refused at load
    d = tmp_path / "e2"
    d.mkdir()
    sio.dump(m, d / "model.skops")
    (d / "feature_pipeline.json").write_text("{}")
    (d / "decision.json").write_text("{}")
    from veritrace_b01.artifacts import sha256_file
    import hashlib
    man = json.dumps({"files": {f: {"sha256": sha256_file(d / f)} for f in ("model.skops", "feature_pipeline.json", "decision.json")}})
    (d / "manifest.json").write_text(man)
    with pytest.raises(ArtifactIntegrityError, match="unreviewed"):
        load_verified(d, hashlib.sha256(man.encode()).hexdigest())


def test_pickle_is_not_a_supported_artifact(tmp_path, bundle):
    d, msha, m, _ = bundle
    (d / "model.skops").write_bytes(pickle.dumps(m))
    with pytest.raises(ArtifactIntegrityError):
        load_verified(d, msha)

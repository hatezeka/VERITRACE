import hashlib
import json

import pytest

from veritrace_b02.__main__ import main
from veritrace_b02.perceptron import Perceptron, token_features
from veritrace_b02.pipeline import NLPPipeline, PipelineConfig

LABELS = ["O", "B-Malware", "I-Malware", "B-Organization", "I-Organization", "B-System", "I-System"]


@pytest.fixture
def toy_model(tmp_path):
    sents = [("Kazumor infected Android phones".split(), ["B-Malware", "O", "B-System", "O"]),
             ("Telvin reported Kazumor".split(), ["B-Organization", "O", "B-Malware"]),
             ("Moraqua targets iOS users".split(), ["B-Malware", "O", "B-System", "O"])] * 6
    m = Perceptron(LABELS)
    m.train([([token_features(t, i) for i in range(len(t))], g) for t, g in sents], epochs=4, seed=3)
    m.calibration = [{"lo": -1e18, "hi": 5.0, "n": 10, "precision": 0.4}, {"lo": 5.0, "hi": 1e18, "n": 10, "precision": 0.9}]
    blob = m.to_json({"toy": True})
    p = tmp_path / "toy.json"
    p.write_bytes(blob)
    return p, hashlib.sha256(blob).hexdigest()


def test_statistical_path_calibrated_and_labelled(toy_model, synth_gazetteer):
    p, sha = toy_model
    pipe = NLPPipeline(PipelineConfig(), synth_gazetteer, Perceptron.load(p, sha), sha)
    r = pipe.process("Kazumor infected Android phones. Later Kazumor came back.", "m")
    assert r["status"] == "RESULT_READY"
    stat = [m for m in r["mentions"] if m["method"] == "STATISTICAL"]
    assert stat and all(m["confidenceSemantics"] == "HELD_OUT_EMPIRICAL_PRECISION_BIN" for m in stat)
    assert {m["type"] for m in stat} <= {"MALWARE", "SOFTWARE_SYSTEM", "ORGANIZATION"}
    assert all(m["confidence"] in (0.4, 0.9) for m in stat)
    comps = {c["id"]: c for c in r["job"]["components"]}
    assert comps["veritrace.b02.perceptron_ner"]["artifactSha256"] == sha


def test_from_paths_and_tampered_model_refused(toy_model, tmp_path):
    p, sha = toy_model
    pipe = NLPPipeline.from_paths(None, p, sha)
    assert pipe.model is not None and pipe.gazetteer is None
    with pytest.raises(ValueError):
        NLPPipeline.from_paths(None, p, "1" * 64)


def test_cli_validate_extract_and_demo(tmp_path, capsys, toy_model):
    good = tmp_path / "r.txt"
    good.write_text("Quillbot connects to 198.51.100.7.", encoding="utf-8")
    bad = tmp_path / "b.bin"
    bad.write_bytes(b"\xff\xfe")
    assert main(["validate", str(good)]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True
    assert main(["validate", str(bad)]) == 2
    assert json.loads(capsys.readouterr().out)["reason"] == "INVALID_UTF8"
    out = tmp_path / "o.json"
    code = main(["extract", str(good), "--gazetteer", str(tmp_path / "none.json"), "--model", str(tmp_path / "none"),
                 "--stix-created", "2026-12-06T00:00:00Z", "--out", str(out)])
    res = json.loads(out.read_text())
    assert code == 3 and res["status"] == "PARTIAL" and res["prototypeStixStructuralErrors"] == []
    p, sha = toy_model
    p.with_suffix(".sha256").write_text(sha + "\n")
    code = main(["demo", "--gazetteer", str(tmp_path / "none.json"), "--model", str(p), "--out", str(tmp_path / "d.json")])
    d = json.loads((tmp_path / "d.json").read_text())
    assert code == 3 and d["document"]["instructionLikeText"] and d["resultDigest"]
    assert main(["extract", str(bad), "--model", str(tmp_path / "none")]) == 2

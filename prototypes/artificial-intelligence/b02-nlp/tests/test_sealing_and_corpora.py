import json

import pytest

from tests.conftest import DATA, needs_data
from veritrace_b02 import sealing
from veritrace_b02.corpora import build_attack_relation_corpus, delink, load_cyner, split_of


def test_freeze_then_open_once(tmp_path):
    with pytest.raises(RuntimeError, match="no freeze"):
        sealing.open_sealed(tmp_path, "X")
    sealing.freeze(tmp_path, "X", {"a": 1})
    sealing.freeze(tmp_path, "X", {"a": 1})  # idempotent
    with pytest.raises(RuntimeError, match="different content"):
        sealing.freeze(tmp_path, "X", {"a": 2})
    assert sealing.open_sealed(tmp_path, "X")["payload"] == {"a": 1}
    with pytest.raises(RuntimeError, match="already opened"):
        sealing.open_sealed(tmp_path, "X")
    sealing.open_sealed(tmp_path, "X", reproduction=True)
    ev = json.loads((tmp_path / "OPENINGS_X.json").read_text())
    assert [e["kind"] for e in ev] == ["PRIMARY", "REPRODUCTION"]


def test_code_change_blocks_opening(tmp_path, monkeypatch):
    sealing.freeze(tmp_path, "Y", {})
    monkeypatch.setattr(sealing, "code_digest", lambda: "changed")
    with pytest.raises(RuntimeError, match="code changed"):
        sealing.open_sealed(tmp_path, "Y")


def test_delink_oracle():
    types = {"S0001": "MALWARE"}
    text, spans = delink("  [Grp](https://attack.mitre.org/groups/G0001) has used [Mal](https://attack.mitre.org/software/S0001)."
                         "(Citation: X 2020)(Citation: Y)", types)
    assert text == "Grp has used Mal."
    assert [(s["surface"], s["id"], s["type"], text[s["start"]:s["end"]]) for s in spans] == [
        ("Grp", "G0001", "THREAT_ACTOR", "Grp"), ("Mal", "S0001", "MALWARE", "Mal")]


def test_split_is_group_level_and_deterministic():
    assert split_of("G0007") == split_of("G0007")
    assert {split_of(f"G{i:04d}") for i in range(50)} == {"DEV", "TEST"}


@needs_data("raw/cyner/train.txt", "raw/cyner/valid.txt", "raw/cyner/test.txt")
def test_cyner_reconstruction_integrity():
    for sp in ("train", "valid", "test"):
        sents, meta = load_cyner(DATA, sp)
        assert meta["sentences"] == len(sents) > 0
        for s in sents[:300]:
            assert s.text == " ".join(s.tokens)
            for a, b, t in s.gold_spans():
                assert s.text[a:b].split(" ")[0] == s.tokens[[o[0] for o in s.offsets].index(a)]


@needs_data("raw/attack/enterprise-attack-20.1.json")
def test_attack_corpus_partition_has_no_source_leakage():
    items, meta = build_attack_relation_corpus(DATA)
    assert meta["sourceOverlap"] == 0 and meta["dev"] + meta["test"] == len(items)
    for it in items:
        for s in it["goldSpans"]:
            assert it["text"][s["start"]:s["end"]] == s["surface"]

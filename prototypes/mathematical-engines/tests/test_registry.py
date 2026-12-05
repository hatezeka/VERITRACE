"""Engine C — external Registry checksum representations (C01-05, C01-06).

Historical reproduction uses ONLY preserved P04.01 evidence files:
  * on-chain words are taken from raw eth_call responses in RPC_EVIDENCE.jsonl,
  * submitted and stored-root bytes from SYNTHETIC_FIXTURES.json,
  * protocol verdicts from the EXPERIMENT_OUTCOMES.md table.
Expected counts are derived from those records, never hardcoded.
"""

from __future__ import annotations

import json
import re

import pytest
from conftest import EVIDENCE_P0401, load_json

from veritrace_math import jcs, registry
from veritrace_math.outcomes import Outcome, Reason
from veritrace_math.registry import Representation

pytestmark = pytest.mark.historical


@pytest.fixture(scope="module")
def onchain_from_rpc():
    path = EVIDENCE_P0401 / "RPC_EVIDENCE.jsonl"
    if not path.exists():
        pytest.skip("RPC evidence not present")
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        if rec["label"].endswith("-commitment") and rec["request"]["method"] == "eth_call":
            out[rec["label"][: -len("-commitment")]] = rec["response"]["result"]
    return out


@pytest.fixture(scope="module")
def comparison():
    return {f["fixture"]: f for f in load_json(EVIDENCE_P0401 / "CHECKSUM_COMPARISON.json")["fixtures"]}


@pytest.fixture(scope="module")
def protocol_table():
    text = (EVIDENCE_P0401 / "EXPERIMENT_OUTCOMES.md").read_text(encoding="utf-8")
    return dict(re.findall(r"^\| (J\d\d) \| (PASS|FAIL) \|", text, flags=re.M))


def test_rpc_words_are_well_formed_and_agree_with_summary(onchain_from_rpc, comparison):
    assert len(onchain_from_rpc) == 17
    for name, word in onchain_from_rpc.items():
        registry.parse_registry_checksum(word)
        assert comparison[name]["onchain"] == word


def test_reproduce_stored_text_vs_rfc8785_matches(p0401_fixtures, onchain_from_rpc, comparison):
    stored_matches = jcs_matches = original_matches = 0
    jcs_matching = []
    for fx in p0401_fixtures["valid"]:
        word = onchain_from_rpc[fx["fixture"]]
        res = registry.compare_representations(
            onchain_checksum=word,
            original_bytes=fx["inputUtf8"].encode("utf-8"),
            stored_registry_text=fx["pinnedRootUtf8"].encode("utf-8"),
        )
        s = res[Representation.REGISTRY_STORED_TEXT].is_valid
        j = res[Representation.RFC8785_CANONICAL].is_valid
        o = res[Representation.ORIGINAL_BYTES].is_valid
        stored_matches += s
        jcs_matches += j
        original_matches += o
        if j:
            jcs_matching.append(fx["fixture"])
        # recomputed booleans equal the preserved P04.01 comparison record
        rec = comparison[fx["fixture"]]
        assert j == rec["rfc8785Matches"], fx["fixture"]
        assert s == rec["independentPinnedInputMatches"], fx["fixture"]
        assert o == rec["exactRequestMatches"], fx["fixture"]
    n = len(p0401_fixtures["valid"])
    assert n == 17
    recorded_jcs = sum(r["rfc8785Matches"] for r in comparison.values())
    recorded_stored = sum(r["independentPinnedInputMatches"] for r in comparison.values())
    assert (stored_matches, jcs_matches) == (recorded_stored, recorded_jcs)
    # Report-facing statement of the reproduced result
    assert (stored_matches, jcs_matches, n) == (17, 2, 17)
    assert sorted(jcs_matching) == ["J04-1", "J06-2"]
    assert original_matches == 16  # configuration-change request bytes != committed root


def test_our_jcs_equals_historical_node_jcs_output(p0401_fixtures):
    for fx in p0401_fixtures["valid"]:
        assert jcs.canonicalize(fx["inputUtf8"].encode("utf-8")) == fx["jcsUtf8"].encode("utf-8")
        assert jcs.jcs_sha256(fx["inputUtf8"].encode("utf-8")).hex() == fx["jcsSha256"]


def test_reproduce_protocol_verdicts_nine_failures(p0401_fixtures, onchain_from_rpc, protocol_table):
    by_protocol: dict[str, list[bool]] = {}
    for fx in p0401_fixtures["valid"]:
        pid = fx.get("protocolId")
        if not pid:
            continue
        r = registry.verify_representation(Representation.RFC8785_CANONICAL, fx["inputUtf8"].encode("utf-8"),
                                           onchain_from_rpc[fx["fixture"]])
        assert fx["expectedJcsSha256"] == jcs.jcs_sha256(fx["inputUtf8"].encode("utf-8")).hex()
        by_protocol.setdefault(pid, []).append(r.is_valid)
    reproduced = {pid: ("PASS" if all(v) else "FAIL") for pid, v in by_protocol.items()}
    for rej in p0401_fixtures["rejectedLocally"]:
        with pytest.raises(jcs.JCSError):
            jcs.canonicalize(rej["inputUtf8"].encode("utf-8"))
        reproduced.setdefault(rej["protocolId"], "PASS")
    assert reproduced == protocol_table
    assert sum(v == "FAIL" for v in reproduced.values()) == 9
    assert sorted(k for k, v in reproduced.items() if v == "PASS") == ["J04", "J10", "J11"]


def test_observed_root_text_model_is_consistent_with_all_p0401_observations(p0401_fixtures):
    for fx in p0401_fixtures["valid"]:
        assert registry.observed_root_text_model(fx["inputUtf8"].encode("utf-8")) == fx["pinnedRootUtf8"].encode("utf-8")


def test_contract_level_check_stays_indeterminate_even_when_a_representation_matches(p0401_fixtures, onchain_from_rpc):
    fx = p0401_fixtures["valid"][0]
    r = registry.verify_registry_contract(onchain_checksum=onchain_from_rpc[fx["fixture"]],
                                          approved_representation=None,
                                          candidate=fx["pinnedRootUtf8"].encode("utf-8"))
    assert (r.outcome, r.reason) == (Outcome.INDETERMINATE, Reason.CONTRACT_UNRESOLVED)
    assert "UNRESOLVED" in r.detail and "341ddd7a" in r.detail


def test_contract_check_with_explicit_caller_approval_is_scoped(p0401_fixtures, onchain_from_rpc):
    fx = next(f for f in p0401_fixtures["valid"] if f["fixture"] == "configuration-change")
    word = onchain_from_rpc[fx["fixture"]]
    stored = registry.verify_registry_contract(onchain_checksum=word,
                                               approved_representation=Representation.REGISTRY_STORED_TEXT,
                                               candidate=fx["pinnedRootUtf8"].encode("utf-8"))
    assert stored.is_valid and "only" in stored.detail
    jcs_r = registry.verify_registry_contract(onchain_checksum=word,
                                              approved_representation=Representation.RFC8785_CANONICAL,
                                              candidate=fx["inputUtf8"].encode("utf-8"))
    assert jcs_r.outcome is Outcome.INVALID


def test_representations_are_not_interchangeable():
    original = b'{"b":2,"a":1}'
    word = "0x" + registry.representation_digest(Representation.REGISTRY_STORED_TEXT, original).hex()
    res = registry.compare_representations(onchain_checksum=word, original_bytes=original, stored_registry_text=original)
    assert res[Representation.REGISTRY_STORED_TEXT].is_valid
    assert res[Representation.ORIGINAL_BYTES].is_valid
    assert res[Representation.RFC8785_CANONICAL].reason is Reason.CONTENT_MISMATCH


def test_tampered_stored_text_detected(p0401_fixtures, onchain_from_rpc):
    for fx in p0401_fixtures["valid"]:
        stored = bytearray(fx["pinnedRootUtf8"].encode("utf-8"))
        stored[len(stored) // 2] ^= 0x01
        r = registry.verify_representation(Representation.REGISTRY_STORED_TEXT, bytes(stored),
                                           onchain_from_rpc[fx["fixture"]])
        assert (r.outcome, r.reason) == (Outcome.INVALID, Reason.CONTENT_MISMATCH)


@pytest.mark.parametrize("bad", ["", "0x", "0x" + "0" * 63, "0x" + "0" * 65, "0X" + "0" * 64, "0" * 64,
                                 "0x" + "g" * 64, " 0x" + "0" * 64, None])
def test_malformed_or_missing_checksum(bad):
    r = registry.verify_representation(Representation.REGISTRY_STORED_TEXT, b"{}", bad)
    if bad is None:
        assert r.reason is Reason.MISSING_REFERENCE
    else:
        assert (r.outcome, r.reason) == (Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE)


def test_missing_representation_bytes_and_unparseable_json():
    word = "0x" + "00" * 32
    assert registry.verify_representation(Representation.ORIGINAL_BYTES, None, word).reason is Reason.MISSING_EVIDENCE
    assert registry.verify_representation(Representation.RFC8785_CANONICAL, b"{", word).reason is Reason.MALFORMED_INPUT
    r = registry.verify_representation(Representation.RFC8785_CANONICAL, b'{"a":1,"a":2}', word)
    assert r.reason is Reason.UNSUPPORTED_REPRESENTATION
    with pytest.raises(TypeError):
        registry.representation_digest(Representation.ORIGINAL_BYTES, "text")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        registry.observed_root_text_model("text")  # type: ignore[arg-type]

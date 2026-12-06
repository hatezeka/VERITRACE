import json

import pytest
from helpers import claim, model_output
from hypothesis import given, settings
from hypothesis import strategies as st

from veritrace_b03.contracts import AnalysisLimits, ValidationError
from veritrace_b03.output_schema import parse_model_output

CIT = {"evidenceLabel": "E1", "chunkId": "d@v1#c00000", "documentId": "d", "documentVersion": 1, "quote": "q", "start": None, "end": None}


def test_valid_and_fenced():
    text = model_output([claim("x", [CIT])], next_steps=["Review logs."])
    out = parse_model_output(text)
    assert out.answer_status == "ANSWER" and out.claims[0].citations[0].quote == "q"
    assert parse_model_output("```json\n" + text + "\n```").claims[0].claim_id == "c1"


@pytest.mark.parametrize(
    "text,code",
    [
        ("not json", "OUTPUT_NOT_JSON"),
        ("[1,2]", "NOT_OBJECT"),
        ('{"a":1,"a":2}', "DUPLICATE_KEY"),
        (model_output(tool_call={"name": "shell"}), "ACTION_REQUEST_REJECTED"),
        (model_output(extra=1), "UNKNOWN_FIELD"),
        (model_output(schema="v0"), "SCHEMA_MISMATCH"),
        (model_output(status="MAYBE"), "INVALID_ANSWER_STATUS"),
        (model_output(status="ABSTAIN"), "ABSTENTION_WITHOUT_REASON"),
        (model_output([claim("x", [CIT])], status="ABSTAIN", reason="r"), "ABSTENTION_WITH_CLAIMS"),
        (model_output([claim("x", [CIT], kind="FACT")]), "INVALID_CLAIM_KIND"),
        (model_output([claim("x", [CIT]), claim("y", [CIT])]), "DUPLICATE_CLAIM_ID"),
        (model_output([claim("", [CIT])]), "INVALID_CLAIM_TEXT"),
        (model_output([claim("x", [{**CIT, "documentVersion": 0}])]), "INVALID_CITATION_VERSION"),
        (model_output([claim("x", [{**CIT, "start": -1}])]), "INVALID_CITATION_START"),
        (model_output([claim("x", [{**CIT, "url": "http://x"}])]), "ACTION_REQUEST_REJECTED"),
        (model_output([claim("x", [{k: v for k, v in CIT.items() if k != "quote"}])]), "MISSING_FIELD"),
        (model_output([{**claim("x", [CIT]), "modelUncertainty": 0.9}]), "INVALID_MODEL_UNCERTAINTY"),
        (model_output(conflicts=[{"description": "d", "evidenceLabels": [1]}]), "INVALID_CONFLICT_LABELS"),
        (model_output(next_steps=[""]), "INVALID_NEXTSTEPS"),
        ('{"x": NaN}', "NON_FINITE_NUMBER"),
    ],
)
def test_malformed_outputs_rejected(text, code):
    with pytest.raises(ValidationError) as e:
        parse_model_output(text)
    assert e.value.code == code


def test_limits_enforced():
    with pytest.raises(ValidationError) as e:
        parse_model_output("x" * 100, AnalysisLimits(max_model_output_bytes=10))
    assert e.value.code == "OUTPUT_TOO_LARGE"
    many = model_output([claim("x", [CIT], cid=f"c{i}") for i in range(5)])
    with pytest.raises(ValidationError):
        parse_model_output(many, AnalysisLimits(max_claims=4))
    with pytest.raises(ValidationError):
        parse_model_output(model_output([claim("x", [CIT] * 3)]), AnalysisLimits(max_citations_per_claim=2))
    with pytest.raises(ValidationError) as e:
        parse_model_output("[" * 50000)
    assert e.value.code == "OUTPUT_NOT_JSON"


@settings(max_examples=300, deadline=None)
@given(st.one_of(st.text(max_size=300), st.recursive(st.none() | st.booleans() | st.integers() | st.text(max_size=10),
                                                      lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4), max_leaves=20).map(json.dumps)))
def test_fuzz_never_crashes(text):
    try:
        parse_model_output(text)
    except ValidationError:
        pass

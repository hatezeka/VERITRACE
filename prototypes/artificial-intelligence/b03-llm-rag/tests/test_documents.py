import hashlib

import pytest
from helpers import auth, raw_doc, store_of

from veritrace_b03.contracts import AuthorizationContext, Availability, IntegrityOutcome, ValidationError
from veritrace_b03.documents import EvidenceStore, is_authorized, parse_document


def test_valid_document_preserves_original_text_and_digest():
    text = "Line one.\n\nLíne twö with ünicode ✓."
    d = parse_document(raw_doc(text=text))
    assert d.text == text
    assert d.content_sha256 == hashlib.sha256(text.encode("utf-8")).hexdigest()
    assert d.integrity is IntegrityOutcome.VALID
    assert d.byte_length == len(text.encode("utf-8"))


def test_declared_digest_mismatch_is_invalid_and_missing_is_missing():
    assert parse_document(raw_doc(declare="0" * 64)).integrity is IntegrityOutcome.INVALID
    assert parse_document(raw_doc(declare=False)).integrity is IntegrityOutcome.MISSING


@pytest.mark.parametrize(
    "mutate,code",
    [
        (lambda r: r.update(extra=1), "UNKNOWN_FIELD"),
        (lambda r: r.update(schema="x"), "SCHEMA_MISMATCH"),
        (lambda r: r.update(documentId="../etc"), "INVALID_IDENTIFIER"),
        (lambda r: r.update(tenantId=""), "INVALID_IDENTIFIER"),
        (lambda r: r.update(caseIds=[]), "INVALID_CASE_IDS"),
        (lambda r: r.update(version=0), "INVALID_VERSION"),
        (lambda r: r.update(version=True), "INVALID_VERSION"),
        (lambda r: r.update(classification="SECRET"), "INVALID_CLASSIFICATION"),
        (lambda r: r["source"].update(sourceType="X"), "INVALID_SOURCE_TYPE"),
        (lambda r: r["source"].pop("provenance"), "INVALID_SOURCE"),
        (lambda r: r.update(text="   "), "TEXT_EMPTY"),
        (lambda r: r.update(text=5), "TEXT_NOT_STRING"),
        (lambda r: r.update(text="bad \ud800 surrogate"), "TEXT_NOT_UTF8"),
        (lambda r: r.update(text="nul \x00 char"), "TEXT_CONTROL_CHARACTER"),
        (lambda r: r.update(declaredSha256="XYZ"), "INVALID_DECLARED_DIGEST"),
        (lambda r: r.update(observedAt="2026-01-01 00:00"), "INVALID_TIMESTAMP"),
        (lambda r: r.update(availability="GONE"), "INVALID_AVAILABILITY"),
        (lambda r: r.update(evidenceRefs="x"), "INVALID_EVIDENCE_REFS"),
        (lambda r: r.update(labels=[1]), "INVALID_LABELS"),
        (lambda r: r.update(assertions=[{"subject": "s", "attribute": "a", "value": "Host", "start": 0, "end": 3}]), "ASSERTION_SPAN_MISMATCH"),
        (lambda r: r.update(assertions=[{"subject": "s", "attribute": "a", "value": "x", "start": 0, "end": 9999}]), "ASSERTION_SPAN_OUT_OF_RANGE"),
        (lambda r: r.update(assertions=[{"subject": "s"}]), "INVALID_ASSERTION"),
    ],
)
def test_malformed_documents_rejected(mutate, code):
    r = raw_doc()
    mutate(r)
    with pytest.raises(ValidationError) as e:
        parse_document(r)
    assert e.value.code == code


def test_oversize_rejected():
    with pytest.raises(ValidationError) as e:
        parse_document(raw_doc(text="a" * 101), max_bytes=100)
    assert e.value.code == "TEXT_TOO_LARGE"


def test_not_object_rejected():
    with pytest.raises(ValidationError):
        parse_document(["x"])  # type: ignore[arg-type]


def test_authorization_predicate_tenant_case_class_grant():
    d = parse_document(raw_doc(classification="RESTRICTED"))
    assert is_authorized(d, auth())
    assert not is_authorized(d, auth(tenant="t2"))
    assert not is_authorized(d, auth(case="c2"))
    assert not is_authorized(d, auth(allowed_classifications=frozenset({"INTERNAL"})))
    assert not is_authorized(d, auth(granted_document_ids=frozenset({"other"})))
    assert is_authorized(d, auth(granted_document_ids=frozenset({"d1"})))


def test_invalid_authorization_context():
    with pytest.raises(ValidationError):
        AuthorizationContext("", "p", "x", "c")
    with pytest.raises(ValidationError):
        AuthorizationContext("t", "p", "x", "c" * 200)


def test_scope_key_distinguishes_scopes():
    keys = {auth().scope_key(), auth(tenant="t2").scope_key(), auth(case="c2").scope_key(), auth(principal="p2").scope_key(),
            auth(granted_document_ids=frozenset({"d1"})).scope_key(), auth(grant_version="g2").scope_key()}
    assert len(keys) == 6


def test_store_unauthorized_lookup_indistinguishable_from_missing():
    s = store_of(raw_doc(tenant="t1"))
    assert s.get(auth(tenant="t2"), "d1", 1) is None
    assert s.get(auth(), "nope", 1) is None
    assert s.get(auth(), "d1", 1) is not None
    assert s.latest(auth(tenant="t2"), "d1") is None


def test_duplicate_idempotent_and_conflict_preserved():
    s = EvidenceStore()
    d = parse_document(raw_doc())
    assert s.register(d).status == "REGISTERED"
    g = s.generation
    assert s.register(d).status == "DUPLICATE"
    assert s.generation == g
    d2 = parse_document(raw_doc(text="Different content for the same version."))
    assert s.register(d2).status == "CONFLICT"
    cur = s.get(auth(), "d1", 1)
    assert cur.availability is Availability.CONFLICTING
    versions = s.conflicting_versions(auth(), "d1", 1)
    assert {v.content_sha256 for v in versions} == {d.content_sha256, d2.content_sha256}
    assert s.conflicting_versions(auth(tenant="t2"), "d1", 1) == []


def test_versions_latest_and_availability():
    s = store_of(raw_doc(version=1), raw_doc(version=2, text="Version two text."))
    assert s.latest(auth(), "d1").version == 2
    assert s.set_availability("t1", "d1", 2, Availability.REVOKED)
    assert s.get(auth(), "d1", 2).availability is Availability.REVOKED
    assert not s.set_availability("t1", "zz", 1, Availability.REVOKED)
    assert s.is_current_version(s.get(auth(), "d1", 2))
    assert not s.is_current_version(s.get(auth(), "d1", 1))
    assert [d.version for d in s.tenant_documents("t1")] == [1, 2]
    assert s.tenants() == ["t1"]

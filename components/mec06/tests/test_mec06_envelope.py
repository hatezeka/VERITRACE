"""Authenticated bounded submission envelopes: malformed, tampered, non-canonical and out-of-bound input."""
from __future__ import annotations

import hashlib
import json
import uuid

import pytest

from vt_mec06 import envelope as E
from vt_mec06.policy import LAB_BOUNDS

T, C = str(uuid.uuid4()), str(uuid.uuid4())


def _env(**over):
    base = dict(kind="DATA", tenant_id=T, collector_id=C, enrollment_version=1, source_id="src.a", stream_id="st.a",
                profile_version=1, epoch_no=1, sequence=7, acquisition_id="acq.0000000001",
                payload={"sha256": hashlib.sha256(b"x").hexdigest(), "size": 1, "media_type": "text/plain"},
                clocks={"acquired_at_claimed": "2026-12-08T10:00:00+00:00", "emitted_at_claimed": None})
    base.update(over)
    return base


def test_round_trip_and_binding():
    k = E.LabCollectorKey()
    can, sig = E.sign(E.build(**_env()), k)
    sub = E.parse_and_verify(can, sig, k.public_key)
    assert (sub.sequence, sub.payload_size, sub.payload_sha256) == (7, 1, hashlib.sha256(b"x").digest())
    assert sub.envelope_sha256 == hashlib.sha256(can).digest()


def test_signature_over_exact_bytes_and_key():
    k, other = E.LabCollectorKey(), E.LabCollectorKey()
    can, sig = E.sign(E.build(**_env()), k)
    with pytest.raises(E.EnvelopeError, match="SIGNATURE_INVALID"):
        E.parse_and_verify(can, sig, other.public_key)
    tampered = can.replace(b'"sequence":7', b'"sequence":8')
    with pytest.raises(E.EnvelopeError, match="SIGNATURE_INVALID"):
        E.parse_and_verify(tampered, sig, k.public_key)
    with pytest.raises(E.EnvelopeError, match="SIGNATURE_INVALID"):
        E.parse_and_verify(can, sig[:63], k.public_key)


def test_domain_separation_from_other_signatures():
    k = E.LabCollectorKey()
    can = E.sign(E.build(**_env()), k)[0]
    with pytest.raises(ValueError):
        k.sign_domain(E.DOMAIN, can)            # cannot produce a submission signature through another domain
    with pytest.raises(E.EnvelopeError, match="SIGNATURE_INVALID"):
        E.parse_and_verify(can, k.sign_domain(b"VERITRACE/COLLECTION-MANIFEST/v1\x00", can), k.public_key)


def _signed_raw(raw: bytes, k):
    return raw, k.sign(raw)


@pytest.mark.parametrize("raw, reason", [
    (b'{"kind":"DATA","kind":"HEARTBEAT"}', "ENVELOPE_MALFORMED"),          # duplicate member
    (b'{"sequence":NaN}', "ENVELOPE_MALFORMED"),
    (b'\xef\xbb\xbf{}', "ENVELOPE_MALFORMED"),                                # BOM
    (b'{"a":"\xff"}', "ENVELOPE_MALFORMED"),                                  # invalid UTF-8
    (b'{"sequence":9007199254740993}', "ENVELOPE_MALFORMED"),                 # silent-rounding integer
    (b'{"sequence":9007199254740992}', "FIELD_MISSING"),                    # parses as exact double; schema refuses
    (b'[]', "FIELD_TYPE:envelope"),
])
def test_strict_parser_rejections(raw, reason):
    k = E.LabCollectorKey()
    with pytest.raises(E.EnvelopeError, match=reason):
        E.parse_and_verify(*_signed_raw(raw, k), k.public_key)


def test_non_canonical_rendering_refused_even_if_signed():
    k = E.LabCollectorKey()
    obj = E.build(**_env())
    pretty = json.dumps(obj, indent=1).encode()
    with pytest.raises(E.EnvelopeError, match="ENVELOPE_NOT_CANONICAL"):
        E.parse_and_verify(*_signed_raw(pretty, k), k.public_key)


@pytest.mark.parametrize("over, reason", [
    ({"extra": 1}, "FIELD_UNKNOWN"),
    ({"schema": "other/v9"}, "SCHEMA_UNSUPPORTED"),
    ({"kind": "EXEC"}, "FIELD_FORMAT:kind"),
    ({"tenant_id": "not-a-uuid"}, "FIELD_FORMAT:tenant_id"),
    ({"tenant_id": T.upper()}, "FIELD_FORMAT:tenant_id"),
    ({"source_id": "../etc"}, "FIELD_FORMAT:source_id"),
    ({"stream_id": "x" * 65}, "FIELD_FORMAT:stream_id"),
    ({"acquisition_id": "short"}, "FIELD_FORMAT:acquisition_id"),
    ({"sequence": -1}, "FIELD_RANGE:sequence"),
    ({"sequence": 1.5}, "FIELD_TYPE:sequence"),
    ({"sequence": True}, "FIELD_TYPE:sequence"),
    ({"epoch_no": 0}, "FIELD_RANGE:epoch_no"),
    ({"payload": None}, "FIELD_TYPE:payload"),
    ({"payload": {"sha256": "AB" * 32, "size": 1, "media_type": "text/plain"}}, "FIELD_FORMAT:payload.sha256"),
    ({"payload": {"sha256": "ab" * 32, "size": LAB_BOUNDS["payload_max_bytes"] + 1, "media_type": "text/plain"}},
     "FIELD_RANGE:payload.size"),
    ({"payload": {"sha256": "ab" * 32, "size": 1, "media_type": "text/plain", "x": 1}}, "FIELD_UNKNOWN:payload"),
    ({"clocks": {"acquired_at_claimed": "2026-12-08T10:00:00", "emitted_at_claimed": None}},
     "FIELD_FORMAT:clocks.acquired_at_claimed"),
    ({"clocks": {"acquired_at_claimed": None}}, "FIELD_MISSING:clocks"),
])
def test_closed_schema(over, reason):
    k = E.LabCollectorKey()
    env = _env(**over)
    env.setdefault("schema", E.SCHEMA)
    from veritrace_math import jcs
    raw = jcs.canonicalize_value(env)
    with pytest.raises(E.EnvelopeError, match=reason):
        E.parse_and_verify(raw, k.sign(raw), k.public_key)


def test_heartbeat_and_restart_shapes():
    k = E.LabCollectorKey()
    with pytest.raises(E.EnvelopeError, match="PAYLOAD_NOT_PERMITTED"):
        E.build(**_env(kind="HEARTBEAT"))
    hb = E.build(**_env(kind="HEARTBEAT", payload=None, sequence=None))
    assert E.parse_and_verify(*E.sign(hb, k), k.public_key).kind == "HEARTBEAT"
    r = {"prior_epoch_no": 1, "prior_last_sequence": 10, "new_epoch_no": 2, "reason": "COLLECTOR_RESTART",
         "observed_at_claimed": None}
    with pytest.raises(E.EnvelopeError, match="FIELD_UNKNOWN"):
        E.build(**_env(kind="DATA", restart=r))
    with pytest.raises(E.EnvelopeError, match="SEQUENCE_NOT_PERMITTED"):
        E.build(**_env(kind="RESTART", payload=None, restart=r))
    with pytest.raises(E.EnvelopeError, match="EPOCH_NOT_INCREASING"):
        E.build(**_env(kind="RESTART", payload=None, sequence=None, restart=dict(r, new_epoch_no=1)))
    with pytest.raises(E.EnvelopeError, match="FIELD_FORMAT:restart.reason"):
        E.build(**_env(kind="RESTART", payload=None, sequence=None, restart=dict(r, reason="WHATEVER")))
    ok = E.build(**_env(kind="RESTART", payload=None, sequence=None, restart=r))
    assert E.parse_and_verify(*E.sign(ok, k), k.public_key).restart["new_epoch_no"] == 2


def test_size_bounds_before_parsing():
    k = E.LabCollectorKey()
    big = b'{"x":"' + b"a" * LAB_BOUNDS["envelope_max_bytes"] + b'"}'
    with pytest.raises(E.EnvelopeError, match="ENVELOPE_TOO_LARGE"):
        E.parse_and_verify(big, k.sign(big), k.public_key)
    with pytest.raises(E.EnvelopeError, match="ENVELOPE_TOO_LARGE"):
        E.peek_identity(big)
    with pytest.raises(E.EnvelopeError):
        E.unb64u("A" * 100000, max_len=64)
    with pytest.raises(E.EnvelopeError, match="ENCODING"):
        E.unb64u("abc+/=", max_len=64)


def test_sequence_beyond_exact_integer_range_rejected_in_full_envelope():
    k = E.LabCollectorKey()
    env = E.build(**_env())
    from veritrace_math import jcs
    raw = jcs.canonicalize_value(env).replace(b'"sequence":7', b'"sequence":9007199254740992')
    with pytest.raises(E.EnvelopeError, match="FIELD_RANGE:sequence"):
        E.parse_and_verify(raw, k.sign(raw), k.public_key)

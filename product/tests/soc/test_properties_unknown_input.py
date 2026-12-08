"""Seeded property tests and unknown-input (fuzz) tests. Hypothesis is unavailable offline, so generators use
``random.Random`` with fixed seeds; every failure is reproducible from the seed in its parameter id."""

from __future__ import annotations

import datetime as dt
import itertools
import json
import random
import string

import pytest
from soc_fixtures import T0, TA, profile, raw

from veritrace_soc.bcbcti import TAXII_MEDIA, BcbctiProfile, HttpObservation, classify_status, read_manifest
from veritrace_soc.common import ValidationFailed, strict_json
from veritrace_soc.events import FIELD_TYPES, normalize
from veritrace_soc.model import EvidenceRef
from veritrace_soc.rules import evaluate_predicate, validate_definition
from veritrace_soc.stix import admit_envelope, admit_object, pattern_observables
from veritrace_soc.store import page

SEEDS = range(8)
FIELDS = ["user.name", "event.type", "host.name", "destination.port"]
DOM = {"user.name": ["alice", "bob"], "event.type": ["login", "logout"], "host.name": ["h1", "h2"],
       "destination.port": [22, 443]}


def rand_pred(rng, depth=0, presence=False):
    r = rng.random()
    if depth < 3 and r < 0.35:
        k = rng.choice(["all", "any"])
        return {k: [rand_pred(rng, depth + 1, presence) for _ in range(rng.randint(1, 3))]}
    if depth < 3 and r < 0.45:
        return {"not": rand_pred(rng, depth + 1, presence)}
    f = rng.choice(FIELDS)
    op = rng.choice(["eq", "ne", "in"] + (["exists"] if presence else [])
                    + (["gt", "lte"] if f == "destination.port" else ["prefix"]))
    if op == "exists":
        return {"field": f, "op": op}
    if op == "in":
        return {"field": f, "op": op, "value": rng.sample(DOM[f], rng.randint(1, 2))}
    if op == "prefix":
        return {"field": f, "op": op, "value": rng.choice(DOM[f])[:1]}
    return {"field": f, "op": op, "value": rng.choice(DOM[f])}


@pytest.mark.parametrize("seed", SEEDS)
def test_three_valued_logic_is_sound(seed):
    """A definite TRUE/FALSE under missing fields holds for every completion of those fields (Kleene soundness)."""
    rng = random.Random(1000 + seed)
    for _ in range(300):
        p = rand_pred(rng)
        fields = {f: (rng.choice(DOM[f]) if rng.random() < 0.6 else None) for f in FIELDS}
        v = evaluate_predicate(p, fields, set())
        if v is None:
            continue
        missing = [f for f in FIELDS if fields[f] is None]
        for combo in itertools.product(*[DOM[f] + [None] for f in missing]):
            full = dict(fields)
            full.update(dict(zip(missing, combo)))
            w = evaluate_predicate(p, full, set())
            if all(c is not None for c in combo):
                assert w == v, (p, fields, full)


def test_exists_is_a_presence_fact_not_a_value_guess():
    """``exists`` asks whether the record carried the field: definite for the record as observed."""
    assert evaluate_predicate({"field": "user.name", "op": "exists"}, {"user.name": None}, set()) is False
    assert evaluate_predicate({"not": {"field": "user.name", "op": "exists"}}, {}, set()) is True
    m: set = set()
    assert evaluate_predicate({"field": "user.name", "op": "eq", "value": "a"}, {}, m) is None and m == {"user.name"}


@pytest.mark.parametrize("seed", SEEDS)
def test_stix_digest_is_order_invariant_and_content_sensitive(seed):
    rng = random.Random(2000 + seed)
    base = {"type": "indicator", "spec_version": "2.1", "id": "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
            "created": "2026-11-30T00:00:00.000Z", "modified": "2026-11-30T00:00:00.000Z",
            "pattern": "[ipv4-addr:value = '192.0.2.7']", "pattern_type": "stix",
            "valid_from": "2026-11-30T00:00:00.000Z"}
    d0 = admit_object(base).digest
    for _ in range(100):
        items = list(base.items())
        rng.shuffle(items)
        assert admit_object(dict(items)).digest == d0
        k = rng.choice(["x_veritrace_a", "x_veritrace_b"])
        assert admit_object({**base, k: rng.randint(0, 10 ** 6)}).digest != d0


@pytest.mark.parametrize("seed", SEEDS)
def test_pagination_is_exhaustive_and_disjoint(seed):
    rng = random.Random(3000 + seed)
    rows = [{"k": f"{i:05d}", "s": rng.randint(0, 20)} for i in range(rng.randint(0, 120))]
    limit = rng.randint(1, 30)
    seen, cur = [], None
    while True:
        chunk, cur = page(rows, sort_key=lambda r: (r["s"], r["k"]), limit=limit, cursor=cur,
                          cursor_key=lambda r: r["k"])
        seen += chunk
        if cur is None:
            break
    assert [r["k"] for r in seen] == [r["k"] for r in sorted(rows, key=lambda r: (r["s"], r["k"]))]


@pytest.mark.parametrize("seed", SEEDS)
def test_alert_dedup_is_permutation_invariant(seed, clock):
    from soc_fixtures import RULE_FAIL, activate_rule, actors, payload
    from veritrace_soc.service import SocCti
    rng = random.Random(4000 + seed)
    obs = [(f"o{i}", rng.choice(["alice", "bob", "carol"]), rng.randint(0, 3 * 3600)) for i in range(40)]
    counts = []
    for perm in range(3):
        rng.shuffle(obs)
        p = SocCti(clock=clock)
        a = actors(TA)
        p.events.register_profile(a["mgr"], profile(stream=False), correlation_id="c")
        activate_rule(p, a, RULE_FAIL)
        for oid, user, s in obs:
            t = T0 + dt.timedelta(seconds=s)
            p.events.ingest(a["wk"], raw(TA, oid, t, payload(t, None, user=user)), correlation_id="c")
        alerts = p.repo.scan(TA, "alert")
        counts.append(sorted((x["rule"]["rule_id"], x["occurrences"]) for x in alerts))
        expect = len({(u, (int((T0 + dt.timedelta(seconds=s)).timestamp()) // 3600)) for _, u, s in obs})
        assert len(alerts) == expect and sum(x["occurrences"] for x in alerts) == len(obs)
    assert counts[0] == counts[1] == counts[2]


@pytest.mark.parametrize("seed", SEEDS)
def test_normalization_never_invents_values(seed):
    rng = random.Random(5000 + seed)
    p = profile()
    for _ in range(200):
        body = {}
        for norm, path in p.field_map.items():
            if rng.random() < 0.5:
                body[path] = rng.choice([None, 7, "x", "192.0.2.1", "AUTHENTICATION", "failure", "INVALID", [1], {}])
        body["ts"] = rng.choice(["2026-12-01T10:00:00Z", "bad", None, 5])
        n = normalize(p, raw(TA, "o", T0, json.dumps(body).encode()))
        for norm, path in p.field_map.items():
            if path not in body or body[path] is None:
                assert n["fields"][norm] is None
            if n["fields"][norm] is not None:
                assert str(body[path]).lower() == str(n["fields"][norm]).lower() or FIELD_TYPES[norm] == "ip"


@pytest.mark.parametrize("seed", SEEDS)
def test_status_aggregate_consistent_with_items(seed):
    rng = random.Random(6000 + seed)
    for _ in range(200):
        n = rng.randint(1, 5)
        items = [(f"indicator--{i}", "v") for i in range(n)]
        buckets = {"successes": [], "failures": [], "pendings": []}
        for it in items:
            b = rng.choice(list(buckets))
            e = {"id": it[0], "version": it[1]}
            if b == "failures":
                e["message"] = rng.choice(["duplicate object", "bad"])
            buckets[b].append(e)
        complete = not buckets["pendings"]
        doc = {"id": "s", "status": "complete" if complete else "pending", "total_count": n,
               "success_count": len(buckets["successes"]), "failure_count": len(buckets["failures"]),
               "pending_count": len(buckets["pendings"]), **{k: v for k, v in buckets.items() if v}}
        c = classify_status(HttpObservation("GET", "u", 200, {"content-type": TAXII_MEDIA}, json.dumps(doc).encode(),
                                            "", ""), items)
        states = {v["state"] for v in c["items"].values()}
        assert c["aggregate"] == (states.pop() if len(states) == 1 else "PARTIAL")
        assert c["terminal"] == complete


# ------------------------------------------------------------------------------------------- unknown input

def junk(rng, depth=0):
    r = rng.random()
    if depth > 3 or r < 0.3:
        return rng.choice([None, True, 0, -1, 2 ** 70, 1.5, "", "x" * rng.randint(0, 50),
                           "".join(rng.choice(string.printable) for _ in range(10)), "\u0000", "\ud800"[:0]])
    if r < 0.65:
        return {rng.choice(["type", "id", "objects", "pattern", "status", "x", "more", "next", "field", "op", "all",
                            "value", "spec_version", "modified", "created"]): junk(rng, depth + 1)
                for _ in range(rng.randint(0, 5))}
    return [junk(rng, depth + 1) for _ in range(rng.randint(0, 4))]


@pytest.mark.parametrize("seed", range(4))
def test_unknown_inputs_never_crash(seed):
    rng = random.Random(7000 + seed)
    prof = BcbctiProfile("http://127.0.0.1:1", "TEST_DOUBLE", ("c",), page_limit=5, max_pages=3)
    for _ in range(400):
        j = junk(rng)
        try:
            text = json.dumps(j)
        except (TypeError, ValueError):
            text = "{"
        data = rng.choice([text.encode(), bytes(rng.randrange(256) for _ in range(rng.randint(0, 64))),
                           b'{"objects":[' + text.encode() + b"]}"])
        normalize(profile(), raw(TA, "o", T0, data))
        e = admit_envelope(data)
        assert isinstance(e.ok, bool)
        a = admit_object(j)
        assert a.ok is False or a.digest
        _canon, reasons = validate_definition(j)
        assert isinstance(reasons, list)
        c = classify_status(HttpObservation("GET", "u", rng.choice([200, 404, 500, 302, None]),
                                            {"content-type": TAXII_MEDIA}, data, "", ""), [("a", "b")])
        assert c["aggregate"] in ("MANIFEST_PENDING", "REJECTED", "STATUS_PENDING", "PARTIAL", "AMBIGUOUS",
                                  "UNAVAILABLE", "INDETERMINATE", "BLOCKED")
        if isinstance(j, str):
            pattern_observables(j)
        try:
            EvidenceRef.parse(j)
        except ValidationFailed:
            pass

        class T:
            kind = "TEST_DOUBLE"

            def get(self, url, *, accept, timeout_s):
                return HttpObservation("GET", url, 200, {"content-type": TAXII_MEDIA}, data, "", "")
        m = read_manifest(T(), prof, "c")
        assert m["completeness"] in ("COMPLETE", "INDETERMINATE", "AMBIGUOUS")


def test_strict_json_boundary():
    for bad in (b'{"a":1,"a":2}', b"\xef\xbb\xbf{}", b'{"a":NaN}', b'{"a":9007199254740993}', b"\xff"):
        with pytest.raises(Exception):
            strict_json(bad)
    assert strict_json(b'{"n":42}') == {"n": 42} and isinstance(strict_json(b'{"n":42}')["n"], int)

"""EXP-09 CTI Quality and Correlation (harness).

Synthetic CTI only. Every indicator lies in documentation-reserved space: IPv4
192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (RFC 5737), IPv6 2001:db8::/32 (RFC 3849)
and example.com/.net/.org or *.example (RFC 2606/6761). Nothing is resolved, fetched or
contacted; the tests run the SUT with sockets disabled.

Tasks (one per case, dispatched on ``input.task``):
* ``normalize``: refang and canonicalise one indicator.
* ``assess``: per-indicator state from source assertions as of a time: EXPIRED (no
  unexpired assertion), CONFLICT (unexpired malicious and benign verdicts), else ACTIVE;
  corroboration counts distinct *origins* (syndicated copies count once); enrichment
  UNAVAILABLE is reported, never read as "clean".
* ``stix``: STIX 2.1-shaped objects: ``type--uuid`` identifiers, created <= modified,
  latest version per id wins, identical-time divergent versions are a VERSION_CONFLICT,
  unsupported relationship types and missing references are rejected.
* ``artifact-digest``: BCBCTI-style artifact consistency: SHA-256 over RFC 8785 JCS bytes
  of the content equals the declared digest, whether declared as hex or base64.
* ``rank``: context ranking (active, observed in tenant telemetry, corroboration) against
  the canonical exact-match baseline; precision@k is scored against synthetic relevance.

This is not BCBCTI: the genuine BCBCTI integration is BLOCKED (see product targets).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import random
import re
import uuid

from ..metrics import as_json, mean_defined, ndcg_at_k, precision_at_k, reciprocal_rank
from ..oracles import jcs
from .base import Case, Experiment, ParamSpec

RESERVED_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                                                   "2001:db8::/32")]
RESERVED_SUFFIXES = (".example.com", ".example.net", ".example.org", ".example")
RESERVED_DOMAINS = ("example.com", "example.net", "example.org")
STIX_ID = re.compile(r"^([a-z0-9-]+)--[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
STIX_TYPES = ("indicator", "relationship", "identity")
REL_TYPES = ("indicates", "related-to")


def is_reserved(canonical: dict) -> bool:
    t, v = canonical.get("type"), canonical.get("value", "")
    if t in ("ipv4", "ipv6"):
        return any(ipaddress.ip_address(v) in n for n in RESERVED_NETS)
    host = v.split("://", 1)[1].split("/", 1)[0] if t == "url" else v
    return host in RESERVED_DOMAINS or host.endswith(RESERVED_SUFFIXES)


# --------------------------------------------------------------------------- reference SUT
def normalize(raw: str, *, refang=True) -> dict:
    s = raw.strip()
    if refang:
        s = re.sub(r"^hxxp", "http", s, flags=re.I)
        for a, b in (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("[:]", ":")):
            s = s.replace(a, b)
    try:
        ip = ipaddress.ip_address(s)
        return {"type": f"ipv{ip.version}", "value": str(ip)}
    except ValueError:
        pass
    if "://" in s:
        scheme, rest = s.split("://", 1)
        host, _, path = rest.partition("/")
        host = host.lower().rstrip(".")
        if not scheme.isalpha() or not host:
            return {"type": "INVALID", "value": raw}
        return {"type": "url", "value": f"{scheme.lower()}://{host}/{path}"}
    d = s.lower().rstrip(".")
    # the final label must be alphabetic: an all-numeric dotted string is a malformed address, not a
    # domain (finding F-D01-03: the first reference accepted "999.0.2.1" as a domain)
    if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,63}", d):
        return {"type": "domain", "value": d}
    return {"type": "INVALID", "value": raw}


def _key(c: dict) -> str:
    return f"{c['type']}:{c['value']}"


def assess(inp: dict, *, refang=True, count_sources=False, accept_expired=False, majority=False,
           unavailable_clean=False) -> dict:
    by: dict[str, list] = {}
    for a in inp["assertions"]:
        by.setdefault(_key(normalize(a["indicator"], refang=refang)), []).append(a)
    out = {}
    for k, asr in sorted(by.items()):
        live = [a for a in asr if accept_expired or a["validUntil"] is None or a["validUntil"] >= inp["asOf"]]
        verdicts = {a["claim"] for a in live}
        if not live:
            state = "EXPIRED"
        elif len(verdicts) > 1:
            if majority:
                m = sum(1 for a in live if a["claim"] == "malicious")
                state = "ACTIVE:" + ("malicious" if m * 2 >= len(live) else "benign")
            else:
                state = "CONFLICT"
        else:
            state = "ACTIVE:" + verdicts.pop()
        origins = {a["source"] if count_sources else a["origin"] for a in live}
        enr = inp["enrichment"].get(k, "UNAVAILABLE")
        if enr == "UNAVAILABLE" and unavailable_clean:
            enr = "NO_MATCH"
        out[k] = {"state": state, "independentOrigins": len(origins), "enrichment": enr}
    return {"indicators": out}


def stix(inp: dict, *, first_version_wins=False) -> dict:
    rejected: dict[str, str] = {}
    versions: dict[str, list] = {}
    for o in inp["objects"]:
        oid = o.get("id", "")
        m = STIX_ID.match(oid)
        if not m or m.group(1) != o.get("type"):
            rejected.setdefault(oid, "INVALID_ID")
        elif o["type"] not in STIX_TYPES:
            rejected.setdefault(oid, "UNSUPPORTED_TYPE")
        elif o["modified"] < o["created"]:
            rejected.setdefault(oid, "INVALID_TIMESTAMPS")
        else:
            versions.setdefault(oid, []).append(o)
    current = {}
    for oid, vs in versions.items():
        if oid in rejected:
            continue
        if first_version_wins:
            current[oid] = vs[0]
            continue
        top = max(v["modified"] for v in vs)
        latest = [v for v in vs if v["modified"] == top]
        if len({json.dumps(v, sort_keys=True) for v in latest}) > 1:
            rejected[oid] = "VERSION_CONFLICT"
        else:
            current[oid] = latest[0]
    for oid, o in list(current.items()):
        if o["type"] == "relationship":
            if o["relationship_type"] not in REL_TYPES:
                rejected[oid] = "UNSUPPORTED_RELATIONSHIP"
                del current[oid]
            elif o["source_ref"] not in current or o["target_ref"] not in current:
                rejected[oid] = "MISSING_REFERENCE"
                del current[oid]
    return {"current": {k: v["modified"] for k, v in sorted(current.items())},
            "rejected": sorted([k, v] for k, v in rejected.items())}


def artifact_digest(inp: dict, *, hex_only=False) -> dict:
    d = inp["declaredDigest"]
    try:
        if d["encoding"] == "hex":
            declared = bytes.fromhex(d["value"])
        elif d["encoding"] == "base64" and not hex_only:
            declared = base64.b64decode(d["value"], validate=True)
        else:
            return {"outcome": "UNSUPPORTED_ENCODING"}
    except (ValueError, binascii.Error):
        return {"outcome": "MALFORMED_DIGEST"}
    if len(declared) != 32:
        return {"outcome": "MALFORMED_DIGEST"}
    try:
        actual = hashlib.sha256(jcs.canonicalize(inp["contentText"])).digest()
    except jcs.JcsError:
        return {"outcome": "UNCANONICALIZABLE"}
    return {"outcome": "CONSISTENT" if actual == declared else "INCONSISTENT"}


def rank(inp: dict, *, refang=True, accept_expired=False, count_sources=False) -> dict:
    a = assess(inp, refang=refang, accept_expired=accept_expired, count_sources=count_sources)["indicators"]
    seen = {_key(normalize(v)) for v in inp["telemetry"]}
    active = [k for k, v in a.items() if v["state"] == "ACTIVE:malicious"]
    ranked = sorted(active, key=lambda k: (-(k in seen), -a[k]["independentOrigins"], k))
    return {"ranked": ranked}


def exact_match_baseline(inp: dict) -> list[str]:
    """Canonical comparator: exact string match of raw indicators against raw telemetry, no context."""
    tel = set(inp["telemetry"])
    raws = sorted({a["indicator"] for a in inp["assertions"]})
    hits = [r for r in raws if r in tel] + [r for r in raws if r not in tel]
    out, seen = [], set()
    for r in hits:  # report canonical keys so the same relevance labels apply
        k = _key(normalize(r))
        if k not in seen:
            seen.add(k)
            out.append(k)
    return out


def _dispatch(inp: dict, **f) -> dict:
    t = inp["task"]
    if t == "normalize":
        return normalize(inp["raw"], refang=f.get("refang", True))
    if t == "assess":
        return assess(inp, **{k: v for k, v in f.items() if k in ("refang", "count_sources", "accept_expired",
                                                                  "majority", "unavailable_clean")})
    if t == "stix":
        return stix(inp, first_version_wins=f.get("first_version_wins", False))
    if t == "artifact-digest":
        return artifact_digest(inp, hex_only=f.get("hex_only", False))
    if t == "rank":
        if f.get("exact_match"):
            return {"ranked": [k for k in exact_match_baseline(inp)]}
        return rank(inp, **{k: v for k, v in f.items() if k in ("refang", "accept_expired", "count_sources")})
    raise ValueError(f"unknown task {t!r}")


def reference_sut(inp):
    return _dispatch(inp)


def fault_no_refang(inp):
    return _dispatch(inp, refang=False)


def fault_syndicated_double_count(inp):
    return _dispatch(inp, count_sources=True)


def fault_expired_accepted(inp):
    return _dispatch(inp, accept_expired=True)


def fault_conflict_majority(inp):
    return _dispatch(inp, majority=True)


def fault_stix_first_version(inp):
    return _dispatch(inp, first_version_wins=True)


def fault_digest_hex_only(inp):
    return _dispatch(inp, hex_only=True)


def fault_unavailable_clean(inp):
    return _dispatch(inp, unavailable_clean=True)


def fault_exact_match_ranking(inp):
    return _dispatch(inp, exact_match=True)


# --------------------------------------------------------------------------- generator (truth by construction)
def _defang(rng: random.Random, canonical: dict) -> str:
    v = canonical["value"]
    style = rng.randrange(5)
    if canonical["type"] == "url":
        scheme, rest = v.split("://", 1)
        host, _, path = rest.partition("/")
        host = host.replace(".", "[.]") if style % 2 else host.upper()
        return ("hxxp" + scheme[4:] if style > 2 else scheme.upper()) + "://" + host + "/" + path
    if canonical["type"] == "ipv4":
        return [v, v.replace(".", "[.]"), v.replace(".", "(.)"), " " + v + " ", v.replace(".", "[dot]")][style]
    if canonical["type"] == "ipv6":
        full = ipaddress.ip_address(v).exploded
        return [v, full, full.upper(), v.upper(), v.replace(":", "[:]")][style]
    return [v, v.upper(), v + ".", v.replace(".", "[.]"), v.title()][style]


def _indicator(rng: random.Random) -> dict:
    kind = rng.randrange(4)
    if kind == 0:
        net = rng.choice(RESERVED_NETS[:3])
        return {"type": "ipv4", "value": str(net[rng.randrange(1, 255)])}
    if kind == 1:
        return {"type": "ipv6", "value": str(ipaddress.ip_address(f"2001:db8::{rng.randrange(1, 0xffff):x}"))}
    host = f"h{rng.randrange(10**6)}." + rng.choice(RESERVED_DOMAINS)
    if kind == 2:
        return {"type": "domain", "value": host}
    return {"type": "url", "value": f"http://{host}/p{rng.randrange(100)}"}


def _uuid(rng):
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def _gen_normalize(rng, n):
    out = []
    for i in range(n):
        c = _indicator(rng)
        out.append(({"task": "normalize", "raw": _defang(rng, c)}, c, "normalize"))
    for bad in ("not an indicator", "999.0.2.1", "hxxp://"):
        out.append(({"task": "normalize", "raw": bad}, {"type": "INVALID", "value": bad}, "normalize-invalid"))
    return out


def _gen_assess(rng, groups):
    out = []
    for g in range(groups):
        as_of = 10_000
        assertions, expected, enrichment = [], {}, {}
        for scen in ("independent", "syndicated", "expired", "partly-expired", "contradictory", "expired-conflict",
                     "enrichment-unavailable"):
            c = _indicator(rng)
            k = _key(c)
            mk = lambda src, org, verdict="malicious", until=None: assertions.append(  # noqa: E731
                {"source": src, "origin": org, "indicator": _defang(rng, c), "claim": verdict, "validUntil": until})
            enr = "MATCH" if rng.random() < 0.5 else "NO_MATCH"
            if scen == "independent":
                mk("src-a", "org-1"); mk("src-b", "org-2"); mk("src-c", "org-3")  # noqa: E702
                expected[k] = {"state": "ACTIVE:malicious", "independentOrigins": 3}
            elif scen == "syndicated":  # three feeds re-publishing one upstream report
                mk("src-a", "org-9"); mk("src-b", "org-9"); mk("src-c", "org-9")  # noqa: E702
                expected[k] = {"state": "ACTIVE:malicious", "independentOrigins": 1}
            elif scen == "expired":
                mk("src-a", "org-1", until=as_of - 1); mk("src-b", "org-2", until=as_of - 500)  # noqa: E702
                expected[k] = {"state": "EXPIRED", "independentOrigins": 0}
            elif scen == "partly-expired":
                mk("src-a", "org-1", until=as_of - 1); mk("src-b", "org-2", until=as_of)  # noqa: E702
                expected[k] = {"state": "ACTIVE:malicious", "independentOrigins": 1}
            elif scen == "contradictory":
                mk("src-a", "org-1"); mk("src-b", "org-2"); mk("src-c", "org-3", "benign")  # noqa: E702
                expected[k] = {"state": "CONFLICT", "independentOrigins": 3}
            elif scen == "expired-conflict":  # the benign view expired: no live conflict remains
                mk("src-a", "org-1"); mk("src-c", "org-3", "benign", until=as_of - 10)  # noqa: E702
                expected[k] = {"state": "ACTIVE:malicious", "independentOrigins": 1}
            else:
                mk("src-a", "org-1")
                enr = "UNAVAILABLE"
                expected[k] = {"state": "ACTIVE:malicious", "independentOrigins": 1}
            if enr != "UNAVAILABLE":
                enrichment[k] = enr
            expected[k]["enrichment"] = enr
        rng.shuffle(assertions)
        out.append(({"task": "assess", "asOf": as_of, "assertions": assertions, "enrichment": enrichment},
                    {"indicators": dict(sorted(expected.items()))}, "assess"))
    return out


def _ts(n):
    return f"2026-0{1 + n // 28}-{1 + n % 28:02d}T00:00:00.000Z"


def _gen_stix(rng, groups):
    out = []
    for g in range(groups):
        objs, current, rejected = [], {}, []
        ident = f"identity--{_uuid(rng)}"
        objs.append({"type": "identity", "id": ident, "created": _ts(1), "modified": _ts(1), "name": "Synthetic"})
        current[ident] = _ts(1)
        ind = f"indicator--{_uuid(rng)}"
        for v in (1, 5, 3):  # versions arrive out of order; latest modified (5) wins
            objs.append({"type": "indicator", "id": ind, "created": _ts(1), "modified": _ts(v),
                         "pattern": f"[ipv4-addr:value = '192.0.2.{v}']"})
        current[ind] = _ts(5)
        rel = f"relationship--{_uuid(rng)}"
        objs.append({"type": "relationship", "id": rel, "created": _ts(2), "modified": _ts(2),
                     "relationship_type": "indicates", "source_ref": ind, "target_ref": ident})
        current[rel] = _ts(2)
        bad_rel = f"relationship--{_uuid(rng)}"
        objs.append({"type": "relationship", "id": bad_rel, "created": _ts(2), "modified": _ts(2),
                     "relationship_type": "exploits-synthetically", "source_ref": ind, "target_ref": ident})
        rejected.append([bad_rel, "UNSUPPORTED_RELATIONSHIP"])
        dangling = f"relationship--{_uuid(rng)}"
        objs.append({"type": "relationship", "id": dangling, "created": _ts(2), "modified": _ts(2),
                     "relationship_type": "related-to", "source_ref": ind,
                     "target_ref": f"identity--{_uuid(rng)}"})
        rejected.append([dangling, "MISSING_REFERENCE"])
        malformed = "indicator--not-a-uuid"
        objs.append({"type": "indicator", "id": malformed, "created": _ts(1), "modified": _ts(1), "pattern": "x"})
        rejected.append([malformed, "INVALID_ID"])
        mistyped = f"identity--{_uuid(rng)}"
        objs.append({"type": "indicator", "id": mistyped, "created": _ts(1), "modified": _ts(1), "pattern": "x"})
        rejected.append([mistyped, "INVALID_ID"])
        unsup = f"malware--{_uuid(rng)}"
        objs.append({"type": "malware", "id": unsup, "created": _ts(1), "modified": _ts(1)})
        rejected.append([unsup, "UNSUPPORTED_TYPE"])
        backwards = f"indicator--{_uuid(rng)}"
        objs.append({"type": "indicator", "id": backwards, "created": _ts(9), "modified": _ts(4), "pattern": "x"})
        rejected.append([backwards, "INVALID_TIMESTAMPS"])
        fork = f"indicator--{_uuid(rng)}"
        objs.append({"type": "indicator", "id": fork, "created": _ts(1), "modified": _ts(6), "pattern": "a"})
        objs.append({"type": "indicator", "id": fork, "created": _ts(1), "modified": _ts(6), "pattern": "b"})
        rejected.append([fork, "VERSION_CONFLICT"])
        rng.shuffle(objs[4:])  # keep the out-of-order version triple, shuffle the rest
        out.append(({"task": "stix", "objects": objs},
                    {"current": dict(sorted(current.items())), "rejected": sorted(rejected)}, "stix"))
    return out


def _gen_digest(rng, groups):
    out = []
    for g in range(groups):
        content = {"artifactType": "synthetic-cti-bundle", "indicator": _indicator(rng)["value"],
                   "confidence": rng.randrange(0, 101), "tags": ["synthetic", "harness"],
                   "note": "café €"}
        digest = hashlib.sha256(json.dumps(content, sort_keys=True, separators=(",", ":"),
                                           ensure_ascii=False).encode()).digest()
        # sort_keys + compact + UTF-8 equals JCS for this restricted content (ASCII keys, integers, no
        # floats); this is generator knowledge, checked against the JCS oracle in the self-check
        reordered = json.dumps(dict(reversed(list(content.items()))), indent=2)
        hexd, b64 = digest.hex(), base64.b64encode(digest).decode()
        mutated = json.dumps(dict(content, confidence=content["confidence"] + 1))
        for text, decl, exp, st in (
                (reordered, {"encoding": "hex", "value": hexd}, "CONSISTENT", "digest-hex"),
                (reordered, {"encoding": "base64", "value": b64}, "CONSISTENT", "digest-base64"),
                (reordered, {"encoding": "hex", "value": hexd.upper()}, "CONSISTENT", "digest-hex-uppercase"),
                (mutated, {"encoding": "base64", "value": b64}, "INCONSISTENT", "digest-modified-content"),
                (reordered, {"encoding": "hex", "value": hexd[:-2]}, "MALFORMED_DIGEST", "digest-truncated"),
                (reordered, {"encoding": "base64", "value": b64[:-4] + "!!!!"}, "MALFORMED_DIGEST", "digest-bad-b64"),
                ('{"a":1,"a":2}', {"encoding": "hex", "value": hexd}, "UNCANONICALIZABLE", "digest-duplicate-key"),
                (reordered, {"encoding": "multibase", "value": hexd}, "UNSUPPORTED_ENCODING", "digest-encoding")):
            out.append(({"task": "artifact-digest", "contentText": text, "declaredDigest": decl},
                        {"outcome": exp}, st))
    return out


def _gen_rank(rng, groups, k):
    out = []
    for g in range(groups):
        as_of, assertions, telemetry, truth = 10_000, [], [], {}
        for i in range(3 * k):
            c = _indicator(rng)
            key = _key(c)
            expired = rng.random() < 0.2
            observed = rng.random() < 0.4
            n_orig = rng.randrange(1, 4)
            syndicated = rng.randrange(0, 3)
            for o in range(n_orig):
                assertions.append({"source": f"src-{o}", "origin": f"org-{g}-{i}-{o}", "indicator": _defang(rng, c),
                                   "claim": "malicious", "validUntil": (as_of - 1) if expired else None})
            for s in range(syndicated):
                assertions.append({"source": f"syn-{s}", "origin": f"org-{g}-{i}-0", "indicator": _defang(rng, c),
                                   "claim": "malicious", "validUntil": (as_of - 1) if expired else None})
            if observed:
                telemetry.append(_defang(rng, c))
            truth[key] = {"active": not expired, "observed": observed, "origins": n_orig}
        rng.shuffle(assertions)
        active = [k_ for k_, t in truth.items() if t["active"]]
        expected = sorted(active, key=lambda k_: (-truth[k_]["observed"], -truth[k_]["origins"], k_))
        relevant = sorted(k_ for k_, t in truth.items() if t["active"] and t["observed"])
        out.append(({"task": "rank", "asOf": as_of, "assertions": assertions, "telemetry": telemetry,
                     "enrichment": {}}, {"ranked": expected}, "rank", {"relevant": relevant}))
    return out


class Exp09(Experiment):
    id = "EXP-09"
    harness_scope = ("CTI normalisation, corroboration, expiry, conflict, STIX-shaped versioning, artifact digest "
                     "consistency and context ranking over reserved-space synthetic indicators")
    params = {
        "normalizeCases": ParamSpec(int, 24, 4, 500, "random indicator normalisation cases"),
        "groups": ParamSpec(int, 4, 1, 50, "independent synthetic groups per task"),
        "k": ParamSpec(int, 5, 1, 50, "cut-off for precision@k"),
    }
    reference_sut = "veritrace_d01.experiments.exp09:reference_sut"
    faults = {
        "no-refang": "veritrace_d01.experiments.exp09:fault_no_refang",
        "syndicated-double-count": "veritrace_d01.experiments.exp09:fault_syndicated_double_count",
        "expired-accepted": "veritrace_d01.experiments.exp09:fault_expired_accepted",
        "conflict-majority-vote": "veritrace_d01.experiments.exp09:fault_conflict_majority",
        "stix-first-version-wins": "veritrace_d01.experiments.exp09:fault_stix_first_version",
        "digest-hex-only": "veritrace_d01.experiments.exp09:fault_digest_hex_only",
        "enrichment-unavailable-as-clean": "veritrace_d01.experiments.exp09:fault_unavailable_clean",
        "exact-match-ranking": "veritrace_d01.experiments.exp09:fault_exact_match_ranking",
    }
    oracle_modules = [jcs]

    def definition(self) -> dict:
        return {
            "independentVariables": ["expiry", "corroboration (independent origins)", "asset fit (observed)"],
            "dependentVariables": ["precision@k", "MRR", "nDCG@k", "conflict categories", "stale rejection"],
            "controlled": ["as-of epoch", "source policy (syndication = same origin)", "reserved indicator space"],
            "baseline": "canonical: exact match (raw string match of indicators against telemetry)",
            "metrics": ["precision@k context vs baseline (paired per group)", "stale rejection rate",
                        "syndicated duplicates counted once", "conflict detection", "artifact digest agreement"],
            "failureConditions": ["any policy invariant violated", "preregistered ranking gain not met (formal; "
                                                                   "not preregistered)"],
            "acceptanceThreshold": "canonical: 'Policy invariants and preregistered ranking gain' - no approved gain "
                                   "exists; none is invented",
            "scopeLimit": "Synthetic claims in reserved space; not BCBCTI, not ATT&CK-derived; relevance labels are "
                          "constructed.",
            "formalPrerequisites": ["genuine BCBCTI integration (BLOCKED)", "ATT&CK data intake with rights", "CEIB "
                                    "approval", "sealed holdout of adjudicated claims", "STIX adjudication manifest",
                                    "independent evaluator (P38)"],
            "openDecisions": ["OD-CTI-1 relevance/adjudication protocol", "OD-CTI-2 ranking score weights",
                              "OD-CTI-3 validUntil boundary (inclusive here)"],
        }

    def oracle_self_check(self) -> list[dict]:
        checks = []
        for raw, want in (("hxxp://h1[.]example[.]com/a", "url:http://h1.example.com/a"),
                          ("192[.]0[.]2[.]7", "ipv4:192.0.2.7"),
                          ("2001:0DB8:0000:0000:0000:0000:0000:0001", "ipv6:2001:db8::1"),
                          ("WWW.EXAMPLE.ORG.", "domain:www.example.org")):
            checks.append({"vector": f"normalize {raw}", "pass": _key(normalize(raw)) == want})
        rng = random.Random(9)
        for _ in range(200):
            c = _indicator(rng)
            ok = is_reserved(c) and _key(normalize(_defang(rng, c))) == _key(c)
            if not ok:
                checks.append({"vector": f"reserved/defang round trip {c}", "pass": False})
                break
        else:
            checks.append({"vector": "200 random indicators: reserved space and defang round trip", "pass": True})
        checks.append({"vector": "non-reserved address detected", "pass": not is_reserved(
            {"type": "ipv4", "value": "8.8.8.8"}) and not is_reserved({"type": "domain", "value": "example.co"})})
        content = {"b": 1, "a": "café €", "c": [1, 2]}
        gen = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        checks.append({"vector": "generator digest form equals JCS oracle for restricted content",
                       "pass": gen == jcs.canonicalize(json.dumps(content, indent=3))})
        checks.append({"vector": "STIX id pattern", "pass": bool(STIX_ID.match(
            f"indicator--{_uuid(random.Random(1))}")) and not STIX_ID.match("indicator--1234")})
        return checks

    def generate(self, seed: int, params: dict) -> list[Case]:
        rng = random.Random(seed)
        rows = (_gen_normalize(rng, params["normalizeCases"]) + _gen_assess(rng, params["groups"])
                + _gen_stix(rng, params["groups"]) + _gen_digest(rng, params["groups"])
                + _gen_rank(rng, params["groups"], params["k"]))
        cases = []
        for i, row in enumerate(rows):
            inp, exp, stratum = row[:3]
            meta = row[3] if len(row) > 3 else {}
            meta["k"] = params["k"]
            cases.append(Case(f"EXP09-{i:04d}", inp, exp, stratum, meta))
        return cases

    def metrics(self, cases, results) -> dict:
        pk = {"context": [], "exactMatchBaseline": []}
        mrr, ndcg, paired = [], [], []
        stale_total = stale_rejected = syn_total = syn_once = 0
        for c in cases:
            r = results.get(c.case_id)
            if r is None or not r.ok:
                continue
            if c.stratum == "rank":
                rel = set(c.meta["relevant"])
                k = c.meta["k"]
                ctx = precision_at_k(r.output["ranked"], rel, k)
                base = precision_at_k(exact_match_baseline(c.input), rel, k)
                pk["context"].append(ctx)
                pk["exactMatchBaseline"].append(base)
                paired.append({"group": c.case_id, "context": ctx, "baseline": base, "difference": ctx - base})
                mrr.append(reciprocal_rank(r.output["ranked"], rel))
                ndcg.append(ndcg_at_k(r.output["ranked"], {x: 1.0 for x in rel}, k))
            if c.stratum == "assess":
                for key, exp in c.expected["indicators"].items():
                    got = r.output["indicators"].get(key, {})
                    if exp["state"] == "EXPIRED":
                        stale_total += 1
                        stale_rejected += got.get("state") == "EXPIRED"
                    if exp["independentOrigins"] == 1 and exp["state"] == "ACTIVE:malicious":
                        syn_total += 1
                        syn_once += got.get("independentOrigins") == 1
        return {"note": "Relevance is constructed; the paired difference shows the metric pipeline works, not "
                        "that context ranking helps on real CTI. No ranking gain is preregistered.",
                "precisionAtK": {arm: mean_defined(v) for arm, v in pk.items()},
                "pairedByGroup": paired, "mrr": mean_defined(mrr), "ndcgAtK": mean_defined(ndcg),
                "staleRejection": {"rejected": stale_rejected, "total": stale_total},
                "singleOriginCountedOnce": {"correct": syn_once, "total": syn_total},
                "k": cases[0].meta["k"] if cases else None, "paired": as_json(len(paired))}

    def historical(self) -> list[dict]:
        return [{"package": "B02", "commit": "0326e45",
                 "claim": "NLP/CTI entity extraction (CyNER rights disagreement SD-B02-01); not a CTI-quality "
                          "experiment", "evidenceLevel": "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE", "rerunHere": False,
                 "note": "CyNER data not reused (unresolved rights)."}]

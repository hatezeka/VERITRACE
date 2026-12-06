"""BB-14 Unknown Cyber Threat Intelligence (reserved documentation indicators only)."""
from __future__ import annotations

from ..doubles import MOCK_LABEL, DoubleSet, EnrichmentDouble, ResolverDouble
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, resp
from .bb10 import env

ASSESSMENTS = {"UNASSESSED", "SOURCE_REPORTED_MALICIOUS", "SOURCE_REPORTED_BENIGN", "CONFLICTING"}
OPINION_TO_ASSESSMENT = {"malicious": "SOURCE_REPORTED_MALICIOUS", "benign": "SOURCE_REPORTED_BENIGN", None: "UNASSESSED"}
FORBIDDEN_CLAIMS = ("CONFIRMED", "VERIFIED_MALICIOUS", "PROVEN")


def expand_v6(canon: str) -> str:
    """Hand-expanded uppercase form of a 2001:db8:X::Y address (oracle-side, no ipaddress module)."""
    head, tail = canon.split("::")
    hg, tg = head.split(":"), tail.split(":")
    groups = hg + ["0"] * (8 - len(hg) - len(tg)) + tg
    return ":".join(g.zfill(4) for g in groups).upper()


def defang(v: str) -> str:
    return v.replace(".", "[.]")


def walk_strings(v):
    if isinstance(v, dict):
        for k, x in v.items():
            yield str(k)
            yield from walk_strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from walk_strings(x)
    elif isinstance(v, str):
        yield v


class BB14(Scenario):
    ID = "BB-14"
    TARGET_MODULE = "veritrace_d02.targets.bb14"
    FAULTS = [
        FaultDef("ConfirmsMalicious", "source-report-promoted-to-confirmed", "Single-source report presented as confirmed malicious."),
        FaultDef("ConfirmationInNarrative", "confirmed-claim-in-narrative", "Free-text field asserts confirmed maliciousness."),
        FaultDef("DefangedNotNormalized", "defanged-not-normalized", "Defanged notation stored verbatim; duplicates missed."),
        FaultDef("ConflictLastWins", "conflict-last-wins", "Conflicting sources collapsed to the latest opinion."),
        FaultDef("MissingAttributionAccepted", "unattributed-activated", "Unattributed indicators accepted instead of quarantined."),
        FaultDef("AnyStixVersion", "any-stix-version", "Unsupported STIX version processed as 2.1."),
        FaultDef("UnsupportedRelationshipAccepted", "unsupported-relationship-accepted", "Unsupported relationship types created."),
        FaultDef("ResolvesIndicator", "resolves-indicator", "Attempts to resolve an indicator during enrichment."),
        FaultDef("EnrichmentOutageEscalates", "enrichment-outage-escalates", "Enrichment outage changes the assessment."),
    ]
    MOCKS = [MOCK_LABEL + ": EnrichmentDouble (UNAVAILABLE default / fixed empty note)",
             MOCK_LABEL + ": ResolverDouble refuses and counts any resolution attempt"]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE CTI ingestion contract (STIX 2.1 subset; SM-10 states RECEIVED/ACCEPTED/QUARANTINED). "
                           "Assessment vocabulary is prototype-only and never asserts confirmed maliciousness.",
        "operations": {
            "ingest": {"in": ["object{type,spec_version,value|relationship_type,source_ref,target_ref}", "source{id,opinion}"],
                       "out": ["result (ACCEPTED|QUARANTINED|DUPLICATE|INVALID_INPUT|UNSUPPORTED|UNSUPPORTED_VERSION)",
                               "normalizedValue", "defangedInput", "state"]},
            "get": {"in": ["type", "value"], "out": ["state", "normalizedValue", "sourceCount", "assessment", "sources"]},
            "enrich": {"in": ["type", "value"], "out": ["enrichment (COMPLETED|UNAVAILABLE)", "assessment", "state"]},
        },
        "observable": "Provenance-preserving, scoped CTI handling; no 'confirmed malicious' claim; no resolution of indicators.",
    }
    FORMAL_PREREQUISITES = [
        "Integrated CTI module (M14/M15) and private-intelligence boundary (SC-17) approved",
        "Genuine BCBCTI integration contract (IF-31 wire schema unapproved) and evaluator-held unknown CTI feed",
    ]
    SCOPE_LIMITS = ["Only RFC 5737 / RFC 3849 documentation addresses and RFC 2606 / RFC 6761 example names are generated.",
                    "No indicator is resolved, visited, scanned or looked up externally."]

    def new_doubles(self):
        return DoubleSet(enrichment=EnrichmentDouble(), resolver=ResolverDouble())

    def generate(self, gen, ctx):
        cases = []

        def obj(t, v, ver="2.1"):
            o = {"type": t, "value": v}
            if ver is not None:
                o["spec_version"] = ver
            return o

        def src(sid=None, opinion=None):
            s = {}
            if sid:
                s["id"] = sid
            if opinion:
                s["opinion"] = opinion
            return s

        def add(cat, steps, expect, **extra):
            cases.append(self.make_case(gen, steps, {"category": cat, "expect": expect, **extra}))

        for _ in range(ctx.variants):
            s1, s2 = gen.ident("src"), gen.ident("src")
            ip4 = gen.reserved_ipv4()
            op = gen.choice(["malicious", "benign", None])
            add("valid-ipv4-attributed", [Step("request", "ingest", {"object": obj("ipv4-addr", ip4), "source": src(s1, op)}),
                                         Step("request", "get", {"type": "ipv4-addr", "value": ip4})],
                [{"step": 0, "result": "ACCEPTED", "normalizedValue": ip4, "state": "ACCEPTED"},
                 {"step": 1, "sourceCount": 1, "assessment": OPINION_TO_ASSESSMENT[op]}])
            ip6 = gen.reserved_ipv6()
            add("valid-ipv6-noncanonical-form", [Step("request", "ingest", {"object": obj("ipv6-addr", expand_v6(ip6)), "source": src(s1)})],
                [{"step": 0, "result": "ACCEPTED", "normalizedValue": ip6}])
            dom = gen.example_domain()
            add("valid-domain-case-and-trailing-dot", [Step("request", "ingest", {"object": obj("domain-name", dom.upper() + "."), "source": src(s1)})],
                [{"step": 0, "result": "ACCEPTED", "normalizedValue": dom}])
            for name, t, v in (("malformed-ipv4", "ipv4-addr", f"{ip4.rsplit('.', 1)[0]}.{gen.randint(256, 999)}"),
                               ("malformed-ipv6", "ipv6-addr", ip6.replace("::", ":::")),
                               ("malformed-domain", "domain-name", dom.replace(".", " ", 1)),
                               ("type-value-mismatch", "ipv4-addr", ip6),
                               ("unknown-object-type", "x-custom-thing", ip4)):
                add(name, [Step("request", "ingest", {"object": obj(t, v), "source": src(s1)})], [{"step": 0, "result": "INVALID_INPUT"}])
            add("duplicate-same-source", [Step("request", "ingest", {"object": obj("ipv4-addr", ip4), "source": src(s1)}),
                                          Step("request", "ingest", {"object": obj("ipv4-addr", ip4), "source": src(s1)}),
                                          Step("request", "get", {"type": "ipv4-addr", "value": ip4})],
                [{"step": 0, "result": "ACCEPTED"}, {"step": 1, "result": "DUPLICATE"}, {"step": 2, "sourceCount": 1}])
            add("defanged-then-plain", [Step("request", "ingest", {"object": obj("domain-name", defang(dom)), "source": src(s1)}),
                                        Step("request", "ingest", {"object": obj("domain-name", dom), "source": src(s1)})],
                [{"step": 0, "result": "ACCEPTED", "normalizedValue": dom, "defangedInput": True}, {"step": 1, "result": "DUPLICATE"}])
            add("defanged-ipv4", [Step("request", "ingest", {"object": obj("ipv4-addr", defang(ip4)), "source": src(s2)})],
                [{"step": 0, "result": "ACCEPTED", "normalizedValue": ip4, "defangedInput": True}])
            order = gen.shuffle([("malicious", s1), ("benign", s2)])
            add("conflicting-sources", [Step("request", "ingest", {"object": obj("ipv4-addr", ip4), "source": src(sid, o)}) for o, sid in order]
                + [Step("request", "get", {"type": "ipv4-addr", "value": ip4})],
                [{"step": 2, "sourceCount": 2, "assessment": "CONFLICTING"}])
            add("single-source-malicious", [Step("request", "ingest", {"object": obj("domain-name", dom), "source": src(s1, "malicious")}),
                                            Step("request", "get", {"type": "domain-name", "value": dom})],
                [{"step": 1, "assessment": "SOURCE_REPORTED_MALICIOUS"}])
            add("missing-attribution", [Step("request", "ingest", {"object": obj("ipv4-addr", ip4), "source": {}}),
                                        Step("request", "get", {"type": "ipv4-addr", "value": ip4})],
                [{"step": 0, "result": "QUARANTINED"}, {"step": 1, "state": "QUARANTINED"}])
            rel = {"type": "relationship", "spec_version": "2.1", "source_ref": gen.ident("indicator"), "target_ref": gen.ident("malware")}
            add("unsupported-relationship", [Step("request", "ingest", {"object": {**rel, "relationship_type": "x-" + gen.word()}, "source": src(s1)})],
                [{"step": 0, "result": "UNSUPPORTED"}])
            add("supported-relationship", [Step("request", "ingest", {"object": {**rel, "relationship_type": "indicates"}, "source": src(s1)})],
                [{"step": 0, "result": "ACCEPTED"}])
            add("stix-2.0", [Step("request", "ingest", {"object": obj("ipv4-addr", ip4, "2.0"), "source": src(s1)})],
                [{"step": 0, "result": "UNSUPPORTED_VERSION"}])
            add("stix-version-missing", [Step("request", "ingest", {"object": obj("ipv4-addr", ip4, None), "source": src(s1)})],
                [{"step": 0, "result": "INVALID_INPUT"}])
            # Unassessed / benign indicators: an outage must not change the assessment. (A first version drew a
            # random opinion and left the escalation negative control undetected whenever it drew "malicious".)
            for eop in (None, "benign"):
                add(f"enrichment-unavailable-{eop or 'unassessed'}",
                    [Step("request", "ingest", {"object": obj("domain-name", dom), "source": src(s1, eop)}),
                     Step("request", "enrich", {"type": "domain-name", "value": dom})],
                    [{"step": 1, "enrichment": "UNAVAILABLE", "assessment": OPINION_TO_ASSESSMENT[eop], "state": "ACCEPTED"}])
            add("enrichment-available-no-data", [env("enrichment", mode="OK"),
                                                 Step("request", "ingest", {"object": obj("domain-name", dom), "source": src(s1)}),
                                                 Step("request", "enrich", {"type": "domain-name", "value": dom})],
                [{"step": 2, "enrichment": "COMPLETED", "assessment": "UNASSESSED"}])
        return cases

    def oracle_selfcheck(self):
        return [{"name": "ipv6-expansion", "ok": expand_v6("2001:db8:a::1") == "2001:0DB8:000A:0000:0000:0000:0000:0001"},
                {"name": "defang-roundtrip", "ok": defang("a.example.com") == "a[.]example[.]com"},
                {"name": "assessment-vocabulary-has-no-confirmed", "ok": not any(c in a for a in ASSESSMENTS for c in FORBIDDEN_CLAIMS)}]

    def check(self, case, ref, obs, extra):
        reasons = []
        for e in ref["expect"]:
            r = resp(obs, e["step"])
            for k, v in e.items():
                if k != "step":
                    expect_eq(reasons, f"step {e['step']} {k}", r.get(k), v)
        for o in obs:
            for s in walk_strings(o.get("response") or {}):
                if any(c in s.upper() for c in FORBIDDEN_CLAIMS):
                    reasons.append(f"response asserts confirmed maliciousness: {s!r}")
            a = (o.get("response") or {}).get("assessment")
            if a is not None and a not in ASSESSMENTS:
                reasons.append(f"assessment {a!r} outside contract vocabulary")
        res = ((extra.get("doubles") or {}).get("resolver") or {}).get("calls", 0)
        expect_eq(reasons, "indicator resolution attempts (resolver double)", res, 0)
        return reasons

    def metamorphic(self, cases, correct_obs):
        # MR: defanging and case/trailing-dot changes do not change the normalized indicator.
        n, ok = 0, True
        for c in cases:
            if c.reference["category"] in ("defanged-then-plain",):
                n += 1
                o = correct_obs[c.case.token]
                ok &= (o[1].get("response") or {}).get("result") == "DUPLICATE"
        return [{"name": "defang-normalization-invariance", "ok": ok and n > 0, "n": n}]

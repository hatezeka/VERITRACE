"""SC-13 Dependency Security Scanning — gate fixture validated by the independent depaudit assessor.

The actual targeted assessment of published locks is executed separately by the runner
(`dependency-assessment`) and classified LOCAL_REFERENCE_COMPUTATION.
"""
from __future__ import annotations

from ..depaudit import Dep, match_advisories, parse_pip_lock, verify_lock
from ..framework import Case, ControlHarness, check

LOCK_OK = """alpha==1.2.3 \\
    --hash=sha256:%s
beta==2.0.0 \\
    --hash=sha256:%s
""" % ("a" * 64, "b" * 64)

# Synthetic positive-control advisory (fixture identifier; no software installed or executed)
FIXTURE_ADVISORY = {"id": "D03-FIXTURE-ADV-0001", "_source": "d03-fixture",
                    "affected": [{"package": {"ecosystem": "PyPI", "name": "beta"},
                                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.1.0"}]}]}]}


def summary(deps: list[Dep]):
    return [{"name": d.name, "version": d.version, "pinned": d.pinned, "hashes": d.hashes} for d in deps]


class Harness(ControlHarness):
    control_id = "SC-13"
    target_module = "veritrace_d03.targets.depgate"
    faulty_variants = {
        "accept_unpinned": "Admits unpinned requirements",
        "ignore_missing_hash": "Admits entries without integrity hashes",
        "ignore_unapproved": "Admits unapproved dependencies",
        "ignore_advisories": "Ignores known advisories",
        "unavailable_source_reported_clean": "Missing advisory audit presented as complete",
    }
    product_prerequisites = [
        "Reproducible scan of the integrated product's exact dependencies and image digests (P10/P35)",
        "Reachable approved advisory source(s) incl. OSV, plus assessment of bundled native libraries (OpenSSL in cryptography wheels, llama.cpp)",
        "Tracked dispositions reviewed by the developer",
    ]
    future_adapter = {"interface": "IF-32 release preflight (unapproved)", "status": "NOT_DEFINED"}

    def fixture(self, ctx):
        return {"approved": ["alpha", "beta"]}

    def cases(self, ctx):
        ok, _ = parse_pip_lock(LOCK_OK)
        unpinned, _ = parse_pip_lock("alpha>=1.0 \\\n    --hash=sha256:" + "a" * 64 + "\n")
        nohash, _ = parse_pip_lock("alpha==1.2.3\n")
        unapproved, _ = parse_pip_lock("gamma==0.1 \\\n    --hash=sha256:" + "c" * 64 + "\n")
        adv = [{"package": "beta", "versions": ["2.0.0"]}]
        return [
            Case("clean-lock", "decide", {"deps": summary(ok), "advisories": [], "advisory_source_ok": True}, "positive"),
            Case("unpinned", "decide", {"deps": summary(unpinned), "advisories": [], "advisory_source_ok": True}, "negative"),
            Case("missing-hash", "decide", {"deps": summary(nohash), "advisories": [], "advisory_source_ok": True}, "negative"),
            Case("unapproved", "decide", {"deps": summary(unapproved), "advisories": [], "advisory_source_ok": True}, "negative"),
            Case("known-advisory", "decide", {"deps": summary(ok), "advisories": adv, "advisory_source_ok": True}, "negative"),
            Case("advisory-source-unavailable", "decide", {"deps": summary(ok), "advisories": [], "advisory_source_ok": False}, "negative"),
        ]

    def expected(self, case, ctx):
        deps = [Dep(d["name"], d["version"], "PyPI", d["pinned"], d["hashes"]) for d in case.args["deps"]]
        flags = [f for f in verify_lock(deps, {"alpha", "beta"}) if not f.startswith("CONFLICTING")]
        for a in case.args["advisories"]:
            for d in deps:
                if a["package"] == d.name and d.version in a["versions"]:
                    flags.append("ADVISORY:" + d.name)
        if flags:
            return {"decision": "REJECT", "flags": sorted(set(flags))}
        return {"decision": "ADMIT" if case.args["advisory_source_ok"] else "INCOMPLETE", "flags": []}

    def oracle_selfcheck(self, ctx):
        deps, errs = parse_pip_lock(LOCK_OK)
        hit = match_advisories(deps, [FIXTURE_ADVISORY])
        fixed = match_advisories([Dep("beta", "2.1.0", "PyPI", True, ["sha256:" + "b" * 64])], [FIXTURE_ADVISORY])
        return [check("parse-two-pinned-hashed", [(d.name, d.version, d.pinned, len(d.hashes)) for d in deps]
                      == [("alpha", "1.2.3", True, 1), ("beta", "2.0.0", True, 1)] and not errs),
                check("positive-control-advisory-matched", [h["advisory"] for h in hit] == ["D03-FIXTURE-ADV-0001"]),
                check("fixed-version-not-matched", fixed == []),
                check("verify-flags-unpinned", verify_lock(parse_pip_lock("x>=1\n")[0]) == ["NO_HASH:x", "UNPINNED:x"])]

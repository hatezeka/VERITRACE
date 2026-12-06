"""Safety properties of generated inputs and adapters (no external targets, reserved indicators only)."""
import ipaddress
import json
import re

import pytest

from veritrace_d02 import selftest
from veritrace_d02.adapters import PRODUCT_TARGETS, ExternalCommandAdapter, TargetSpec, make_adapter
from veritrace_d02.generation import Gen
from veritrace_d02.scenarios import get
from veritrace_d02.scenarios.base import ScenarioContext
from veritrace_d02.vocab import TargetKind

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def test_cti_generation_uses_only_documentation_indicators():
    sc = get("BB-14")
    seen = 0
    for seed in ("a", "b", "c"):
        for c in sc.generate(Gen(seed, sc.ID), ScenarioContext(seed=seed, variants=2)):
            for s in c.case.steps:
                obj = (s.payload.get("object") or {})
                v = str(obj.get("value", "")).replace("[.]", ".").strip().rstrip(".").lower()
                if obj.get("type") in ("ipv4-addr", "ipv6-addr"):
                    try:
                        a = ipaddress.ip_address(v)
                    except ValueError:
                        continue  # deliberately malformed
                    seen += 1
                    assert any(a in n for n in DOC_NETS), v
                if obj.get("type") == "domain-name" and " " not in v:
                    seen += 1
                    assert re.search(r"(\.example\.(com|org|net)|\.(example|test|invalid))$", v), v
    assert seen > 50


def test_no_generated_payload_names_a_public_host():
    for sid in ("BB-10", "BB-14", "BB-16", "BB-17"):
        sc = get(sid)
        text = json.dumps([c.case.public() for c in sc.generate(Gen("h", sid), ScenarioContext(seed="h", variants=1))])
        assert "http://" not in text and "https://" not in text


def test_product_targets_are_unavailable_and_external_commands_need_authorization():
    kinds = {s.kind for s in PRODUCT_TARGETS}
    assert {TargetKind.GENUINE_REGISTRY, TargetKind.GENUINE_BCBCTI, TargetKind.INTEGRATED_DEPLOYMENT} <= kinds
    for spec in PRODUCT_TARGETS:
        assert make_adapter(spec).open() == "UNAVAILABLE" and spec.unavailable_reason
    with pytest.raises(PermissionError):
        ExternalCommandAdapter(TargetSpec("x", TargetKind.EXTERNAL_COMMAND, "", "", argv=["/bin/true"]))


def test_harness_selftest_guards():
    r = selftest.run()
    assert r["status"] == "PASS", [c for c in r["checks"] if not c["ok"]]

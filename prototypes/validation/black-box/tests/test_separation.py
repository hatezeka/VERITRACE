"""Evaluator/target separation enforced statically (imports) and at runtime (leakage guard)."""
import ast
import json
from pathlib import Path

import pytest

from veritrace_d02.generation import Gen
from veritrace_d02.protocol import LeakageError, check_request
from veritrace_d02.scenarios import all_scenarios
from veritrace_d02.scenarios.base import ScenarioContext

SRC = Path(__file__).resolve().parents[1] / "src" / "veritrace_d02"
TARGET_ALLOWED = {"common", "jcs_impl", "merkle_impl", "bb04"}


def _imports(path):
    tree = ast.parse(path.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.module:
                yield node.level, node.module
            else:
                for a in node.names:
                    yield node.level, a.name
        elif isinstance(node, ast.Import):
            for a in node.names:
                yield 0, a.name


@pytest.mark.parametrize("path", sorted((SRC / "targets").glob("*.py")), ids=lambda p: p.name)
def test_targets_never_import_evaluator(path):
    for level, mod in _imports(path):
        assert not mod.startswith("veritrace_d02"), (path.name, mod)
        if level == 1:
            assert mod.split(".")[0] in TARGET_ALLOWED, (path.name, mod)
        assert level <= 1, (path.name, mod)


def test_evaluator_never_imports_targets():
    for path in SRC.rglob("*.py"):
        if "targets" in path.parts:
            continue
        for _level, mod in _imports(path):
            assert "targets" not in mod.split("."), (path, mod)


def test_generated_requests_pass_guard_and_hide_categories():
    for sc in all_scenarios():
        for c in sc.generate(Gen("sep", sc.ID), ScenarioContext(seed="sep", variants=1)):
            payloads = json.dumps([s.payload for s in c.case.steps])  # category labels never travel in payloads
            assert c.reference["category"] not in payloads, (sc.ID, c.reference["category"])
            for i, s in enumerate(c.case.steps):
                if s.kind == "request":
                    payload = {k: v for k, v in s.payload.items() if k != "__meta__"}
                    check_request({"scenario": sc.ID, "case": c.case.token, "step": i, "op": s.op, "payload": payload,
                                   "meta": s.payload.get("__meta__", {})}, c.case.sentinels)


@pytest.mark.parametrize("key", ["expected", "expectedDisposition", "Hidden_Answer", "groundTruth", "oracleClass",
                                 "mustDetect", "SALT", "privateSeed", "isFault", "nextCases"])
def test_guard_blocks_answer_bearing_keys(key):
    with pytest.raises(LeakageError):
        check_request({"scenario": "S", "case": "c", "step": 0, "op": "x", "payload": {"a": [{"b": {key: 1}}]}, "meta": {}})


def test_guard_blocks_top_level_extras_and_sentinels():
    with pytest.raises(LeakageError):
        check_request({"scenario": "S", "case": "c", "step": 0, "op": "x", "payload": {}, "meta": {}, "extraTop": 1})
    with pytest.raises(LeakageError):
        check_request({"scenario": "S", "case": "c", "step": 0, "op": "x", "payload": {"t": "zz-SENT-zz"}, "meta": {}},
                      ["SENT"])

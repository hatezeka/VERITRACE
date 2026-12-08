"""Rule-based state machine subset for the F01 Hypothesis compatibility shim (NOT Hypothesis)."""

from __future__ import annotations

import random
import unittest

from . import SHIM_ID, UnsatisfiedAssumption, _seed, settings as _settings


def _mark(kind, **strategies):
    def deco(fn):
        fn._compat_kind = kind
        fn._compat_strats = strategies
        return fn
    return deco


def rule(**strategies):
    return _mark("rule", **strategies)


def initialize(**strategies):
    return _mark("initialize", **strategies)


def invariant():
    return _mark("invariant")


def precondition(pred):
    def deco(fn):
        fn._compat_pre = pred
        return fn
    return deco


class _TestCaseDescriptor:
    def __get__(self, obj, owner):
        machine = owner
        cached = machine.__dict__.get("_compat_testcase")
        if cached is not None:
            return cached

        class MachineTestCase(unittest.TestCase):
            settings = None

            def runTest(self):
                run_state_machine(machine, type(self).settings)

        MachineTestCase.__name__ = f"{machine.__name__}TestCase"
        MachineTestCase.__qualname__ = MachineTestCase.__name__
        setattr(machine, "_compat_testcase", MachineTestCase)
        return MachineTestCase


class RuleBasedStateMachine:
    TestCase = _TestCaseDescriptor()

    def teardown(self):
        pass


def _members(machine, kind):
    out = []
    for name in dir(machine):
        fn = getattr(machine, name, None)
        if callable(fn) and getattr(fn, "_compat_kind", None) == kind:
            out.append(fn)
    return out


def run_state_machine(machine, s=None):
    vals = dict(_settings.default._values)
    if s is not None:
        vals.update(s._values)
    n = int(vals.get("max_examples", 100))
    steps = int(vals.get("stateful_step_count", 50))
    inits, rules, invs = _members(machine, "initialize"), _members(machine, "rule"), _members(machine, "invariant")
    for ex in range(n):
        rnd = random.Random(_seed(machine.__qualname__, ex))
        m = machine()
        trace = []
        try:
            for fn in inits:
                kwargs = {k: st.do_draw(rnd) for k, st in fn._compat_strats.items()}
                trace.append((fn.__name__, kwargs))
                fn(m, **kwargs)
            for inv in invs:
                inv(m)
            n_steps = rnd.randint(1, steps)
            for _ in range(n_steps):
                enabled = [fn for fn in rules if getattr(fn, "_compat_pre", None) is None or fn._compat_pre(m)]
                if not enabled:
                    break
                fn = enabled[rnd.randrange(len(enabled))]
                try:
                    kwargs = {k: st.do_draw(rnd) for k, st in fn._compat_strats.items()}
                    trace.append((fn.__name__, {k: repr(v)[:80] for k, v in kwargs.items()}))
                    fn(m, **kwargs)
                except UnsatisfiedAssumption:
                    continue
                for inv in invs:
                    inv(m)
        except Exception as e:
            raise AssertionError(f"[{SHIM_ID}] state machine {machine.__name__} example {ex} failed; "
                                 f"steps={trace[-12:]}") from e
        finally:
            m.teardown()

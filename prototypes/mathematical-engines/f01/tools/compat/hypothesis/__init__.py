"""F01 HYPOTHESIS COMPATIBILITY SHIM -- NOT the Hypothesis library.

Purpose: run the *unchanged* historical C01/C02/C03 test modules in a workspace
where Hypothesis 6.170.28 (the pinned dev dependency) cannot be installed
(package network disabled). It implements only the API surface those modules
use: given, assume, settings, HealthCheck, strategies (see strategies.py) and
hypothesis.stateful.

Differences from Hypothesis, which every report using it must state:
  * examples are drawn from a seeded ``random.Random`` derived from the test's
    qualified name and the example index (deterministic, reproducible);
  * boundary values are injected with fixed probability, but there is NO
    shrinking, NO example database, NO coverage-guided generation and NO
    health checks;
  * a failure reports the raw failing example, not a minimal one.

It is therefore a WEAKER generator than Hypothesis. A pass under this shim is
evidence at the shim's strength only; it does not reproduce the historical
Hypothesis runs recorded in the C01-C03 publication records.
"""

from __future__ import annotations

import enum
import functools
import hashlib
import inspect
import random

SHIM_ID = "veritrace-f01-hypothesis-compat/1"

__version__ = "0+f01.compat.shim"


class UnsatisfiedAssumption(Exception):
    pass


def assume(condition: object) -> bool:
    if not condition:
        raise UnsatisfiedAssumption()
    return True


class HealthCheck(enum.Enum):
    data_too_large = 1
    filter_too_much = 2
    too_slow = 3
    return_value = 5
    large_base_example = 7
    not_a_test_method = 8
    function_scoped_fixture = 9
    differing_executors = 10


class settings:
    _profiles: dict[str, "settings"] = {}
    default: "settings"

    def __init__(self, parent: "settings | None" = None, **kwargs):
        base = dict(parent._values) if parent is not None else (
            dict(settings.default._values) if hasattr(settings, "default") else {})
        base.update(kwargs)
        self._values = base

    def __getattr__(self, name):
        try:
            return self.__dict__["_values"][name]
        except KeyError as e:
            raise AttributeError(name) from e

    def __call__(self, test):
        test._compat_settings = self
        return test

    @classmethod
    def register_profile(cls, name: str, parent: "settings | None" = None, **kwargs) -> None:
        cls._profiles[name] = settings(parent, **kwargs)

    @classmethod
    def load_profile(cls, name: str) -> None:
        cls.default = cls._profiles[name]

    @classmethod
    def get_profile(cls, name: str) -> "settings":
        return cls._profiles[name]


settings.default = settings.__new__(settings)
settings.default._values = {"max_examples": 100, "stateful_step_count": 50, "deadline": None}


def _seed(name: str, i: int) -> int:
    return int.from_bytes(hashlib.sha256(f"{SHIM_ID}|{name}|{i}".encode()).digest()[:8], "big")


def _max_examples(test) -> int:
    s = getattr(test, "_compat_settings", None)
    if s is not None and "max_examples" in s._values:
        return int(s._values["max_examples"])
    return int(settings.default._values.get("max_examples", 100))


def given(*arg_strategies, **kw_strategies):
    from .strategies import Strategy  # noqa: F401  (import check)

    def decorate(test):
        sig = inspect.signature(test)
        params = list(sig.parameters.values())
        if arg_strategies:
            drawn_names = [p.name for p in params[len(params) - len(arg_strategies):]]
            mapping = dict(zip(drawn_names, arg_strategies))
        else:
            mapping = {}
        mapping.update(kw_strategies)
        remaining = [p for p in params if p.name not in mapping]
        qual = f"{test.__module__}.{test.__qualname__}"

        @functools.wraps(test)
        def wrapper(*args, **kwargs):
            n = _max_examples(wrapper)
            ran = 0
            attempts = 0
            while ran < n and attempts < n * 10:
                rnd = random.Random(_seed(qual, attempts))
                attempts += 1
                drawn = {}
                try:
                    for name, strat in mapping.items():
                        drawn[name] = strat.do_draw(rnd)
                    test(*args, **kwargs, **drawn)
                except UnsatisfiedAssumption:
                    continue
                except Exception as e:  # attach the failing example
                    shown = {k: (repr(v)[:300]) for k, v in drawn.items()}
                    raise AssertionError(
                        f"[{SHIM_ID}] falsifying example #{attempts - 1} for {qual}: {shown}") from e
                ran += 1
            if ran == 0:
                raise AssertionError(f"[{SHIM_ID}] no example satisfied assumptions for {qual}")

        wrapper.__signature__ = sig.replace(parameters=remaining)
        if hasattr(test, "_compat_settings"):
            wrapper._compat_settings = test._compat_settings
        wrapper.hypothesis_compat = True
        return wrapper

    return decorate


from . import strategies  # noqa: E402,F401

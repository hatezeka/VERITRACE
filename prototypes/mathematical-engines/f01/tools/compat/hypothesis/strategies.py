"""Strategy subset for the F01 Hypothesis compatibility shim (NOT Hypothesis). See __init__."""

from __future__ import annotations

import math
import random as _random
import struct
import sys
import unicodedata
from typing import Any, Callable


class Strategy:
    def do_draw(self, rnd: _random.Random) -> Any:  # pragma: no cover - abstract
        raise NotImplementedError

    def __or__(self, other: "Strategy") -> "Strategy":
        return one_of(self, other)

    def map(self, fn):
        return _Fn(lambda r: fn(self.do_draw(r)))

    def filter(self, pred):
        def draw(r):
            for _ in range(1000):
                v = self.do_draw(r)
                if pred(v):
                    return v
            from . import UnsatisfiedAssumption
            raise UnsatisfiedAssumption()
        return _Fn(draw)

    def flatmap(self, fn):
        return _Fn(lambda r: fn(self.do_draw(r)).do_draw(r))


class _Fn(Strategy):
    def __init__(self, fn):
        self._fn = fn

    def do_draw(self, rnd):
        return self._fn(rnd)


def just(value):
    return _Fn(lambda r: value)


def none():
    return just(None)


def booleans():
    return _Fn(lambda r: r.random() < 0.5)


def sampled_from(elements):
    seq = list(elements)
    if not seq:
        raise ValueError("sampled_from requires a non-empty collection")
    return _Fn(lambda r: seq[r.randrange(len(seq))])


def one_of(*strategies):
    if len(strategies) == 1 and not isinstance(strategies[0], Strategy):
        strategies = tuple(strategies[0])
    flat = list(strategies)
    return _Fn(lambda r: flat[r.randrange(len(flat))].do_draw(r))


def integers(min_value=None, max_value=None):
    lo = -(2**64) if min_value is None else int(min_value)
    hi = 2**64 if max_value is None else int(max_value)
    if lo > hi:
        raise ValueError("min_value > max_value")
    specials = [v for v in {lo, hi, 0, 1, -1, lo + 1, hi - 1} if lo <= v <= hi]

    def draw(r):
        p = r.random()
        if p < 0.15:
            return specials[r.randrange(len(specials))]
        if p < 0.55 and hi - lo > 256:
            # small magnitudes near zero / near the bounds are where defects cluster
            span = r.choice([16, 256])
            base = r.choice([lo, hi, max(lo, min(hi, 0))])
            v = base + r.randint(-span, span)
            return min(hi, max(lo, v))
        return r.randint(lo, hi)

    return _Fn(draw)


_FLOAT_SPECIALS = [0.0, -0.0, 1.0, -1.0, 0.5, 0.1, 1e-7, 1e21, 1e20, 5e-324, 2.2250738585072014e-308,
                   1.7976931348623157e308, 9007199254740992.0, 9007199254740993.0, 4.35, 1e-6, 123456789.0]


def floats(min_value=None, max_value=None, allow_nan=None, allow_infinity=None, **_kw):
    bounded = min_value is not None or max_value is not None
    lo = -math.inf if min_value is None else float(min_value)
    hi = math.inf if max_value is None else float(max_value)
    nan_ok = (not bounded) if allow_nan is None else allow_nan
    inf_ok = (not bounded) if allow_infinity is None else allow_infinity

    def ok(x):
        if math.isnan(x):
            return nan_ok
        if math.isinf(x):
            return inf_ok and lo <= x <= hi
        return lo <= x <= hi

    def draw(r):
        for _ in range(1000):
            p = r.random()
            if p < 0.2:
                x = r.choice(_FLOAT_SPECIALS) * r.choice([1, -1])
            elif p < 0.5 and math.isfinite(lo) and math.isfinite(hi):
                x = r.uniform(lo, hi)
                if r.random() < 0.2:
                    x = r.choice([lo, hi])
            elif p < 0.75:
                x = struct.unpack(">d", r.getrandbits(64).to_bytes(8, "big"))[0]
            else:
                x = r.uniform(-1e6, 1e6)
            if ok(x):
                return x
        return lo if math.isfinite(lo) else 0.0

    return _Fn(draw)


def binary(min_size=0, max_size=None):
    hi = (min_size + 64) if max_size is None else max_size

    def draw(r):
        n = r.choice([min_size, hi, r.randint(min_size, hi)])
        return bytes(r.getrandbits(8) for _ in range(n))

    return _Fn(draw)


_RANGES = [(0x20, 0x7E), (0x00, 0x1F), (0x7F, 0x2FF), (0x370, 0x10FF), (0x2000, 0x206F), (0xD800, 0xDFFF),
           (0xE000, 0xFFFF), (0x10000, 0x1FFFF), (0x1F300, 0x1FAFF), (0x10FFF0, 0x10FFFF)]


def characters(exclude_categories=None, include_categories=None, min_codepoint=None, max_codepoint=None,
               blacklist_categories=None, whitelist_categories=None, **_kw):
    exc = set(exclude_categories or blacklist_categories or ())
    inc = set(include_categories or whitelist_categories or ())
    if not inc:
        exc.add("Cs")  # Hypothesis never generates surrogate code points from characters()/text() by default
    lo = 0 if min_codepoint is None else min_codepoint
    hi = sys.maxunicode if max_codepoint is None else max_codepoint

    def draw(r):
        for _ in range(1000):
            a, b = _RANGES[r.randrange(len(_RANGES))]
            a, b = max(a, lo), min(b, hi)
            if a > b:
                cp = r.randint(lo, hi)
            else:
                cp = r.randint(a, b)
            ch = chr(cp)
            cat = unicodedata.category(ch)
            if cat in exc or (inc and cat not in inc):
                continue
            return ch
        return "a"

    return _Fn(draw)


def text(alphabet=None, min_size=0, max_size=None):
    chars = characters() if alphabet is None else (
        alphabet if isinstance(alphabet, Strategy) else sampled_from(list(alphabet)))
    hi = (min_size + 16) if max_size is None else max_size

    def draw(r):
        n = r.choice([min_size, hi, r.randint(min_size, hi), r.randint(min_size, hi)])
        return "".join(chars.do_draw(r) for _ in range(n))

    return _Fn(draw)


def lists(elements, min_size=0, max_size=None, unique=False, unique_by=None):
    hi = (min_size + 20) if max_size is None else max_size

    def draw(r):
        n = r.choice([min_size, hi, r.randint(min_size, hi), r.randint(min_size, hi)])
        out, seen = [], set()
        tries = 0
        while len(out) < n and tries < n * 50 + 100:
            tries += 1
            v = elements.do_draw(r)
            if unique or unique_by:
                key = unique_by(v) if unique_by else v
                if key in seen:
                    continue
                seen.add(key)
            out.append(v)
        if len(out) < min_size:
            from . import UnsatisfiedAssumption
            raise UnsatisfiedAssumption()
        return out

    return _Fn(draw)


def sets(elements, min_size=0, max_size=None):
    return lists(elements, min_size=min_size, max_size=max_size, unique=True).map(set)


def tuples(*strategies):
    return _Fn(lambda r: tuple(s.do_draw(r) for s in strategies))


def dictionaries(keys, values, min_size=0, max_size=None):
    return lists(keys, min_size=min_size, max_size=max_size, unique=True).map(lambda ks: ks).flatmap(
        lambda ks: _Fn(lambda r: {k: values.do_draw(r) for k in ks}))


def builds(target, *args, **kwargs):
    return _Fn(lambda r: target(*(a.do_draw(r) for a in args), **{k: v.do_draw(r) for k, v in kwargs.items()}))


def randoms(use_true_random=False, note_method_calls=False):
    return _Fn(lambda r: _random.Random(r.getrandbits(64)))


def recursive(base, extend, max_leaves=100):
    def draw(r, depth=0):
        if depth >= 4 or r.random() < 0.4:
            return base.do_draw(r)
        child = _Fn(lambda rr: draw(rr, depth + 1))
        return extend(child).do_draw(r)

    return _Fn(draw)


class DataObject:
    def __init__(self, rnd):
        self._r = rnd

    def draw(self, strategy, label=None):
        return strategy.do_draw(self._r)


def data():
    return _Fn(lambda r: DataObject(r))


def composite(fn: Callable) -> Callable:
    def factory(*args, **kwargs):
        return _Fn(lambda r: fn(lambda s, label=None: s.do_draw(r), *args, **kwargs))

    return factory

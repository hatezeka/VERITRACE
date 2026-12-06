"""PERF-B02-01 regression tests.

The reference oracles below are verbatim copies of the original quadratic algorithms from the published
research commit f69b1ee8d139c56c257dabc931f84555b69e5ffd. They are not derived from the optimized code. The
golden fixture was produced by running that original implementation (scripts/make_golden.py).
"""
import copy
import json
import random
import re
import sys
import time
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from conftest import SYNTH_ENTRIES
from veritrace_b02.entities import GazetteerNER
from veritrace_b02.indicators import Indicator, resolve_overlaps
from veritrace_b02.intervals import CoverageIndex, IntervalMaxIndex, sorted_disjoint_nonempty
from veritrace_b02.pipeline import NLPPipeline, PipelineConfig, seed_occurrences, seed_occurrences_reference
from veritrace_b02.relations import extract_relations

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


def overlap(a, b, s, e):
    return a < e and s < b


# ---------------------------------------------------------------- original algorithms (f69b1ee), verbatim
def original_merge(cands):
    cands.sort(key=lambda pc: (pc[0], -(pc[1]["end"] - pc[1]["start"]), pc[1]["start"]))
    kept = []
    for prec, m in cands:
        clash = [k for k in kept if m["start"] < k["end"] and k["start"] < m["end"]]
        if not clash:
            m["alternatives"] = []
            kept.append(m)
            continue
        for k in clash:
            if (k["start"], k["end"], k["type"]) != (m["start"], m["end"], m["type"]) or k["method"] != m["method"]:
                k["alternatives"].append({"type": m["type"], "start": m["start"], "end": m["end"],
                                          "method": m["method"], "methodId": m["methodId"],
                                          "confidence": m["confidence"],
                                          "agreement": "SAME_SPAN_SAME_TYPE" if (k["start"], k["end"], k["type"]) == (m["start"], m["end"], m["type"]) else "CONFLICTING_READING"})
    kept.sort(key=lambda m: (m["start"], m["end"]))
    for m in kept:
        if any(a["agreement"] == "CONFLICTING_READING" and a["type"] != m["type"] for a in m["alternatives"]):
            m["validation"]["reasons"] = m["validation"]["reasons"] + ["CONFLICTING_TYPE_READINGS_RETAINED"]
    return kept


def original_propagate_spans(text, mentions, seeds):
    added = []
    for surf in seeds:
        for mm in re.finditer(r"(?<![\w-])" + re.escape(surf) + r"(?![\w-])", text):
            a, b = mm.span()
            if any(a < x["end"] and x["start"] < b for x in mentions + added):
                continue
            added.append({"start": a, "end": b, "surface": surf})
    return [(x["start"], x["end"], x["surface"]) for x in added]


def original_resolve(live):
    taken = []
    for c in live:
        if any(c.start < t.end and t.start < c.end for t in taken):
            continue
        taken.append(c)
    return taken


# ---------------------------------------------------------------------------------- interval structures
@pytest.mark.parametrize("seed", range(40))
def test_coverage_index_matches_bruteforce(seed):
    rng = random.Random(seed)
    n = rng.randint(1, 60)
    idx = CoverageIndex(n, track_owners=True)
    stored = []
    for _ in range(rng.randint(1, 80)):
        a = rng.randint(-3, n + 3)
        b = a + rng.randint(-2, 8)
        expect_any = any(overlap(a, b, s, e) for s, e in stored)
        expect_ids = [i for i, (s, e) in enumerate(stored) if overlap(a, b, s, e)]
        assert idx.overlaps(a, b) == expect_any, (a, b, stored)
        assert idx.overlapping(a, b) == expect_ids, (a, b, stored)
        if not expect_any:  # the contract: only non-overlapping spans are added
            assert idx.add(a, b) == len(stored)
            stored.append((a, b))


@pytest.mark.parametrize("seed", range(40))
def test_interval_max_index_matches_bruteforce(seed):
    rng = random.Random(1000 + seed)
    spans = [(s, s + rng.randint(-1, 9)) for s in (rng.randint(0, 50) for _ in range(rng.randint(0, 25)))]
    idx = IntervalMaxIndex(spans)
    for _ in range(200):
        a = rng.randint(-2, 60)
        b = a + rng.randint(-1, 12)
        assert idx.overlaps(a, b) == any(overlap(a, b, s, e) for s, e in spans)


def test_sorted_disjoint_nonempty():
    assert sorted_disjoint_nonempty([(0, 2), (2, 5), (7, 8)])
    assert not sorted_disjoint_nonempty([(0, 3), (2, 5)])
    assert not sorted_disjoint_nonempty([(0, 0)])
    assert not sorted_disjoint_nonempty([(3, 4), (1, 2)])
    assert sorted_disjoint_nonempty([])


# --------------------------------------------------------------------------- algorithm equivalence checks
@settings(max_examples=300, deadline=None)
@given(st.text(alphabet="Ab -_é.x1\n", max_size=80),
       st.lists(st.text(alphabet="Ab -é.x", min_size=1, max_size=7), min_size=1, max_size=5, unique=True))
def test_seed_occurrences_equal_per_surface_finditer(text, surfaces):
    assert seed_occurrences(text, surfaces) == seed_occurrences_reference(text, surfaces)
    expected = {s: [m.span() for m in re.finditer(r"(?<![\w-])" + re.escape(s) + r"(?![\w-])", text)]
                for s in surfaces}
    assert seed_occurrences(text, surfaces) == expected


def _random_mention(rng, n, k):
    a = rng.randint(0, n - 1)
    b = min(n, a + rng.randint(1, 9))
    return (rng.randint(0, 3), {"type": rng.choice(["MALWARE", "TOOL", "THREAT_ACTOR", "IPV4"]), "start": a, "end": b,
                                "surface": "x" * (b - a), "method": rng.choice(["DICTIONARY", "RULE", "STATISTICAL"]),
                                "methodId": f"m{k}", "confidence": round(rng.random(), 3),
                                "validation": {"state": "CANDIDATE", "reasons": []}})


@pytest.mark.parametrize("seed", range(60))
def test_merge_matches_original_algorithm(seed):
    rng = random.Random(seed)
    n = rng.randint(5, 120)
    cands = [_random_mention(rng, n, k) for k in range(rng.randint(0, 60))]
    assert NLPPipeline._merge(copy.deepcopy(cands), n) == original_merge(copy.deepcopy(cands))


@pytest.mark.parametrize("seed", range(60))
def test_propagate_matches_original_algorithm(seed):
    rng = random.Random(seed)
    names = ["Nightjar", "Mothwing", "Glass Wren", "Ash-fall", "NightjarX", "Kestrel Loader"]
    words = names + ["the", "used", "and", "Nightjar-2", "-", ".", "\n", "é", "xNightjar"]
    text = " ".join(rng.choice(words) for _ in range(rng.randint(5, 80)))
    mentions, cov = [], set()
    for mm in re.finditer(r"[A-Z][\w -]{3,}", text):
        if rng.random() < 0.3 and not cov & set(range(*mm.span())):
            mentions.append({"type": "MALWARE", "start": mm.start(), "end": mm.end(), "surface": mm.group(0),
                             "method": rng.choice(["RULE", "STATISTICAL", "DICTIONARY"]), "methodId": "r",
                             "confidence": 0.5, "confidenceSemantics": "RULE_PRIOR_UNCALIBRATED"})
            cov |= set(range(*mm.span()))
    seeds = list(dict.fromkeys(m["surface"] for m in mentions if m["method"] in ("RULE", "STATISTICAL")
                               and len(m["surface"]) >= 4 and any(ch.isupper() for ch in m["surface"])))
    out = NLPPipeline._propagate(text, copy.deepcopy(mentions))
    got = sorted((m["start"], m["end"], m["surface"]) for m in out if m["method"] == "DOCUMENT_PROPAGATION")
    assert got == sorted(original_propagate_spans(text, copy.deepcopy(mentions), seeds))
    assert [m for m in out if m["method"] != "DOCUMENT_PROPAGATION"] == sorted(mentions, key=lambda m: (m["start"], m["end"]))


@pytest.mark.parametrize("seed", range(40))
def test_resolve_overlaps_matches_original_algorithm(seed):
    rng = random.Random(seed)
    cands = []
    for _ in range(rng.randint(0, 50)):
        a = rng.randint(0, 80)
        b = a + rng.randint(1, 15)
        cands.append(Indicator(rng.choice(["IPV4", "DOMAIN", "URL", "MD5"]), a, b, "s" * (b - a), "n",
                               rng.choice(["VALID", "AMBIGUOUS", "REJECTED"])))
    taken, _ = resolve_overlaps(list(cands))
    expected = original_resolve(sorted([c for c in cands if c.state != "REJECTED"],
                                       key=lambda c: (-(c.end - c.start), _priority(c.type), c.start)))
    assert taken == sorted(expected, key=lambda c: (c.start, c.end))


def _priority(t):
    from veritrace_b02.indicators import _PRIORITY
    return _PRIORITY.get(t, 9)


@pytest.mark.parametrize("seed", range(30))
def test_sentence_lookup_matches_linear_scan(seed):
    rng = random.Random(seed)
    pos, spans = 0, []
    for _ in range(rng.randint(1, 30)):
        pos += rng.randint(0, 3)
        end = pos + rng.randint(1, 10)
        spans.append((pos, end))
        pos = end
    starts = [a for a, _ in spans]
    for _ in range(100):
        s = rng.randint(-2, pos + 2)
        e = s + rng.randint(0, 12)
        lin = next((k for k, (a, b) in enumerate(spans) if a <= s and e <= b), None)
        assert NLPPipeline._sentence_of(spans, starts, s, e) == lin
        if lin is None:
            try:
                lin2 = next(k for k, (a, b) in enumerate(spans) if a <= s < b)
            except StopIteration:
                with pytest.raises(StopIteration):
                    NLPPipeline._sentence_containing_start(spans, starts, s)
            else:
                assert NLPPipeline._sentence_containing_start(spans, starts, s) == lin2


# ------------------------------------------------------------- golden outputs of the original implementation
def _normalized_digest(result):
    import hashlib
    r = dict(result)
    r["job"] = {k: v for k, v in r["job"].items() if k not in ("elapsedSeconds", "pipelineVersion", "recipeDigest")}
    return hashlib.sha256(json.dumps(r, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def test_golden_outputs_of_original_v0_1_0_are_reproduced():
    from make_golden import golden_cases
    golden = json.loads((ROOT / "tests" / "fixtures" / "golden_v0_1_0.json").read_text())
    assert golden["generatedBy"] == "veritrace_b02 0.1.0"
    pipes = {"NO_RESOURCES": NLPPipeline(PipelineConfig(), None, None),
             "SYNTH_GAZETTEER": NLPPipeline(PipelineConfig(use_statistical=False),
                                            GazetteerNER(SYNTH_ENTRIES, release="SYNTHETIC-TEST"), None)}
    seen = 0
    for cid, content in golden_cases():
        for cfg, pipe in pipes.items():
            assert _normalized_digest(pipe.process(content, cid, source_ref="golden")) == \
                golden["cases"][f"{cid}|{cfg}"], (cid, cfg)
            seen += 1
    assert seen == len(golden["cases"]) == 216


# ---------------------------------------------------------------------------------------- M14 behaviour
@pytest.mark.parametrize("text,mentions", [
    ("Nightjar uses the network.", [{"type": "MALWARE", "start": 0, "end": 8}]),
    ("It uses Nightjar daily.", [{"type": "MALWARE", "start": 8, "end": 16}]),
    ("APT77 and APT78 use nothing.", [{"type": "THREAT_ACTOR", "start": 0, "end": 5},
                                       {"type": "THREAT_ACTOR", "start": 10, "end": 15}]),
    ("Nightjar and Mothwing were used.", [{"type": "MALWARE", "start": 0, "end": 8},
                                          {"type": "MALWARE", "start": 13, "end": 21}]),
])
def test_cue_with_endpoints_on_one_side_only_yields_no_relation(text, mentions):
    """M14 boundary: a predicate cue with candidate endpoints on only one side never forms a relation."""
    assert extract_relations(text, (0, len(text)), mentions) == []


# ------------------------------------------------------------------------------------------- scaling bound
def test_deterministic_pipeline_scales_subquadratically():
    """Quadrupling a dense document must not cost ~16x (quadratic).

    Calibration on this workload, best of 3 runs, CPython 3.12, deterministic pipeline with the synthetic
    gazetteer: original f69b1ee took 0.191 s -> 2.071 s (ratio 10.9); the corrected code took
    0.132 s -> 0.674 s (ratio 5.1). Linear is about 4. The bound of 8 separates the two with margin for
    timing noise."""
    from workloads import dense_repeat
    pipe = NLPPipeline(PipelineConfig(use_statistical=False), GazetteerNER(SYNTH_ENTRIES, release="SYNTHETIC-TEST"))

    def best(n):
        text = dense_repeat(n)
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            pipe.process(text, "scale")
            ts.append(time.perf_counter() - t0)
        return min(ts)

    small, large = best(50_000), best(200_000)
    assert large / small < 8.0, (small, large)

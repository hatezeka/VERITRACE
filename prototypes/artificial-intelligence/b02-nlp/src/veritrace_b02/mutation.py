"""Targeted mutation checks: does the test suite detect meaningful defects?

Each mutant applies one textual change to a copy of the package in a temporary directory and runs the
relevant tests against that copy. A mutant is KILLED when the tests fail. The working tree is never
modified.

Usage: python -m veritrace_b02.mutation --python /path/to/venv/bin/python --out runs/mutation_results.json
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

MUTANTS = [
    ("M01", "indicators.py", "int(o) > 255", "int(o) > 256", "IPv4 octet bound", "tests/test_indicators.py"),
    ("M02", "indicators.py", 'len(o) > 1 and o.startswith("0")', 'len(o) > 2 and o.startswith("0")', "IPv4 leading-zero rule", "tests/test_indicators.py"),
    ("M03", "indicators.py", "1999 <= int(year) <= max_year", "1990 <= int(year) <= max_year", "CVE year lower bound", "tests/test_indicators.py"),
    ("M04", "indicators.py", 'len(seq) > 4 and seq[0] == "0"', 'len(seq) > 5 and seq[0] == "0"', "CVE sequence leading zero", "tests/test_indicators.py"),
    ("M05", "indicators.py", 'HASH_TYPES = {32: "MD5", 40: "SHA1", 64: "SHA256", 128: "SHA512"}', 'HASH_TYPES = {32: "MD5", 40: "SHA256", 64: "SHA1", 128: "SHA512"}', "hash length->type map", "tests/test_indicators.py"),
    ("M06", "indicators.py", 'if tld not in icann_tlds():', 'if False:', "TLD validation disabled", "tests/test_indicators.py"),
    ("M07", "indicators.py", 'out = re.sub(r"(?i)\\[\\s\\.\\s\\]|\\[\\.\\]|\\(\\.\\)|\\{\\.\\}|\\[dot\\]|\\(dot\\)", ".", s)', 'out = s', "refang disabled", "tests/test_indicators.py"),
    ("M08", "indicators.py", 'if index.overlaps(c.start, c.end):', 'if False:', "overlap resolution disabled", "tests/test_indicators.py"),
    ("M09", "document.py", "return 1 if o < 0x80 else 2 if o < 0x800 else 3 if o < 0x10000 else 4", "return 1 if o < 0x80 else 2 if o < 0x800 else 3", "UTF-8 width of astral chars", "tests/test_document.py tests/test_pipeline.py"),
    ("M10", "context.py", 'a.polarity = "NEGATED" if neg else "AFFIRMED"', 'a.polarity = "AFFIRMED"', "negation ignored", "tests/test_context.py tests/test_pipeline.py"),
    ("M11", "context.py", "        if m.end() <= pos_start:\n            left = m.end()", "        if False:\n            left = m.end()", "negation scope crosses clause break", "tests/test_context.py"),
    ("M12", "context.py", '        elif ben:\n            a.disposition = "BENIGN_CLAIMED"', '        elif ben:\n            a.disposition = "MALICIOUS_CLAIMED"', "benign claim flipped to malicious", "tests/test_context.py tests/test_pipeline.py"),
    ("M13", "relations.py", "subj, obj = (li, oj) if voice == \"ACTIVE\" else (oj, li)", "subj, obj = (li, oj)", "passive direction not inverted", "tests/test_relations.py"),
    ("M14", "relations.py", "            if not left or not right:\n                continue", "            if not left and not right:\n                continue", "relation without both endpoints", "tests/test_relations.py"),
    ("M15", "relations.py", "            if ri is None or _BREAK.search(text, te, mentions[ri][\"start\"]):", "            if ri is None:", "clause break ignored", "tests/test_relations.py"),
    ("M16", "pipeline.py", 'm["byteStart"], m["byteEnd"] = bs, be', 'm["byteStart"], m["byteEnd"] = bs, be + 1', "byte offset off-by-one", "tests/test_pipeline.py"),
    ("M17", "pipeline.py", 'if {"AFFIRMED", "NEGATED"} <= g["statuses"]:', 'if False:', "contradiction detection disabled", "tests/test_pipeline.py"),
    ("M18", "metrics.py", 'f = 2 * p * r / (p + r) if p + r else 0.0', 'f = (p + r) / 2', "F1 replaced by arithmetic mean", "tests/test_metrics_and_model.py"),
    ("M19", "perceptron.py", '        return prev in ("B-" + cur[2:], cur)', '        return True', "BIO constraint removed", "tests/test_metrics_and_model.py"),
    ("M20", "perceptron.py", '        if digest != expected_sha256:', '        if False:', "model digest check removed", "tests/test_metrics_and_model.py"),
    ("M21", "entities.py", '            if len(uniq) > 1:\n                reasons.append("MULTIPLE_KB_CANDIDATES")', '            if False:\n                reasons.append("MULTIPLE_KB_CANDIDATES")', "ambiguity not flagged", "tests/test_entities.py tests/test_pipeline.py"),
    ("M22", "stix_export.py", 'elif st not in ("ASSERTED", "REPORTED"):', 'elif False:', "negated relations exported to STIX", "tests/test_pipeline.py"),
    # PERF-B02-01 correction (added after the original 22; reported separately)
    ("M23", "intervals.py", "if self.cov.find(1, a, b) != -1:", "if self.cov.find(1, a, b - 1) != -1:", "coverage query misses last position", "tests/test_performance_correction.py tests/test_pipeline.py"),
    ("M24", "pipeline.py", "if a >= last_end:", "if True:", "seed occurrences may overlap (finditer semantics lost)", "tests/test_performance_correction.py tests/test_pipeline.py"),
    ("M25", "pipeline.py", "k = bisect_right(sent_starts, start) - 1\n        if k >= 0 and end <= sent_index[k][1]:", "k = bisect_left(sent_starts, start) - 1\n        if k >= 0 and end <= sent_index[k][1]:", "sentence lookup off by one at sentence start", "tests/test_performance_correction.py tests/test_pipeline.py"),
    ("M26", "pipeline.py", "lo, hi = bisect_left(starts, s), bisect_right(ends, e)", "lo, hi = bisect_left(starts, s), bisect_left(ends, e)", "indicator atoms ending at sentence end dropped", "tests/test_performance_correction.py tests/test_pipeline.py"),
]
ORIGINAL_MUTANTS = 22


def run(python: str) -> list[dict]:
    results = []
    for mid, f, old, new, desc, tests in MUTANTS:
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "pkg"
            shutil.copytree(ROOT / "src", dst / "src")
            shutil.copytree(ROOT / "tests", dst / "tests")
            shutil.copy(ROOT / "pyproject.toml", dst / "pyproject.toml")
            target = dst / "src" / "veritrace_b02" / f
            src = target.read_text()
            if src.count(old) != 1:
                results.append({"id": mid, "file": f, "description": desc, "outcome": "NOT_APPLICABLE",
                                "detail": f"pattern occurs {src.count(old)} times"})
                continue
            target.write_text(src.replace(old, new))
            p = subprocess.run([python, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *tests.split()],
                               cwd=dst, capture_output=True, text=True, timeout=600)
            last = (p.stdout.strip().splitlines() or [""])[-1]
            results.append({"id": mid, "file": f, "description": desc, "tests": tests,
                            "outcome": "KILLED" if p.returncode != 0 else "SURVIVED", "pytestSummary": last})
            print(json.dumps(results[-1]))
    return results


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--out", type=Path, default=Path("runs/mutation_results.json"))
    a = ap.parse_args(argv)
    res = run(a.python)
    killed = sum(r["outcome"] == "KILLED" for r in res)
    applicable = sum(r["outcome"] != "NOT_APPLICABLE" for r in res)
    orig = res[:ORIGINAL_MUTANTS]
    summary = {"mutants": len(res), "applicable": applicable, "killed": killed,
               "survived": [r["id"] for r in res if r["outcome"] == "SURVIVED"],
               "original22": {"applicable": sum(r["outcome"] != "NOT_APPLICABLE" for r in orig),
                              "killed": sum(r["outcome"] == "KILLED" for r in orig),
                              "survived": [r["id"] for r in orig if r["outcome"] == "SURVIVED"]},
               "results": res}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(summary, indent=1))
    print(json.dumps({k: v for k, v in summary.items() if k != "results"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

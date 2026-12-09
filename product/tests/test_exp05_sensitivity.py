"""Guards for the EXP-05 sensitivity analysis (PRB-CL-22). Descriptive analysis, not acceptance evidence."""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import exp05_missing_evidence as E  # noqa: E402
import exp05_sensitivity as S  # noqa: E402

PILOT = Path(__file__).resolve().parents[2] / "docs" / "research" / "EXP05_SYNTHETIC_PILOT"


def test_parameterizing_the_harness_leaves_the_pilot_preregistration_and_runs_unchanged():
    assert hashlib.sha256(E._canonical(E.PREREG)).hexdigest() == (PILOT / "PREREGISTRATION.sha256").read_text().strip()
    trace = {(r["seed"], r["arm"]): r for r in map(json.loads, (PILOT / "TRACES.jsonl").read_text().splitlines())}
    for arm in ("fixed", "adaptive"):
        r = E.run_arm(2001, arm)
        assert {k: r[k] for k in ("false_confirmations", "confirmed_items", "grace_window_ms", "latencies_ms")} == \
            {k: trace[(2001, arm)][k] for k in ("false_confirmations", "confirmed_items", "grace_window_ms",
                                                 "latencies_ms")}


def test_the_baseline_cell_is_the_pilot_and_other_cells_change_only_their_factor():
    base = S._job((0.02, 0.05, "adaptive-97/100", 2001))
    pilot = E.run_arm(2001, "adaptive")
    assert (base["false_confirmations"], base["grace_window_ms"]) == (pilot["false_confirmations"],
                                                                       pilot["grace_window_ms"])
    fixed = S._job((0.02, 0.05, "fixed-40000", 2001))
    assert fixed["grace_window_ms"] == 40000
    cfg, arm = S._cfg(0.05, 0.10, "adaptive-90/100")
    assert arm == "adaptive" and cfg["streams"]["p_drop"] == 0.05 and cfg["arms"]["adaptive"]["quantile"] == "90/100"
    assert E.PREREG["streams"]["p_drop"] == 0.02 and E.PREREG["arms"]["adaptive"]["quantile"] == "97/100"


def test_dominance_is_reported_when_a_fixed_window_is_no_worse_on_both_measures():
    rows = []
    for d, t in S.environments():
        for pol in S.policies():
            for s in E.PREREG["seeds"]:
                worse = pol == S.REFERENCE
                rows.append({"p_drop": d, "tail_p": t, "policy": pol, "seed": s, "confirmed_items": 10,
                             "false_confirmations": 2 if worse else 1, "false_confirmation_rate": .2 if worse else .1,
                             "recall": 1.0, "scorable_dropped": 1, "grace_window_ms": 1000,
                             "latencies_ms": [5000 if worse else 1000]})
    out = S.summarize(rows)
    assert {x["outcome"] for x in out["dominance"]} == {"DOMINATED"}
    assert out["dominance"][0]["dominating_fixed_windows_ms"] == S.FIXED_MS


def test_run_refuses_an_analysis_that_differs_from_its_preregistration(tmp_path):
    assert S.main(["prereg", "--out", str(tmp_path)]) == 0
    p = tmp_path / "SENSITIVITY_PREREGISTRATION.json"
    p.write_text(p.read_text().replace('"bootstrap_seed": 11', '"bootstrap_seed": 12'))
    assert S.main(["run", "--out", str(tmp_path)]) == 2

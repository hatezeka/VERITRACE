"""Guards for the EXP-05 synthetic pilot harness (PRB-CL-14/15)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import exp05_missing_evidence as E  # noqa: E402


def test_latency_is_measured_in_stream_time_not_epoch_time():
    """PRB-CL-15: confirmation times were epoch ms while emissions were relative ms (latencies ~1.8e12)."""
    r = E.run_arm(1001, "adaptive")
    horizon = E.PREREG["streams"]["items"] * E.PREREG["streams"]["period_ms"] + \
        E.PREREG["streams"]["horizon_after_last_emission_ms"]
    assert r["latencies_ms"] and all(0 <= x <= horizon for x in r["latencies_ms"])


def test_both_arms_see_the_same_stream_and_only_the_policy_differs():
    f, a = E.run_arm(1001, "fixed"), E.run_arm(1001, "adaptive")
    assert (f["items"], f["dropped"], f["scorable_dropped"]) == (a["items"], a["dropped"], a["scorable_dropped"])
    assert f["grace_window_ms"] == 10000 and a["grace_window_ms"] != f["grace_window_ms"]


def test_run_refuses_a_protocol_that_differs_from_the_preregistration(tmp_path):
    assert E.main(["prereg", "--out", str(tmp_path)]) == 0
    p = tmp_path / "PREREGISTRATION.json"
    p.write_text(p.read_text().replace('"p_drop": 0.02', '"p_drop": 0.03'))
    assert E.main(["run", "--out", str(tmp_path)]) == 2

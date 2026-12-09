#!/usr/bin/env python3
"""EXP-05 missing-evidence detection: adaptive vs fixed grace on the product's Engine H boundary (P26/P36).

    python3 scripts/exp05_missing_evidence.py prereg  --out DIR      # write PREREGISTRATION.json (+ SHA-256)
    python3 scripts/exp05_missing_evidence.py run     --out DIR      # run exactly the preregistered protocol

What runs. Every stream is fed through ``veritrace_soc.missing.MissingEvidenceBoundary`` (the product boundary to
Engine H, ``veritrace_c02.gaps``), with authenticated epochs, authenticated heartbeats and a qualified clock, so
the only difference between arms is the grace policy: the fixed-grace comparator (``FixedGracePolicy``) or the
canonical adaptive policy W = min(W_max, max(W_min, Q_q(delay) + margin)) (``AdaptiveGracePolicy``) estimated
from a separate validation history in which dropped items are censored.

Data. The CEIB corpus named by the protocol is not available in this laboratory. Streams are generated from a
preregistered synthetic delay/drop model with paired seeds (both arms see identical streams). The result is
therefore labelled SYNTHETIC_PILOT: it shows that the implemented model behaves as specified under that model;
it is not EXP-05 acceptance and not P36/P38 evidence.

Ground truth and scoring (preregistered). An item is DROPPED if it never arrives, otherwise DELAYED by its
sampled delay. A confirmation of item i is the first CONFIRMED_OBSERVABLE transition whose interval covers i.
  false confirmation rate = confirmed items that later arrived / confirmed items
  recall                  = confirmed dropped items / scorable dropped items
  latency                 = confirmation time - emission time, for confirmed dropped items (p95 reported)
Scorable dropped items exclude items after the last arriving item of the stream (never revealed: censored).
Decision: PASS if the paired mean reduction in false-confirmation rate (fixed - adaptive) has a 95% paired
bootstrap interval with lower bound > 0, adaptive recall is not lower than fixed by more than the non-inferiority
margin (paired mean), and adaptive latency p95 (pooled) is within the latency budget. Otherwise FAIL; a run
with no scorable dropped items is INCONCLUSIVE.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import random
import statistics
import sys
import time
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veritrace_c02 import gaps as H  # noqa: E402
from veritrace_soc.missing import MissingEvidenceBoundary, StreamConfig  # noqa: E402
from veritrace_soc.model import Actor  # noqa: E402

PREREG = {
    "experiment": "EXP-05",
    "label": "SYNTHETIC_PILOT",
    "protocol": "docs/research/SCIENTIFIC_EXPERIMENTS.md#EXP-05",
    "engine": "veritrace_c02.gaps (Engine H) via veritrace_soc.missing.MissingEvidenceBoundary",
    "data": "synthetic; CEIB unavailable",
    "streams": {"items": 2000, "period_ms": 1000, "p_drop": 0.02,
                "delay_model": {"base": {"p": 0.93, "lognormal_median_ms": 300, "sigma": 0.6},
                                "tail": {"p": 0.05, "uniform_ms": [5000, 40000]}},
                "heartbeat": {"interval_ms": 1000, "slack_ms": 500, "clock_uncertainty_ms": 100},
                "evaluation_tick_ms": 500, "horizon_after_last_emission_ms": 120000},
    "validation_history": {"samples": 500, "censor_horizon_ms": 60000},
    "arms": {"fixed": {"window_ms": 10000},
             "adaptive": {"quantile": "97/100", "w_min_ms": 1000, "w_max_ms": 60000, "clock_margin_ms": 500}},
    "seeds": list(range(2001, 2031)),
    "design_disclosure": ("Before preregistration one smoke run (seed 1001, not in the scored seeds) showed that "
                          "q = 0.99 always lands on a censored validation sample when 2% of items are dropped, which "
                          "makes the adaptive arm equal to W_max by construction. q was set to 0.97 and the scored "
                          "seeds moved to 2001-2030 before any scored run."),
    "decision": {"bootstrap_resamples": 10000, "bootstrap_seed": 7, "confidence": 0.95,
                 "recall_noninferiority_margin": 0.02, "latency_budget_p95_ms": 60000},
}

T0 = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
T0_MS = int(T0.timestamp() * 1000)
ACTOR = Actor("00000000-0000-4000-8000-0000000000e5", "00000000-0000-4000-8000-000000000005",
              ("ACT-CUSTODIAN", "ACT-WORKER"))


class _NoAudit:
    def append(self, **_):
        pass


def _delay(rng: random.Random, model: dict, cfg: dict = PREREG) -> int | None:
    u = rng.random()
    if u < cfg["streams"]["p_drop"]:
        return None
    if u < cfg["streams"]["p_drop"] + model["tail"]["p"]:
        lo, hi = model["tail"]["uniform_ms"]
        return rng.randint(lo, hi)
    b = model["base"]
    return int(math.exp(math.log(b["lognormal_median_ms"]) + b["sigma"] * rng.gauss(0, 1)))


def _stream(seed: int, cfg: dict = PREREG) -> list[tuple[int, int, int | None]]:
    rng = random.Random(seed)
    s = cfg["streams"]
    return [(i, i * s["period_ms"], _delay(rng, s["delay_model"], cfg)) for i in range(1, s["items"] + 1)]


def _history(seed: int, cfg: dict = PREREG) -> list[H.DelaySample]:
    rng = random.Random(seed * 7919 + 1)
    v, model = cfg["validation_history"], cfg["streams"]["delay_model"]
    out = []
    for _ in range(v["samples"]):
        d = _delay(rng, model, cfg)
        out.append(H.DelaySample(v["censor_horizon_ms"], True) if d is None or d > v["censor_horizon_ms"]
                   else H.DelaySample(d))
    return out


def _policy(arm: str, cfg: dict = PREREG):
    a = cfg["arms"][arm]
    if arm == "fixed":
        return H.FixedGracePolicy(a["window_ms"], "exp05-fixed")
    return H.AdaptiveGracePolicy(a["w_min_ms"], a["w_max_ms"], Fraction(a["quantile"]), a["clock_margin_ms"],
                                 "exp05-adaptive")


def run_arm(seed: int, arm: str, cfg: dict = PREREG) -> dict:
    """One stream through Engine H. ``cfg`` defaults to the pilot preregistration; the sensitivity analysis
    (exp05_sensitivity.py) passes its own preregistered cells."""
    s = cfg["streams"]
    b = MissingEvidenceBoundary(_NoAudit(), max_open_gaps_per_epoch=100_000)
    src, stream, epoch = "exp05", f"s{seed}", f"e{seed}"
    hb = s["heartbeat"]
    b.configure_stream(ACTOR, StreamConfig(ACTOR.tenant_id, src, stream, "1", True,
                                           (hb["interval_ms"], hb["slack_ms"], hb["clock_uncertainty_ms"]),
                                           _policy(arm, cfg), True), correlation_id="exp05")
    b.register_epoch(ACTOR, source_id=src, stream_id=stream, epoch=epoch, authenticated=True, start_sequence=1,
                     basis_ref=f"exp05-epoch-{seed}", correlation_id="exp05")
    for sample in _history(seed, cfg):
        b.record_delay_sample(ACTOR, source_id=src, stream_id=stream, delay_ms=sample.delay, censored=sample.censored)
    items = _stream(seed, cfg)
    arrivals = sorted((emit + d, i) for i, emit, d in items if d is not None)
    last_emit = items[-1][1]
    end = last_emit + s["horizon_after_last_emission_ms"]
    when = lambda ms: T0 + dt.timedelta(milliseconds=ms)  # noqa: E731
    confirmed_at: dict[int, int] = {}
    reopened = 0
    a_idx, t = 0, 0
    next_hb = 0
    while t <= end:
        while next_hb <= t:
            b.heartbeat(ACTOR, source_id=src, stream_id=stream, epoch=epoch, receipt_time=when(next_hb),
                        heartbeat_id=f"hb-{next_hb}", authenticated=True)
            next_hb += hb["interval_ms"]
        while a_idx < len(arrivals) and arrivals[a_idx][0] <= t:
            at, i = arrivals[a_idx]
            r = b.observe(ACTOR, source_id=src, stream_id=stream, epoch=epoch, sequence=i, evidence_id=f"ev-{i}",
                          digest_hex=hashlib.sha256(f"{seed}:{i}".encode()).digest(), receipt_time=when(at),
                          observation_id=f"obs-{seed}-{i}")
            reopened += sum(1 for x in r["transitions"] if x["to"] == "REOPENED")
            a_idx += 1
        for x in b.evaluate(ACTOR, when(t)):
            if x["to"] == "CONFIRMED_OBSERVABLE":
                lo, hi = x["basis"]["interval"]
                for k in range(lo, hi + 1):
                    # PRB-CL-15: Engine H reports epoch milliseconds; emission times are relative to T0.
                    confirmed_at.setdefault(k, x["at_ms"] - T0_MS)
        t += s["evaluation_tick_ms"]
    dropped = {i for i, _e, d in items if d is None}
    last_arrived = max((i for i, _e, d in items if d is not None), default=0)
    scorable = {i for i in dropped if i < last_arrived}
    emit = {i: e for i, e, _d in items}
    confirmed = set(confirmed_at)
    false_conf = confirmed - dropped
    true_conf = confirmed & scorable
    lat = sorted(confirmed_at[i] - emit[i] for i in true_conf)
    return {"seed": seed, "arm": arm, "items": len(items), "dropped": len(dropped), "scorable_dropped": len(scorable),
            "confirmed_items": len(confirmed), "false_confirmations": len(false_conf), "reopened_transitions": reopened,
            "false_confirmation_rate": len(false_conf) / len(confirmed) if confirmed else 0.0,
            "recall": len(true_conf) / len(scorable) if scorable else None, "latencies_ms": lat,
            "grace_window_ms": _policy(arm, cfg).decide(_history(seed, cfg)).window}


def _p95(xs):
    if not xs:
        return None
    xs = sorted(xs)
    return xs[max(1, math.ceil(0.95 * len(xs))) - 1]


def _paired_ci(diffs, resamples, seed, conf):
    rng = random.Random(seed)
    n = len(diffs)
    means = sorted(statistics.fmean(rng.choice(diffs) for _ in range(n)) for _ in range(resamples))
    lo = means[int((1 - conf) / 2 * resamples)]
    hi = means[int((1 + conf) / 2 * resamples) - 1]
    return statistics.fmean(diffs), lo, hi


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def cmd_prereg(out: Path) -> int:
    out.mkdir(parents=True, exist_ok=True)
    body = _canonical(PREREG)
    (out / "PREREGISTRATION.json").write_bytes(json.dumps(PREREG, indent=2, sort_keys=True).encode() + b"\n")
    (out / "PREREGISTRATION.sha256").write_text(hashlib.sha256(body).hexdigest() + "\n")
    print("preregistered", hashlib.sha256(body).hexdigest())
    return 0


def cmd_run(out: Path) -> int:
    reg = json.loads((out / "PREREGISTRATION.json").read_text())
    if _canonical(reg) != _canonical(PREREG) or hashlib.sha256(_canonical(reg)).hexdigest() != \
            (out / "PREREGISTRATION.sha256").read_text().strip():
        print("refusing: the protocol differs from the preregistration", file=sys.stderr)
        return 2
    started = time.time()
    runs = [run_arm(seed, arm) for seed in PREREG["seeds"] for arm in ("fixed", "adaptive")]
    by = {(r["seed"], r["arm"]): r for r in runs}
    d = PREREG["decision"]
    seeds = PREREG["seeds"]
    fcr_diff = [by[(s, "fixed")]["false_confirmation_rate"] - by[(s, "adaptive")]["false_confirmation_rate"]
                for s in seeds]
    rec_pairs = [(by[(s, "fixed")]["recall"], by[(s, "adaptive")]["recall"]) for s in seeds
                 if by[(s, "fixed")]["recall"] is not None and by[(s, "adaptive")]["recall"] is not None]
    summary = {"arm": {}}
    for arm in ("fixed", "adaptive"):
        rs = [by[(s, arm)] for s in seeds]
        lat = [x for r in rs for x in r["latencies_ms"]]
        recalls = [r["recall"] for r in rs if r["recall"] is not None]
        summary["arm"][arm] = {
            "false_confirmation_rate_mean": statistics.fmean(r["false_confirmation_rate"] for r in rs),
            "recall_mean": statistics.fmean(recalls) if recalls else None,
            "latency_p95_ms": _p95(lat), "latency_median_ms": statistics.median(lat) if lat else None,
            "confirmed_items": sum(r["confirmed_items"] for r in rs),
            "false_confirmations": sum(r["false_confirmations"] for r in rs),
            "grace_window_ms_by_seed": [r["grace_window_ms"] for r in rs]}
    if not rec_pairs:
        verdict, reasons = "INCONCLUSIVE", ["NO_SCORABLE_DROPPED_ITEMS"]
    else:
        mean, lo, hi = _paired_ci(fcr_diff, d["bootstrap_resamples"], d["bootstrap_seed"], d["confidence"])
        rec_diff = statistics.fmean(a - f for f, a in rec_pairs)
        p95 = summary["arm"]["adaptive"]["latency_p95_ms"]
        summary["paired"] = {"false_confirmation_reduction_mean": mean, "ci95": [lo, hi],
                             "recall_difference_adaptive_minus_fixed_mean": rec_diff}
        reasons = []
        if not lo > 0:
            reasons.append("FALSE_CONFIRMATION_REDUCTION_NOT_ESTABLISHED")
        if rec_diff < -d["recall_noninferiority_margin"]:
            reasons.append("RECALL_INFERIOR")
        if p95 is None or p95 > d["latency_budget_p95_ms"]:
            reasons.append("LATENCY_BUDGET_EXCEEDED")
        verdict = "PASS" if not reasons else "FAIL"
    result = {"experiment": "EXP-05", "label": "SYNTHETIC_PILOT", "verdict": verdict, "reasons": reasons,
              "preregistration_sha256": hashlib.sha256(_canonical(PREREG)).hexdigest(), "summary": summary,
              "not_acceptance_evidence": "Synthetic data (CEIB unavailable); AI-run; not P36 or P38 evidence.",
              "runtime_s": round(time.time() - started, 1)}
    (out / "RESULTS.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    with (out / "TRACES.jsonl").open("w") as fh:  # per-run labels and measures retained (validity: censoring)
        for r in runs:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    print(json.dumps({k: result[k] for k in ("verdict", "reasons")}), json.dumps(summary.get("paired")))
    return 0 if verdict != "FAIL" else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=("prereg", "run"))
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    return cmd_prereg(a.out) if a.command == "prereg" else cmd_run(a.out)


if __name__ == "__main__":
    sys.exit(main())

"""SOC-CTI.01 bounded performance measurement (laboratory reference implementation; not SLAs).

Usage: PYTHONPATH=src python3 scripts/soc_cti_performance.py [out.json] [--scale 1.0]
Synthetic data only (RFC 5737 addresses, RFC 2606 domains). Exit 1 if a recorded bound is exceeded.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import platform
import random
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests" / "soc"))

from soc_fixtures import (RULE_BRUTE, RULE_FAIL, RULE_INTEGRITY, T0, TA, actors, activate_rule,  # noqa: E402
                          configure_stream, heartbeats, payload, profile, raw)

from veritrace_soc.bcbcti import TAXII_MEDIA, HttpObservation, classify_status  # noqa: E402
from veritrace_soc.service import SocCti  # noqa: E402
from veritrace_soc.stix import admit_object  # noqa: E402

# Upper bounds (seconds) for this reference implementation on the qualification host. Exceeding one fails.
BOUNDS = {"ingest_p95_s": 0.050, "stix_admit_p95_s": 0.005, "cti_lookup_p95_s": 0.0005,
          "engine_h_observe_p95_s": 0.002, "engine_h_evaluate_total_s": 5.0, "status_classify_p95_s": 0.002,
          "event_query_p95_s": 0.250}


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def summary(xs):
    return {"n": len(xs), "p50_s": round(pct(xs, .5), 6), "p95_s": round(pct(xs, .95), 6),
            "max_s": round(max(xs), 6), "mean_s": round(statistics.fmean(xs), 6), "total_s": round(sum(xs), 4)}


def indicator(i: int) -> dict:
    return {"type": "indicator", "spec_version": "2.1",
            "id": f"indicator--{hashlib.md5(str(i).encode()).hexdigest()[:8]}-17d4-4cbf-938f-98ee46b3cd3f",
            "created": "2026-11-30T00:00:00.000Z", "modified": "2026-11-30T00:00:00.000Z",
            "pattern": f"[ipv4-addr:value = '198.51.{i // 250}.{i % 250}']", "pattern_type": "stix",
            "valid_from": "2026-11-30T00:00:00.000Z", "confidence": 50}


def main(argv: list[str]) -> int:
    out = Path(argv[1]) if len(argv) > 1 and not argv[1].startswith("--") else None
    scale = float(argv[argv.index("--scale") + 1]) if "--scale" in argv else 1.0
    n_events, n_ind, n_obs = int(2000 * scale), int(1000 * scale), int(20000 * scale)
    rng = random.Random(0x50C)
    now = [T0]
    p = SocCti(clock=lambda: now[0])
    a = actors(TA)
    p.events.register_profile(a["mgr"], profile(), correlation_id="perf")
    configure_stream(p, a)
    for r in (RULE_FAIL, RULE_BRUTE, RULE_INTEGRITY):
        activate_rule(p, a, r)
    p.cti.create_collection(a["cti"], collection_id="perf", name="perf", classification="TLP:AMBER",
                            correlation_id="perf")
    res: dict = {}
    # STIX admission
    lat = []
    objs = [indicator(i) for i in range(n_ind)]
    for o in objs:
        t = time.perf_counter()
        admit_object(o)
        lat.append(time.perf_counter() - t)
    res["stix_admit"] = summary(lat)
    # CTI receive + activate
    t0 = time.perf_counter()
    for k in range(0, n_ind, 100):
        r = p.cti.receive(a["cti"], collection_id="perf", envelope=json.dumps({"objects": objs[k:k + 100]}).encode(),
                          source_id="feed", assertion_kind="REPORTED_INDICATOR", correlation_id="perf")
        for it in r["items"]:
            p.cti.activate(a["cus"], it["key"], policy_ref="perf", reason="perf", expected_revision=1,
                           correlation_id="perf")
    res["cti_receive_activate_total_s"] = round(time.perf_counter() - t0, 4)
    lat = []
    for _ in range(20000):
        i = rng.randrange(n_ind)
        t = time.perf_counter()
        p.cti.candidates(TA, "ipv4-addr", f"198.51.{i // 250}.{i % 250}")
        lat.append(time.perf_counter() - t)
    res["cti_lookup"] = summary(lat)
    # event pipeline: normalize -> Engine H -> 3 rules -> dedup alerts -> CTI correlation
    heartbeats(p, a, T0, max(1, n_events // 60 + 2), every_s=30)
    lat = []
    for i in range(n_events):
        ts = T0 + dt.timedelta(seconds=i)
        now[0] = ts
        ip = f"198.51.{(i % n_ind) // 250}.{(i % n_ind) % 250}" if i % 10 == 0 else "192.0.2.7"
        body = payload(ts, i, user=f"u{i % 37}", ip=ip, integrity="INVALID" if i % 97 == 0 else "VALID")
        t = time.perf_counter()
        p.events.ingest(a["wk"], raw(TA, f"o{i}", ts, body), correlation_id="perf")
        lat.append(time.perf_counter() - t)
    res["ingest_pipeline"] = summary(lat)
    res["pipeline_counts"] = {k: v for k, v in p.repo.table_sizes().items()}
    # query
    lat = []
    for _ in range(50):
        s = T0 + dt.timedelta(seconds=rng.randrange(max(1, n_events)))
        t = time.perf_counter()
        p.events.query(a["an"], start=s, end=s + dt.timedelta(minutes=30), filters={"user.name": "u3"}, limit=50)
        lat.append(time.perf_counter() - t)
    res["event_query"] = summary(lat)
    # Engine H boundary at volume (separate stream, 5% reordering, 1% drops)
    configure_stream(p, a, source="src-volume")
    seqs = [k for k in range(n_obs) if rng.random() > 0.01]
    for k in range(0, len(seqs) - 1, 20):
        if rng.random() < 0.05:
            seqs[k], seqs[k + 1] = seqs[k + 1], seqs[k]
    lat = []
    for i, k in enumerate(seqs):
        t = time.perf_counter()
        p.gaps.observe(a["wk"], source_id="src-volume", stream_id="s1", epoch="e1", sequence=k, evidence_id=f"v{k}",
                       digest_hex=hashlib.sha256(str(k).encode()).hexdigest(),
                       receipt_time=T0 + dt.timedelta(milliseconds=i), observation_id=f"vo{k}")
        lat.append(time.perf_counter() - t)
    res["engine_h_observe"] = summary(lat)
    t = time.perf_counter()
    trans = p.gaps.evaluate(a["wk"], T0 + dt.timedelta(hours=2))
    res["engine_h_evaluate_total_s"] = round(time.perf_counter() - t, 4)
    res["engine_h_transitions"] = len(trans)
    # status classification
    doc = json.dumps({"id": "s", "status": "complete", "total_count": 50, "success_count": 50, "failure_count": 0,
                      "pending_count": 0, "successes": [{"id": f"indicator--{i}", "version": "v"} for i in range(50)]
                      }).encode()
    exp = [(f"indicator--{i}", "v") for i in range(50)]
    lat = []
    for _ in range(5000):
        t = time.perf_counter()
        classify_status(HttpObservation("GET", "u", 200, {"content-type": TAXII_MEDIA}, doc, "", ""), exp)
        lat.append(time.perf_counter() - t)
    res["status_classify"] = summary(lat)
    checks = {"ingest_p95_s": res["ingest_pipeline"]["p95_s"], "stix_admit_p95_s": res["stix_admit"]["p95_s"],
              "cti_lookup_p95_s": res["cti_lookup"]["p95_s"], "engine_h_observe_p95_s": res["engine_h_observe"]["p95_s"],
              "engine_h_evaluate_total_s": res["engine_h_evaluate_total_s"],
              "status_classify_p95_s": res["status_classify"]["p95_s"], "event_query_p95_s": res["event_query"]["p95_s"]}
    failures = {k: v for k, v in checks.items() if v > BOUNDS[k]}
    report = {"schema": "veritrace.soc-cti.performance/1", "scale": scale,
              "host": {"python": platform.python_version(), "machine": platform.machine(),
                       "system": platform.system()},
              "sizes": {"events": n_events, "indicators": n_ind, "engine_h_observations": len(seqs)},
              "results": res, "bounds": BOUNDS, "checks": checks, "failures": failures,
              "note": "In-memory reference implementation, single process. Bounds are regression guards, not SLAs; "
                      "the event query is an O(n) scan here and needs the indexed schema in production."}
    text = json.dumps(report, indent=2, sort_keys=True)
    if out:
        out.write_text(text + "\n")
    print(text)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

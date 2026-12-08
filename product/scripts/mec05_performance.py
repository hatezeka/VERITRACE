"""MEC05 bounded performance measurements (isolated laboratory; not production requirements).

    PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 scripts/mec05_performance.py --credentials FILE --out FILE

Runs service-level workloads against the running laboratory database (real PostgreSQL, FORCE RLS, audit chain)
with synthetic evidence generated at run time. Reports latency percentiles, throughput, Python peak allocation
(tracemalloc), process max RSS and every failure. No Registry or chain write is performed by these workloads.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import resource
import statistics
import subprocess
import threading
import time
import tracemalloc
import uuid
from pathlib import Path


def pct(xs, p):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))] * 1000, 3) if xs else None


def summarize(name, definition, lat, wall, failures, extra=None):
    out = {"workload": name, "definition": definition, "operations": len(lat), "failures": failures,
           "latency_ms": {"p50": pct(lat, 50), "p95": pct(lat, 95), "max": pct(lat, 100),
                          "mean": round(statistics.mean(lat) * 1000, 3) if lat else None},
           "throughput_ops_per_s": round(len(lat) / wall, 2) if wall else None, "wall_s": round(wall, 3)}
    out.update(extra or {})
    print(json.dumps({k: out[k] for k in ("workload", "operations", "failures", "latency_ms", "throughput_ops_per_s")}))
    return out


def measured(fn):
    tracemalloc.start()
    t0 = time.perf_counter()
    res = fn()
    wall = time.perf_counter() - t0
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    res["wall_s"] = round(wall, 3)
    res["python_peak_alloc_mib"] = round(peak / 2**20, 2)
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--credentials", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--scale", type=int, default=1)
    a = ap.parse_args()
    from veritrace.api import Services
    from veritrace.config import load_settings
    from veritrace.evidence import IntakeRequest
    from veritrace.provenance import budget_from
    creds = json.loads(a.credentials.read_text())
    s = Services(load_settings())
    pw = lambda u: creds["tenants"]["lab-alpha"]["principals"][u]["password"]  # noqa: E731
    who = {u: s.identity.login("lab-alpha", u, pw(u), correlation_id="perf")[1]
           for u in ("forensic", "custodian", "custodian-2", "auditor")}
    f, c1, c2 = who["forensic"], who["custodian"], who["custodian-2"]
    results = []

    def ingest(n, size):
        ids = []
        for _ in range(n):
            w = s.store.writer(1 << 24)
            w.write(os.urandom(size))
            r = s.evidence.accept(f, IntakeRequest("perf-host", uuid.uuid4().hex[:16], "application/octet-stream",
                                                   None, None), w.finish(), correlation_id="perf")
            ids.append(r["evidence_id"])
        while s.worker.run_once():
            pass
        return ids

    n_ev = 20 * a.scale
    evid = ingest(n_ev, 64 * 1024)

    # W1/W3: examination with evidence association, then runs over all inputs
    def w_assoc():
        x = s.forensics.create(f, title="perf", purpose="perf", idempotency_key=uuid.uuid4().hex, correlation_id="p")
        lat, fails = [], 0
        t0 = time.perf_counter()
        for e in evid:
            t = time.perf_counter()
            try:
                s.forensics.add_evidence(f, x["examination_id"], evidence_id=e, correlation_id="p")
            except Exception:  # noqa: BLE001
                fails += 1
            lat.append(time.perf_counter() - t)
        w_assoc.xid = x["examination_id"]
        return summarize("W3 evidence association", f"associate {n_ev} evidence items (64 KiB) with one examination",
                         lat, time.perf_counter() - t0, fails)
    results.append(measured(w_assoc))
    xid = w_assoc.xid
    s.forensics.transition(f, xid, to_status="RUNNING", expected_revision=1, reason=None, correlation_id="p")

    def w_runs():
        lat, fails = [], 0
        t0 = time.perf_counter()
        for _ in range(5):
            t = time.perf_counter()
            try:
                s.forensics.run(f, xid, correlation_id="p")
            except Exception:  # noqa: BLE001
                fails += 1
            lat.append(time.perf_counter() - t)
        wall = time.perf_counter() - t0
        return summarize("W1 forensic record processing", f"5 runs of veritrace.examine/v1 over {n_ev} x 64 KiB inputs "
                         "(hash, type, statistics, manifest and signature check, observations, report artifact, provenance)",
                         lat, wall, fails, {"evidence_per_s": round(5 * n_ev / wall, 1)})
    results.append(measured(w_runs))

    def w_detail():
        lat, t0 = [], time.perf_counter()
        for _ in range(50):
            t = time.perf_counter()
            s.forensics.detail(f, xid)
            lat.append(time.perf_counter() - t)
        return summarize("W2 case retrieval", "50 examination detail reads (scope, runs, findings, derived, history)",
                         lat, time.perf_counter() - t0, 0)
    results.append(measured(w_detail))

    # W4/W5: provenance insertion and traversal
    n_chain = 300 * a.scale
    with s.db.tenant_tx(f.tenant_id) as t:
        nodes = [s.provenance.ensure_node(t, f.tenant_id, f.principal_id, "DERIVED", f"perf-{uuid.uuid4()}", 1,
                                          digest=os.urandom(32)) for _ in range(n_chain + 1)]

    def w_insert():
        lat, fails, t0 = [], 0, time.perf_counter()
        for x, y in zip(nodes, nodes[1:]):
            t = time.perf_counter()
            try:
                with s.db.tenant_tx(f.tenant_id) as tx:
                    s.provenance.append_edge(tx, f.tenant_id, f.principal_id, "derived_from", x, y, correlation_id="p")
            except Exception:  # noqa: BLE001
                fails += 1
            lat.append(time.perf_counter() - t)
        return summarize("W4 provenance graph insertion", f"{n_chain} derived_from edges appended to one growing chain "
                         "(each with an atomic cycle check over the reachable region)", lat, time.perf_counter() - t0, fails)
    results.append(measured(w_insert))

    def w_cycle():
        lat, refused, t0 = [], 0, time.perf_counter()
        for i in range(10):
            t = time.perf_counter()
            try:
                with s.db.tenant_tx(f.tenant_id) as tx:
                    s.provenance.append_edge(tx, f.tenant_id, f.principal_id, "derived_from", nodes[-1 - i], nodes[0],
                                             correlation_id="p")
            except Exception:  # noqa: BLE001 - expected FORBIDDEN_CYCLE refusals
                refused += 1
            lat.append(time.perf_counter() - t)
        return summarize("W4b cycle refusal on a long chain", f"10 cycle-closing edges against the {n_chain}-edge chain",
                         lat, time.perf_counter() - t0, 10 - refused, {"refused": refused})
    results.append(measured(w_cycle))

    def w_traverse():
        lat, t0, comp = [], time.perf_counter(), set()
        for _ in range(20):
            t = time.perf_counter()
            pj = s.provenance.projection(f.tenant_id, nodes[0], edge_types=["derived_from"], direction="forward",
                                         budget=budget_from({"max_depth": "64", "max_nodes": "5000"}))
            lat.append(time.perf_counter() - t)
            comp.add((pj["completeness"], len(pj["nodes"])))
        return summarize("W5 provenance traversal", "20 bounded projections from the chain head (depth 64)",
                         lat, time.perf_counter() - t0, 0, {"result": sorted(comp)})
    results.append(measured(w_traverse))

    # W6/W7: custody transitions and concurrent competing records
    cust_ev = ingest(25 * a.scale, 1024)

    def w_custody():
        lat, fails, t0 = [], 0, time.perf_counter()
        for e in cust_ev:
            for step in ("propose", "decide", "record"):
                t = time.perf_counter()
                try:
                    if step == "propose":
                        aid = s.custody.propose(c1, e, kind="ESTABLISH", expected_predecessor_id=None,
                                                reason="performance measurement", idempotency_key=uuid.uuid4().hex,
                                                correlation_id="p")["action_id"]
                    elif step == "decide":
                        s.custody.decide(c2, aid, decision="APPROVED", reason="performance approval",
                                         valid_until=None, correlation_id="p")
                    else:
                        s.custody.record(c1, aid, correlation_id="p")
                except Exception:  # noqa: BLE001
                    fails += 1
                lat.append(time.perf_counter() - t)
        return summarize("W6 custody transitions", f"{len(cust_ev)} items x (propose, approve, record) under SM-07 "
                         "with integrity re-hash and provenance linkage", lat, time.perf_counter() - t0, fails)
    results.append(measured(w_custody))

    def w_concurrent():
        lat, outcomes, t0 = [], {"RECORDED": 0, "CONFLICT": 0, "ERROR": 0}, time.perf_counter()
        lock = threading.Lock()
        for e in cust_ev[:5]:
            head = s.custody.timeline(c1, e)["head"]["action_id"]
            acts = []
            for i in range(8):
                x = s.custody.propose(c1, e, kind="STORAGE_ASSIGNMENT", expected_predecessor_id=head,
                                      storage_location=f"shelf-{i}", reason="concurrency measurement",
                                      idempotency_key=uuid.uuid4().hex, correlation_id="p")
                s.custody.decide(c2, x["action_id"], decision="APPROVED", reason="concurrency approval",
                                 valid_until=None, correlation_id="p")
                acts.append(x["action_id"])
            barrier = threading.Barrier(len(acts))

            def go(aid):
                barrier.wait()
                t = time.perf_counter()
                try:
                    r = s.custody.record(c1, aid, correlation_id="p")["state"]
                except Exception as ex:  # noqa: BLE001
                    r = "CONFLICT" if getattr(ex, "status", 0) == 409 else "ERROR"
                with lock:
                    lat.append(time.perf_counter() - t)
                    outcomes[r if r in outcomes else "ERROR"] += 1
            ths = [threading.Thread(target=go, args=(x,)) for x in acts]
            [th.start() for th in ths]
            [th.join(120) for th in ths]
        return summarize("W7 concurrent custody requests", "5 rounds x 8 approved competing successors of one head "
                         "recorded simultaneously", lat, time.perf_counter() - t0, outcomes["ERROR"],
                         {"outcomes": outcomes, "invariant": "exactly one RECORDED per round"})
    results.append(measured(w_concurrent))

    def w_audit():
        lat, t0 = [], time.perf_counter()
        for _ in range(30):
            t = time.perf_counter()
            with s.db.tenant_tx(f.tenant_id) as tx:
                tx.q("SELECT seq FROM vt.audit WHERE left(action, 8) = 'custody.' ORDER BY seq DESC LIMIT 200")
            lat.append(time.perf_counter() - t)
        with s.db.tenant_tx(f.tenant_id) as tx:
            n = tx.one("SELECT count(*) AS n FROM vt.audit")["n"]
            t = time.perf_counter()
            from veritrace import audit as A
            ok = A.verify_chain(tx, f.tenant_id)["valid"]
            chain_s = time.perf_counter() - t
        return summarize("W8 audit retrieval", "30 filtered audit projections (custody prefix, 200 rows) plus one full "
                         "hash-chain verification", lat, time.perf_counter() - t0, 0,
                         {"audit_entries": n, "chain_verification_s": round(chain_s, 3), "chain_valid": ok})
    results.append(measured(w_audit))

    def w_packages():
        lat, fails, t0 = [], 0, time.perf_counter()
        for e in evid[:10]:
            t = time.perf_counter()
            try:
                s.packages.create(c1, e, correlation_id="p")
            except Exception:  # noqa: BLE001
                fails += 1
            lat.append(time.perf_counter() - t)
        return summarize("W9 verification-package generation", "10 signed v1 packages (64 KiB originals)",
                         lat, time.perf_counter() - t0, fails)
    results.append(measured(w_packages))

    def _cmd(c):
        try:
            return subprocess.run(c, capture_output=True, text=True, timeout=10).stdout.strip()
        except Exception:  # noqa: BLE001
            return None
    cpu = next((ln.split(":", 1)[1].strip() for ln in open("/proc/cpuinfo") if ln.startswith("model name")), None)
    with s.db.tx() as t:
        pg = t.one("SELECT version() AS v")["v"]
    doc = {"schema": "veritrace.mec05.performance-results/1", "scope": "isolated laboratory measurements; not production "
           "performance requirements (none are approved)",
           "environment": {"python": platform.python_version(), "platform": platform.platform(), "cpu": cpu,
                           "cpu_count": os.cpu_count(), "postgresql": pg, "db_pool_size": s.settings.db_pool_size,
                           "process_max_rss_mib": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)},
           "workloads": results,
           "failures_total": sum(r["failures"] for r in results)}
    a.out.write_text(json.dumps(doc, indent=2))
    s.db.close()
    return 0 if doc["failures_total"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

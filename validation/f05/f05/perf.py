"""Bounded performance and recovery measurements (EXP-12, BB-18, BB-11 restore part, SC-16).

Every workload is bounded (fixed request counts, fixed concurrency, bounded payloads) and runs only against the
isolated evaluator laboratory. Nothing is judged against an SLA, RPO or RTO: none is approved, so latency and
recovery numbers are reported as measurements with their host context and percentiles are nearest-rank (D03).
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

from .client import Client

ENVELOPE = {
    "intake": {"concurrency": [1, 4, 8], "requests_per_level": 60, "payload_bytes": [1024, 65536]},
    "read_detail": {"concurrency": [1, 8], "requests_per_level": 100},
    "login": {"concurrency": [1, 4], "requests_per_level": 12},
    "commitments": {"serial": 10},
    "verifier_cli": {"packages": 5},
}


def pct(values, p):
    from veritrace_d03.bench import percentile  # D03 nearest-rank
    return percentile(values, p)


def summary(lat_ms: list[float], errors: int, wall_s: float, n: int) -> dict:
    ok = sorted(lat_ms)
    return {"n": n, "ok": len(ok), "errors": errors, "error_rate": round(errors / n, 4) if n else None,
            "p50_ms": _r(pct(ok, 50)), "p95_ms": _r(pct(ok, 95)), "p99_ms": _r(pct(ok, 99)), "max_ms": _r(max(ok) if ok else None),
            "throughput_rps": round(len(ok) / wall_s, 2) if wall_s > 0 else None, "wall_s": round(wall_s, 3)}


def _r(x):
    return None if x is None else round(x, 2)


def rss_kb(pids: list[int]) -> dict:
    out = {}
    for p in pids:
        try:
            st = Path(f"/proc/{p}/status").read_text()
            out[p] = {k: int(ln.split()[1]) for ln in st.splitlines() for k in ("VmRSS", "VmHWM") if ln.startswith(k + ":")}
        except OSError:
            pass
    return out


def closed_loop(fn, concurrency: int, n: int):
    lat, err = [], 0
    t0 = time.perf_counter()
    with cf.ThreadPoolExecutor(concurrency) as ex:
        for ok, ms in ex.map(lambda i: fn(i), range(n)):
            if ok:
                lat.append(ms)
            else:
                err += 1
    return summary(lat, err, time.perf_counter() - t0, n)


def run_performance(ctx, lab) -> dict:
    gen = ctx.holdout.gen("PERF")
    res = {"envelope": ENVELOPE, "host": "ephemeral 2-vCPU cloud workspace; app, PostgreSQL, TEST DOUBLE and load "
           "generator share the host (results are host-specific, not capacity claims)", "workloads": {}}
    pids = lab.app_pids()
    res["rss_before_kb"] = rss_kb(pids)
    tok_f, tok_c = ctx.tok("forensic"), ctx.tok("custodian")
    created = []

    for size in ENVELOPE["intake"]["payload_bytes"]:
        for conc in ENVELOPE["intake"]["concurrency"]:
            blobs = [gen.blob(size) for _ in range(ENVELOPE["intake"]["requests_per_level"])]
            keys = ["f05p-" + gen.token() for _ in blobs]  # generated before the threads start

            def one(i, blobs=blobs, keys=keys):
                c = Client()
                r = c.raw("POST", f"/api/v1/evidence?source_id=perf-{size}-{conc}&media_type=application/octet-stream",
                          token=tok_f, body=blobs[i], headers={"Idempotency-Key": keys[i]})
                if r.status == 201:
                    created.append((r.json()["evidence_id"], time.time()))
                return r.status == 201, r.ms
            res["workloads"][f"intake/{size}B/c{conc}"] = closed_loop(one, conc, len(blobs))
    ids = [e for e, _ in created]
    for conc in ENVELOPE["read_detail"]["concurrency"]:
        def rd(i):
            r = Client().call("GET", f"/api/v1/evidence/{ids[i % len(ids)]}", tok_c)
            return r.status == 200, r.ms
        res["workloads"][f"read_detail/c{conc}"] = closed_loop(rd, conc, ENVELOPE["read_detail"]["requests_per_level"])
    pw = ctx.creds["tenants"]["lab-alpha"]["principals"]["auditor"]["password"]
    for conc in ENVELOPE["login"]["concurrency"]:
        def lg(i):
            r = Client().call("POST", "/api/v1/auth/login", js={"tenant": "lab-alpha", "username": "auditor", "password": pw})
            return r.status == 200, r.ms
        res["workloads"][f"login/c{conc}"] = closed_loop(lg, conc, ENVELOPE["login"]["requests_per_level"])

    # sealing and batching behaviour for the intake burst
    t0 = time.time()
    pub = Client().wait(lambda: sum(1 for e in ids if (ctx.evidence(e).json() or {}).get("state") == "PUBLISHED"),
                        lambda n: n == len(ids), timeout=300, interval=1.0)
    res["sealing"] = {"evidence": len(ids), "published": pub, "seconds_after_burst": round(time.time() - t0, 1)}
    time.sleep(12)
    batches = (ctx.c.call("GET", "/api/v1/batches", tok_c).json() or {}).get("items") or []
    det = [ctx.evidence(e).json() or {} for e in ids]
    in_batch = [d for d in det if d.get("batch")]
    delays = []
    for d in in_batch:
        b = d["batch"]
        if b.get("sealed_at") and d.get("published_at"):
            delays.append(_ts(b["sealed_at"]) - _ts(d["published_at"]))
    res["batching"] = {"evidence": len(ids), "evidence_in_batch": len(in_batch),
                       "distinct_batches_for_burst": len({(d.get("batch") or {}).get("batch_id") for d in in_batch}),
                       "batch_sizes": sorted({(d.get("batch") or {}).get("batch_id"): (d.get("batch") or {}).get("size")
                                              for d in in_batch}.values()),
                       "publish_to_batch_seal_s": {"p50": _r(pct(delays, 50)), "p95": _r(pct(delays, 95)),
                                                   "max": _r(max(delays) if delays else None)},
                       "recent_batches_listed": len(batches),
                       "note": "Observed behaviour only; the catalog comparator (fixed size and fixed time batching) is "
                               "not configurable in the candidate, so the EXP-12 benefit hypothesis is not testable."}
    # serial commitments: request -> terminal
    lat = []
    states = {}
    for e in ids[:ENVELOPE["commitments"]["serial"]]:
        t1 = time.perf_counter()
        _, d = ctx.commit(e)
        lat.append((time.perf_counter() - t1) * 1e3)
        states[(d or {}).get("state")] = states.get((d or {}).get("state"), 0) + 1
    res["workloads"]["commitment_request_to_terminal"] = {**summary(lat, 0, sum(lat) / 1e3, len(lat)), "states": states}
    res["rss_after_kb"] = rss_kb(pids)
    return res


def _ts(s: str) -> float:
    import datetime as dt
    return dt.datetime.fromisoformat(s).timestamp()


def run_recovery(ctx, lab, out_private: Path) -> dict:
    """Restart (graceful and crash) and isolated backup/restore into a separate database and data directory."""
    gen = ctx.holdout.gen("RECOVERY")
    res = {"restart": {}, "backup_restore": {}}
    for mode, sig in (("SIGTERM", signal.SIGTERM), ("SIGKILL", signal.SIGKILL)):
        lab.kill_app(sig)
        for _ in range(100):
            if not lab.app_pids():
                break
            time.sleep(0.1)
        res["restart"][mode] = {"seconds_to_ready": round(lab.start_app_only(), 2)}
    ctx._tok.clear()
    # checkpoint A: novel evidence before the backup
    before = []
    for _ in range(3):
        data = gen.blob(gen.randint(100, 5000))
        eid = ctx.submit(data, source=gen.ident("bk")).json()["evidence_id"]
        ctx.wait_published(eid)
        before.append((eid, data))
    # the postgres OS account must reach the dump location; the evaluator-private run dir is 0700 root, so the backup
    # lives in the (evaluator-owned, outside-repo) lab directory instead
    bdir = lab.lab_dir / "f05-backup"
    shutil.rmtree(bdir, ignore_errors=True)
    bdir.mkdir(parents=True)
    os.chmod(bdir, 0o777)
    t0 = time.perf_counter()
    dump = subprocess.run(["su", "-s", "/bin/bash", "postgres", "-c",
                           f"/usr/lib/postgresql/16/bin/pg_dump -h {lab.lab_dir}/pgsock -p 55432 -U postgres -Fc "
                           f"-f {bdir}/veritrace.dump veritrace"], capture_output=True, text=True)
    shutil.copytree(lab.lab_dir / "data", bdir / "data")
    res["backup_restore"]["backup_seconds"] = round(time.perf_counter() - t0, 3)
    res["backup_restore"]["pg_dump_rc"] = dump.returncode
    if dump.returncode != 0:
        raise RuntimeError("pg_dump failed: " + dump.stderr[-300:])
    res["backup_restore"]["backup_bytes"] = sum(p.stat().st_size for p in bdir.rglob("*") if p.is_file())
    res["backup_restore"]["method"] = ("pg_dump -Fc of the lab database (logical, single-database) plus a copy of the "
                                       "vault data directory taken after the dump; not application-quiesced")
    # after the backup: evidence that must not exist in the restore
    after = []
    for _ in range(2):
        data = gen.blob(gen.randint(100, 5000))
        eid = ctx.submit(data, source=gen.ident("ak")).json()["evidence_id"]
        ctx.wait_published(eid)
        after.append(eid)
    # restore into the isolated "veritrace_upgrade" database (permitted by the lab pg_hba) and a separate data dir
    t1 = time.perf_counter()
    sql = ("DROP DATABASE IF EXISTS veritrace_upgrade WITH (FORCE); CREATE DATABASE veritrace_upgrade OWNER veritrace_owner "
           "TEMPLATE template0; REVOKE ALL ON DATABASE veritrace_upgrade FROM PUBLIC; "
           "GRANT CONNECT ON DATABASE veritrace_upgrade TO veritrace_app;")
    for stmt in sql.split(";"):
        if stmt.strip():
            lab.psql("postgres", stmt)
    rst = subprocess.run(["su", "-s", "/bin/bash", "postgres", "-c",
                          f"/usr/lib/postgresql/16/bin/pg_restore -h {lab.lab_dir}/pgsock -p 55432 -U postgres "
                          f"-d veritrace_upgrade --exit-on-error {bdir}/veritrace.dump"], capture_output=True, text=True)
    rdata = lab.lab_dir / "data-restored"
    shutil.rmtree(rdata, ignore_errors=True)
    shutil.copytree(bdir / "data", rdata)
    res["backup_restore"]["pg_restore_rc"] = rst.returncode
    if rst.returncode != 0:
        raise RuntimeError("pg_restore failed: " + rst.stderr[-300:])
    res["backup_restore"]["pg_restore_stderr_tail"] = rst.stderr[-600:]
    # run the API against the restored state
    lab.kill_app(signal.SIGTERM)
    time.sleep(1.5)
    saved = dict(lab.env)
    lab.env.update({"VERITRACE_DB_NAME": "veritrace_upgrade", "VERITRACE_DATA_DIR": str(rdata)})
    try:
        ready_s = lab.start_app_only()
        res["backup_restore"]["restore_seconds_to_ready"] = round(time.perf_counter() - t1, 3)
        res["backup_restore"]["app_start_on_restored_state_s"] = round(ready_s, 2)
        ctx._tok.clear()
        checks = []
        for eid, data in before:
            body = ctx.c.call("GET", f"/api/v1/evidence/{eid}/content", ctx.tok("forensic"))
            checks.append(body.status == 200 and body.body == data)
        res["backup_restore"]["pre_backup_evidence_exact"] = f"{sum(checks)}/{len(checks)}"
        res["backup_restore"]["post_backup_evidence_absent"] = \
            f"{sum(ctx.evidence(e).status == 404 for e in after)}/{len(after)}"
        av = subprocess.run(["python3", "-m", "veritrace", "audit", "verify", "--tenant", "lab-alpha"], env=lab.env,
                            cwd=str(lab.product), capture_output=True, text=True, timeout=120)
        res["backup_restore"]["audit_chain_verify_rc"] = av.returncode
        res["backup_restore"]["audit_chain_verify"] = av.stdout.strip()[-300:]
        mig = subprocess.run(["python3", "-m", "veritrace", "db", "status"], env=lab.env, cwd=str(lab.product),
                             capture_output=True, text=True, timeout=60)
        res["backup_restore"]["migration_status"] = mig.stdout.strip()[-300:]
    finally:
        lab.kill_app(signal.SIGTERM)
        time.sleep(1.5)
        lab.env.clear()
        lab.env.update(saved)
        lab.start_app_only()
        ctx._tok.clear()
    res["backup_restore"]["note"] = ("RPO/RTO are not defined by any approved source; the restore point is the backup "
                                     "instant by construction and evidence accepted after it is absent, as observed.")
    return res

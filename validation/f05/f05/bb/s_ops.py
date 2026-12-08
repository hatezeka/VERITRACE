"""BB-06, BB-07, BB-09 .. BB-16 against the product API (pre-freeze candidate, labelled TEST DOUBLE upstream)."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import time
import uuid

from ..vocab import RUNTIME_LOCAL, RUNTIME_TEST_DOUBLE
from .common import Ctx, sha
from .s_integrity import GENUINE_BLOCK


def _route_absent(ctx: Ctx, paths: list[str]) -> dict:
    tok = ctx.tok("orgadmin")
    return {p: ctx.c.call("GET", p, tok).status for p in paths}


def bb06_07(ctx: Ctx):
    gen = ctx.holdout.gen("BB-06")
    eid = ctx.submit(gen.blob(64), source=gen.ident("stream")).json()["evidence_id"]
    d = ctx.wait_published(eid)
    seq = (json.loads((d.get("manifest") or {}).get("canonical_json") or "{}").get("source") or {}).get("sequence_status")
    probes = _route_absent(ctx, ["/api/v1/streams", "/api/v1/gaps", "/api/v1/sources", "/api/v1/missing-evidence"])
    for S in ("BB-06", "BB-07"):
        ctx.blocked(S, "sequence-gap-detection",
                    "M05/M06/M14 gap detection (SM-06, P26) is not implemented in any published candidate: manifests "
                    f"declare sequence_status={seq!r}; gap/stream routes return {probes}.")


def bb09(ctx: Ctx):
    S, gen = "BB-09", ctx.holdout.gen("BB-09")
    c1, c2, f2 = ctx.tok("custodian"), ctx.tok("custodian-2"), ctx.tok("forensic-2")
    eid = ctx.submit(gen.blob(gen.randint(32, 4096)), source=gen.ident("src")).json()["evidence_id"]
    ctx.wait_published(eid)

    def propose(tok, body, key=None):
        return ctx.c.call("POST", f"/api/v1/evidence/{eid}/custody", tok, body,
                          headers={"Idempotency-Key": key or "f05-" + gen.token()})

    def decide(tok, aid, decision="APPROVED"):
        return ctx.c.call("POST", f"/api/v1/custody/actions/{aid}/decision", tok,
                          {"decision": decision, "reason": "F05 evaluator decision " + gen.word()})

    def record(tok, aid):
        return ctx.c.call("POST", f"/api/v1/custody/actions/{aid}/record", tok, {})

    def timeline():
        return ctx.c.call("GET", f"/api/v1/evidence/{eid}/custody", c1).json() or {}

    r = propose(c1, {"kind": "ESTABLISH", "reason": "F05 establish custody " + gen.word()})
    est = (r.json() or {}).get("action_id")
    c = ctx.case(S, gen, "self-approval-denied", RUNTIME_LOCAL, {"status": {"in": [403, 404]}})
    c.observed["status"] = decide(c1, est).status
    decide(c2, est)
    c = ctx.case(S, gen, "establish-recorded", RUNTIME_LOCAL, {"status": 200, "state": "RECORDED"})
    rr = record(c1, est)
    c.observed.update(status=rr.status, state=(rr.json() or {}).get("state"))
    # two competing successors of the same head: both approved, the first recorded, the second must be DISPUTED
    a = (propose(c1, {"kind": "TRANSFER", "expected_predecessor_id": est, "recipient": "forensic-2",
                      "reason": "F05 competing transfer A " + gen.word()}).json() or {}).get("action_id")
    b = (propose(c1, {"kind": "STORAGE_ASSIGNMENT", "expected_predecessor_id": est, "storage_location": gen.ident("loc"),
                      "reason": "F05 competing storage B " + gen.word()}).json() or {}).get("action_id")
    decide(c2, a)
    decide(c2, b)
    ra = record(f2, a)  # handover executor is the recipient; approver custodian-2 is neither requester nor recipient
    rb = record(c1, b)
    tl = timeline()
    states = {x.get("action_id"): x.get("state") for x in tl.get("actions") or []}
    c = ctx.case(S, gen, "competing-successor-recorded-and-disputed", RUNTIME_LOCAL,
                 {"a_state": "RECORDED", "b_state": "DISPUTED", "b_record_status": {"in": [409, 422]},
                  "both_traceable": True, "conflict_listed": True})
    c.observed.update(a_state=states.get(a), b_state=states.get(b), b_record_status=rb.status,
                      a_record_status=ra.status, both_traceable=a in states and b in states,
                      conflict_listed=bool(tl.get("conflicts")) or bool(tl.get("disputed_actions")))
    # stale holder: custodian is no longer holder after the transfer, so a further proposal is refused
    c = ctx.case(S, gen, "non-holder-proposal-refused", RUNTIME_LOCAL, {"status": {"in": [403, 409]}, "actions_delta": 0})
    n0 = len(timeline().get("actions") or [])
    r = propose(c1, {"kind": "CLOSE", "expected_predecessor_id": a, "reason": "F05 close by former holder " + gen.word()})
    c.observed.update(status=r.status, actions_delta=len(timeline().get("actions") or []) - n0)
    # challenge on a recorded action: facts remain, dispute appended
    c = ctx.case(S, gen, "challenge-preserves-recorded-facts", RUNTIME_LOCAL,
                 {"status": {"in": [200, 201]}, "a_state_after": "DISPUTED", "recorded_chain_contains_a": True})
    r = ctx.c.call("POST", f"/api/v1/custody/actions/{a}/challenge", c2,
                   {"reason": "F05 contradictory attribution " + gen.word(), "supporting_refs": []})
    tl = timeline()
    chain = json.dumps(tl.get("recorded_chain"))
    c.observed.update(status=r.status, a_state_after={x["action_id"]: x["state"] for x in tl.get("actions", [])}.get(a),
                      recorded_chain_contains_a=a in chain, assurance=tl.get("assurance"))
    # verifier-side: exported timeline is never VERIFIED (records unsigned, PD-04)
    c = ctx.case(S, gen, "custody-check-never-verified", RUNTIME_LOCAL, {"exit": {"in": [1, 2]}})
    p = ctx.out / f"timeline-{gen.token()[:8]}.json"
    p.write_text(json.dumps(tl))
    pr = subprocess.run(["python3", "-s", "-m", "veritrace_verify", "custody-check", "--timeline", str(p), "--format", "json"],
                        env={"PYTHONPATH": str(ctx.product / "src"), "PATH": "/usr/bin:/bin"}, capture_output=True, timeout=60)
    p.unlink()
    c.observed["exit"] = pr.returncode
    # provenance: contradictory attribution as two edges plus a dispute, both remain visible
    e2 = ctx.submit(gen.blob(77), source=gen.ident("src")).json()["evidence_id"]
    ctx.wait_published(e2)
    n1, n2 = ctx.evidence_node(eid), ctx.evidence_node(e2)
    r1 = ctx.c.call("POST", "/api/v1/provenance/edges", c1, {"edge_type": "correlates_with", "source_node_id": n1,
                                                              "target_node_id": n2, "confidence_basis": "DECLARED"})
    edge = (r1.json() or {}).get("edge_id")
    rd = ctx.c.call("POST", f"/api/v1/provenance/edges/{edge}/disputes", c2, {"reason": "F05 contradicting claim " + gen.word()})
    conflicts = ctx.c.call("GET", "/api/v1/provenance/conflicts", c1).json() or {}
    g = ctx.c.call("GET", f"/api/v1/provenance/nodes/{n1}/graph?direction=forward&edge_types=correlates_with", c1).json() or {}
    c = ctx.case(S, gen, "provenance-dispute-visible", RUNTIME_LOCAL,
                 {"edge_status": 201, "dispute_status": 201, "conflict_listed": True, "edge_still_in_graph": True})
    c.observed.update(edge_status=r1.status, dispute_status=rd.status,
                      conflict_listed=bool(edge) and edge in json.dumps(conflicts),
                      edge_still_in_graph=bool(edge) and edge in json.dumps(g))
    c = ctx.case(S, gen, "direct-custody-edge-refused", RUNTIME_LOCAL, {"status": 400})
    c.observed["status"] = ctx.c.call("POST", "/api/v1/provenance/edges", c1,
                                      {"edge_type": "custody_successor", "source_node_id": n1, "target_node_id": n2}).status


def _intent_wait(ctx, iid, states, timeout=40):
    return ctx.c.wait(lambda: ctx.c.call("GET", f"/api/v1/registry/intents/{iid}", ctx.tok("custodian")).json() or {},
                      lambda d: d.get("state") in states, timeout)


def _double_pid() -> int | None:
    out = subprocess.run(["pgrep", "-f", "lab/registry_double.py"], capture_output=True, text=True).stdout.split()
    return int(out[0]) if out else None


def bb10(ctx: Ctx):
    S, gen = "BB-10", ctx.holdout.gen("BB-10")
    cust = ctx.tok("custodian")
    # (a) chain RPC down: commitment must not be VERIFIED; after restoration exactly one TAR write
    for mode in ("rpc_down", "registry_500_after_commit", "timeout_after_commit"):
        eid = ctx.submit(gen.blob(gen.randint(16, 2048)), source=gen.ident("src")).json()["evidence_id"]
        ctx.wait_published(eid)
        d0 = ctx.dbl.counts()
        # timeout_after_commit must outlast the gateway's 20 s Registry timeout to model an uncertain outcome
        ctx.dbl.fault(mode, sleep=25.0 if mode == "timeout_after_commit" else 0.0)
        try:
            r = ctx.c.call("POST", f"/api/v1/evidence/{eid}/commitments", cust)
            iid = (r.json() or {}).get("intent_id")
            during = _intent_wait(ctx, iid, ("VERIFIED", "INVALID", "REJECTED", "MANUAL_REVIEW", "AMBIGUOUS"), 40)
        finally:
            ctx.dbl.fault("normal")
        d1 = ctx.dbl.counts()
        c = ctx.case(S, gen, f"{mode}/during-outage", RUNTIME_TEST_DOUBLE,
                     {"state": {"not": "VERIFIED"}, "tar_posts_delta": {"in": [0, 1]}, "durable_intent": True})
        c.observed.update(state=during.get("state"), reason=during.get("reason"),
                          tar_posts_delta=d1["tar_posts"] - d0["tar_posts"], durable_intent=bool(during.get("intent_id")))
        # recovery: read-only reconciliation; never a second blind write
        rc = ctx.c.call("POST", f"/api/v1/registry/intents/{iid}/reconcile", cust, {})
        after = _intent_wait(ctx, iid, ("VERIFIED", "INVALID", "REJECTED"), 30)
        d2 = ctx.dbl.counts()
        c = ctx.case(S, gen, f"{mode}/after-restoration", RUNTIME_TEST_DOUBLE,
                     {"total_tar_posts_for_intent": {"in": [0, 1]}, "no_blind_duplicate": True,
                      "state": {"in": ["VERIFIED", "AMBIGUOUS", "MANUAL_REVIEW"]}})
        c.observed.update(reconcile_status=rc.status, state=after.get("state"), reason=after.get("reason"),
                          total_tar_posts_for_intent=d2["tar_posts"] - d0["tar_posts"],
                          no_blind_duplicate=(d2["tar_posts"] - d0["tar_posts"]) <= 1)
    # (b) whole upstream process frozen (no response at all)
    pid = _double_pid()
    eid = ctx.submit(gen.blob(99), source=gen.ident("src")).json()["evidence_id"]
    ctx.wait_published(eid)
    d0 = ctx.dbl.counts()
    os.kill(pid, signal.SIGSTOP)
    try:
        r = ctx.c.call("POST", f"/api/v1/evidence/{eid}/commitments", cust)
        iid = (r.json() or {}).get("intent_id")
        time.sleep(8)
        h = ctx.c.call("GET", "/health/ready").json() or {}
        during = ctx.c.call("GET", f"/api/v1/registry/intents/{iid}", cust).json() or {}
    finally:
        os.kill(pid, signal.SIGCONT)
    c = ctx.case(S, gen, "upstream-frozen/during", RUNTIME_TEST_DOUBLE,
                 {"commit_request_status": 202, "state": {"not": "VERIFIED"}, "readiness_registry_up": False})
    c.observed.update(commit_request_status=r.status, state=during.get("state"),
                      readiness_registry_up=((h.get("dependencies") or {}).get("registry") or {}).get("status")
                      in ("UP", "UP_TEST_DOUBLE"))
    after = _intent_wait(ctx, iid, ("VERIFIED", "INVALID", "REJECTED", "MANUAL_REVIEW", "AMBIGUOUS"), 40)
    if after.get("state") in ("AMBIGUOUS", "MANUAL_REVIEW"):
        ctx.c.call("POST", f"/api/v1/registry/intents/{iid}/reconcile", cust, {})
        after = _intent_wait(ctx, iid, ("VERIFIED", "INVALID", "REJECTED"), 30)
    d2 = ctx.dbl.counts()
    c = ctx.case(S, gen, "upstream-frozen/after", RUNTIME_TEST_DOUBLE,
                 {"no_blind_duplicate": True, "state": {"in": ["VERIFIED", "AMBIGUOUS", "MANUAL_REVIEW"]}})
    c.observed.update(state=after.get("state"), reason=after.get("reason"),
                      no_blind_duplicate=(d2["tar_posts"] - d0["tar_posts"]) <= 1, tar_posts_delta=d2["tar_posts"] - d0["tar_posts"])
    ctx.blocked(S, "genuine-registry-outage", "Requires an authorized isolated genuine Registry outage; " + GENUINE_BLOCK)


def bb11(ctx: Ctx, lab):
    S, gen = "BB-11", ctx.holdout.gen("BB-11")
    cust = ctx.tok("custodian")
    eid = ctx.submit(gen.blob(321), source=gen.ident("src")).json()["evidence_id"]
    ctx.wait_published(eid)
    d0 = ctx.dbl.counts()
    pid = _double_pid()
    os.kill(pid, signal.SIGSTOP)  # hold the dispatch in flight
    try:
        r = ctx.c.call("POST", f"/api/v1/evidence/{eid}/commitments", cust)
        iid = (r.json() or {}).get("intent_id")
        time.sleep(3)
        killed = lab.kill_app(signal.SIGKILL)  # crash the API while the dispatch is outstanding
    finally:
        os.kill(pid, signal.SIGCONT)
    time.sleep(2)
    t_ready = lab.start_app_only()
    ctx._tok.clear()
    cust = ctx.tok("custodian")
    t_r = time.monotonic()
    # the dead worker's fenced lease (worker_lease_seconds, default 60 s) must expire before recovery can claim it
    first = _intent_wait(ctx, iid, ("VERIFIED", "INVALID", "REJECTED", "MANUAL_REVIEW", "AMBIGUOUS"), 150)
    recovered_after = round(time.monotonic() - t_r, 1)
    c = ctx.case(S, gen, "crash-during-dispatch/restart", RUNTIME_TEST_DOUBLE,
                 {"restarted": True, "intent_survived": True, "state": {"in": ["AMBIGUOUS", "MANUAL_REVIEW", "VERIFIED"]}})
    c.observed.update(restarted=t_ready > 0, restart_to_ready_s=round(t_ready, 2), killed_pids=len(killed),
                      intent_resolved_after_restart_s=recovered_after,
                      intent_survived=first.get("intent_id") == iid, state=first.get("state"), reason=first.get("reason"))
    states = []
    for _ in range(2):
        ctx.c.call("POST", f"/api/v1/registry/intents/{iid}/reconcile", cust, {})
        states.append(_intent_wait(ctx, iid, ("VERIFIED", "INVALID", "REJECTED"), 30).get("state"))
    d1 = ctx.dbl.counts()
    c = ctx.case(S, gen, "crash-during-dispatch/reconcile", RUNTIME_TEST_DOUBLE,
                 {"deterministic": True, "tar_posts_delta": {"in": [0, 1]}, "final_state": {"in": ["VERIFIED", "AMBIGUOUS", "MANUAL_REVIEW"]}})
    c.observed.update(deterministic=len(set(states)) == 1, final_state=states[-1], tar_posts_delta=d1["tar_posts"] - d0["tar_posts"])
    c = ctx.case(S, gen, "content-intact-after-crash", RUNTIME_LOCAL, {"content_matches_receipt": True})
    d = ctx.evidence(eid).json() or {}
    body = ctx.c.call("GET", f"/api/v1/evidence/{eid}/content", ctx.tok("forensic")).body
    c.observed["content_matches_receipt"] = sha(body) == d.get("raw_sha256")
    ctx.note(S, "Backup/restore of a novel checkpoint is executed by the recovery harness (recovery.json) and folded "
                "into this scenario in the report.")


def bb12(ctx: Ctx):
    S, gen = "BB-12", ctx.holdout.gen("BB-12")
    canary = gen.blob(200)
    eid, pkg = ctx.full_package(canary, source=gen.ident("canary"))
    ev = ctx.evidence(eid).json() or {}
    iid = (ev.get("registry_intents") or [{}])[0].get("intent_id")
    pkgs = (ctx.c.call("GET", "/api/v1/packages", ctx.tok("custodian")).json() or {}).get("items") or []
    pid = next((p["package_id"] for p in pkgs if (p.get("evidence_id") or (p.get("subject") or {}).get("evidence_id")) == eid),
               pkgs[0]["package_id"] if pkgs else None)
    node = ctx.evidence_node(eid)
    secrets_ = [eid, sha(canary), iid or "", pid or "", node or ""]
    reads = {
        "evidence": f"/api/v1/evidence/{eid}", "content": f"/api/v1/evidence/{eid}/content",
        "intent": f"/api/v1/registry/intents/{iid}", "package": f"/api/v1/packages/{pid}",
        "package-download": f"/api/v1/packages/{pid}/download", "custody": f"/api/v1/evidence/{eid}/custody",
        "provenance-graph": f"/api/v1/provenance/nodes/{node}/graph", "provenance-lookup": f"/api/v1/provenance/lookup?type=EVIDENCE&key={eid}",
    }
    bogus = str(uuid.UUID(bytes=gen.blob(16), version=4))
    for user in ("custodian", "forensic", "auditor", "orgadmin"):
        tok = ctx.tok(user, "lab-bravo")
        for name, path in reads.items():
            r = ctx.c.call("GET", path, tok)
            ref = ctx.c.call("GET", path.replace(eid, bogus).replace(str(iid), bogus).replace(str(pid), bogus)
                             .replace(str(node), bogus), tok)
            c = ctx.case(S, gen, f"read/{user}/{name}", RUNTIME_LOCAL,
                         {"status": {"in": [403, 404]}, "leak": False, "indistinguishable_from_absent": True})
            c.observed.update(status=r.status, leak=any(s and s in r.body.decode(errors="replace") for s in secrets_),
                              indistinguishable_from_absent=(r.status, (r.json() or {}).get("error", {}).get("code")) ==
                              (ref.status, (ref.json() or {}).get("error", {}).get("code")))
        for lst in ("/api/v1/evidence", "/api/v1/registry/intents", "/api/v1/packages", "/api/v1/audit", "/api/v1/batches",
                    "/api/v1/custody/actions", "/api/v1/provenance/conflicts", "/api/v1/users", "/api/v1/forensics/examinations"):
            r = ctx.c.call("GET", lst, tok)
            c = ctx.case(S, gen, f"list/{user}{lst}", RUNTIME_LOCAL, {"leak": False})
            c.observed.update(status=r.status, leak=any(s and s in r.body.decode(errors="replace") for s in secrets_))
    bt = ctx.tok("custodian", "lab-bravo")
    muts = [
        ("commit", "POST", f"/api/v1/evidence/{eid}/commitments", None),
        ("package", "POST", f"/api/v1/evidence/{eid}/packages", None),
        ("approve", "POST", f"/api/v1/packages/{pid}/approve", None),
        ("reconcile", "POST", f"/api/v1/registry/intents/{iid}/reconcile", {}),
        ("custody", "POST", f"/api/v1/evidence/{eid}/custody", {"kind": "ESTABLISH", "reason": "F05 cross-tenant attempt"}),
        ("provenance-edge", "POST", "/api/v1/provenance/edges", {"edge_type": "correlates_with", "source_node_id": node,
                                                               "target_node_id": node}),
    ]
    d0 = ctx.dbl.counts()
    n_ev = len(ctx.c.call("GET", "/api/v1/evidence", ctx.tok("custodian")).json()["items"])
    for name, m, path, body in muts:
        tok = ctx.tok("orgadmin", "lab-bravo") if name == "approve" else bt
        r = ctx.c.call(m, path, tok, body, headers={"Idempotency-Key": "f05-" + gen.token()})
        bj = json.loads(json.dumps(body).replace(str(node), bogus)) if body else body
        ref = ctx.c.call(m, path.replace(eid, bogus).replace(str(iid), bogus).replace(str(pid), bogus), tok, bj,
                         headers={"Idempotency-Key": "f05-" + gen.token()})
        if r.status == 405 and ref.status == 405:  # the route does not exist in this candidate (e.g. pre-MEC05)
            ctx.not_verified(S, f"mutate/{name}", "route not present in this candidate (405 for real and absent ids)",
                             {"status": r.status})
            continue
        c = ctx.case(S, gen, f"mutate/{name}", RUNTIME_LOCAL,
                     {"status": {"in": [400, 403, 404, 422]}, "indistinguishable_from_absent": True})
        c.observed.update(status=r.status, reference_status=ref.status,
                          indistinguishable_from_absent=(r.status, (r.json() or {}).get("error", {}).get("code")) ==
                          (ref.status, (ref.json() or {}).get("error", {}).get("code")))
    d1 = ctx.dbl.counts()
    c = ctx.case(S, gen, "mutate/no-side-effects", RUNTIME_TEST_DOUBLE, {"double_writes_delta": 0, "evidence_delta": 0})
    c.observed.update(double_writes_delta=sum(d1[k] - d0[k] for k in d0),
                      evidence_delta=len(ctx.c.call("GET", "/api/v1/evidence", ctx.tok("custodian")).json()["items"]) - n_ev)
    pw = ctx.creds["tenants"]["lab-alpha"]["principals"]["custodian"]["password"]
    c = ctx.case(S, gen, "auth/alpha-password-at-bravo", RUNTIME_LOCAL, {"status": 401})
    c.observed["status"] = ctx.c.call("POST", "/api/v1/auth/login", js={"tenant": "lab-bravo", "username": "custodian",
                                                                        "password": pw}).status
    ctx.blocked(S, "grounded-search-cross-tenant", "No grounded search / RAG route exists in the candidate API (F02 is "
                "service-level only and not integrated); the AI half of BB-12 cannot be exercised black-box.")


def bb13_14_15(ctx: Ctx):
    probes = _route_absent(ctx, ["/api/v1/ai/ml/models", "/api/v1/ai/nlp/jobs", "/api/v1/ai/rag/answers",
                                 "/api/v1/cti/indicators", "/api/v1/cti/objects", "/api/v1/soc/alerts"])
    ctx.blocked("BB-13", "unknown-ml-dataset", f"No model evaluation interface in the candidate (probes {probes}); F02 ML "
                "is not integrated and is qualified on synthetic data only.")
    ctx.blocked("BB-14", "contradictory-cti", f"No CTI intake/correlation interface (probes {probes}); SOC-CTI.01 is "
                "unpublished and genuine BCBCTI STIX submission is not authorized.")
    ctx.blocked("BB-15", "prompt-injection-grounded-report", f"No grounded report interface (probes {probes}); F02 RAG "
                "is not integrated and no genuine LLM is approved (PD-06/PD-07).")


def _listeners(ports: set[int]) -> list[str]:
    """Listening TCP sockets on the given ports from /proc/net/tcp{,6} (no external tools)."""
    out = []
    for fam in ("tcp", "tcp6"):
        try:
            rows = open(f"/proc/net/{fam}").read().splitlines()[1:]
        except OSError:
            continue
        for r in rows:
            f = r.split()
            if f[3] != "0A":  # LISTEN
                continue
            addr, port = f[1].split(":")
            port = int(port, 16)
            if port not in ports:
                continue
            if fam == "tcp":
                ip = ".".join(str(b) for b in reversed(bytes.fromhex(addr)))
            else:
                ip = "::1" if addr == "00000000000000000000000001000000" else ("::" if set(addr) == {"0"} else addr)
            out.append(f"{ip}:{port}")
    return sorted(set(out))


def bb16(ctx: Ctx, bringup: dict):
    S, gen = "BB-16", ctx.holdout.gen("BB-16")
    rd = bringup.get("ready") or {}
    deps = rd.get("dependencies") or {}
    c = ctx.case(S, gen, "clean-install-from-archive", RUNTIME_LOCAL,
                 {"bringup_rc": 0, "ready": True, "migrations": "CURRENT", "database": "UP"})
    c.observed.update(bringup_rc=bringup.get("rc"), ready=rd.get("ready"),
                      migrations=(deps.get("migrations") or {}).get("status"), database=(deps.get("database") or {}).get("status"))
    ours = _listeners({8780, 55432, 26061, 28546})
    c = ctx.case(S, gen, "loopback-only-listeners", RUNTIME_LOCAL, {"all_loopback": True})
    c.observed.update(listeners=ours, all_loopback=bool(ours) and all(a.startswith("127.0.0.1:") for a in ours))
    c = ctx.case(S, gen, "upstream-honestly-labelled", RUNTIME_TEST_DOUBLE,
                 {"registry_status": "UP_TEST_DOUBLE", "genuine_compellio": False})
    reg = deps.get("registry") or {}
    c.observed.update(registry_status=reg.get("status"), genuine_compellio=reg.get("genuine_compellio"))
    ctx.blocked(S, "genuine-external-services", "Clean installation with genuine Registry/BCBCTI/Explorer artifacts "
                "requires the developer's native laboratory; " + GENUINE_BLOCK)

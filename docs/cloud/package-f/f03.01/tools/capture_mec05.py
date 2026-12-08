"""Capture real MEC05 laboratory responses (TEST DOUBLE lab) for F03.01 contract samples. Tokens are never written."""
import json, sys, uuid, urllib.request, urllib.error, os
BASE = "http://127.0.0.1:8780/api/v1"
creds = json.load(open(sys.argv[1])); out = sys.argv[2]; os.makedirs(out, exist_ok=True)
T = creds["tenants"]["lab-alpha"]["principals"]
samples = {}
def call(tok, method, path, body=None, headers=None, raw=None, ctype=None):
    h = {"Host": "127.0.0.1", "Accept": "application/json"}
    if tok: h["Authorization"] = "Bearer " + tok
    data = None
    if body is not None: data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    if raw is not None: data = raw; h["Content-Type"] = ctype or "application/octet-stream"
    h.update(headers or {})
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req) as r:
            b = r.read(); st = r.status; hd = dict(r.headers)
    except urllib.error.HTTPError as e:
        b = e.read(); st = e.code; hd = dict(e.headers)
    try: j = json.loads(b)
    except Exception: j = {"__binary_len": len(b), "x-content-sha256": hd.get("x-content-sha256")}
    return st, j
def save(name, method, path, st, j):
    samples[name] = {"request": f"{method} {path}", "status": st, "body": j}
    return j
def login(u):
    st, j = call(None, "POST", "/auth/login", {"tenant": "lab-alpha", "username": u, "password": T[u]["password"]})
    assert st == 200, (u, st, j); return j["token"]
tok = {u: login(u) for u in T}
for u in T:
    st, j = call(tok[u], "GET", "/auth/me"); samples[f"me.{u}"] = {"status": st, "roles": j["roles"], "operations": sorted(j["operations"])}
F, F2, C, C2, A = tok["forensic"], tok["forensic-2"], tok["custodian"], tok["custodian-2"], tok["auditor"]
# evidence
raw = b"F03.01 synthetic laboratory evidence " + uuid.uuid4().hex.encode()
st, ev = call(F, "POST", "/evidence?source_id=f0301-capture&media_type=text/plain&filename=f0301.txt", raw=raw, ctype="text/plain",
              headers={"Idempotency-Key": "f0301-" + uuid.uuid4().hex})
save("evidence.submit", "POST", "/evidence", st, ev); eid = ev["evidence_id"]
# forensics
ik = "f0301-exam-" + uuid.uuid4().hex
st, ex = call(F, "POST", "/forensics/examinations", {"title": "F03.01 capture examination", "purpose": "Contract capture in the isolated laboratory"}, headers={"Idempotency-Key": ik})
save("forensic.create", "POST", "/forensics/examinations", st, ex); xid = ex["examination_id"]
st, j = call(F, "POST", "/forensics/examinations", {"title": "F03.01 capture examination", "purpose": "Contract capture in the isolated laboratory"}, headers={"Idempotency-Key": ik}); save("forensic.create.replay", "POST", "/forensics/examinations", st, j)
st, j = call(F, "POST", "/forensics/examinations", {"title": "different", "purpose": "different purpose text"}, headers={"Idempotency-Key": ik}); save("forensic.create.conflict", "POST", "/forensics/examinations", st, j)
st, j = call(F, "POST", f"/forensics/examinations/{xid}/assignments", {"username": "forensic-2"}); save("forensic.assign", "POST", ".../assignments", st, j)
st, j = call(F, "POST", f"/forensics/examinations/{xid}/evidence", {"evidence_id": eid}); save("forensic.scope", "POST", ".../evidence", st, j)
rev = j.get("revision")
st, j = call(F, "POST", f"/forensics/examinations/{xid}/transitions", {"to_status": "RUNNING", "expected_revision": rev, "reason": "Starting laboratory capture run"}); save("forensic.transition", "POST", ".../transitions", st, j)
st, j2 = call(F, "POST", f"/forensics/examinations/{xid}/transitions", {"to_status": "PAUSED", "expected_revision": rev, "reason": "Stale revision probe for capture"}); save("forensic.transition.stale", "POST", ".../transitions", st, j2)
st, run = call(F, "POST", f"/forensics/examinations/{xid}/runs", {}); save("forensic.run", "POST", ".../runs", st, run); rid = run.get("run_id")
st, j = call(F, "POST", f"/forensics/examinations/{xid}/runs", {"reproduce_run_id": rid}); save("forensic.run.reproduce", "POST", ".../runs", st, j)
st, j = call(F, "GET", f"/forensics/examinations/{xid}/runs/{rid}"); save("forensic.run.detail", "GET", ".../runs/{rid}", st, j)
obs = (j.get("observations") or [{}])[0].get("observation_id")
st, fd = call(F, "POST", f"/forensics/examinations/{xid}/findings", {"statement": "The artifact contains the ASCII marker observed by the tool.", "uncertainty": "Single laboratory run; tool not independently validated.", "supporting_refs": [f"observation:{obs}"] if obs else [f"evidence:{eid}"]}); save("forensic.finding", "POST", ".../findings", st, fd)
st, dv = call(F, "POST", f"/forensics/examinations/{xid}/derived?parents=EVIDENCE:{eid}&transformation=extract&tool_name=f0301-capture&tool_version=1&purpose=capture&media_type=text/plain", raw=b"derived bytes", ctype="application/octet-stream"); save("forensic.derived", "POST", ".../derived", st, dv)
st, j = call(F, "GET", f"/forensics/derived/{dv.get('derived_id')}/content"); save("forensic.derived.content", "GET", "/forensics/derived/{did}/content", st, j)
st, j = call(F, "GET", f"/forensics/examinations/{xid}/timeline"); save("forensic.timeline.preview", "GET", ".../timeline", st, j)
st, j = call(F, "POST", f"/forensics/examinations/{xid}/timeline"); save("forensic.timeline.publish", "POST", ".../timeline", st, j)
st, j = call(F, "GET", f"/forensics/examinations/{xid}"); save("forensic.detail.running", "GET", ".../{eid}", st, j)
rev = j.get("revision")
st, j = call(F, "POST", f"/forensics/examinations/{xid}/transitions", {"to_status": "COMPLETED", "expected_revision": rev, "reason": "Capture examination completed"}); save("forensic.transition.completed", "POST", ".../transitions", st, j); rev = j.get("revision")
st, j = call(F2, "POST", f"/forensics/examinations/{xid}/transitions", {"to_status": "REVIEWED", "expected_revision": rev, "reason": "Examiner attempting own review"}); save("forensic.review.by_examiner", "POST", ".../transitions", st, j)
st, j = call(A, "POST", f"/forensics/examinations/{xid}/transitions", {"to_status": "REVIEWED", "expected_revision": rev, "reason": "Auditor review attempt"}); save("forensic.review.by_auditor", "POST", ".../transitions", st, j)
st, j = call(F, "GET", "/forensics/examinations"); save("forensic.list", "GET", "/forensics/examinations", st, j)
st, j = call(F, "GET", f"/forensics/examinations/{xid}"); save("forensic.detail", "GET", ".../{eid}", st, j)
st, j = call(F, "GET", f"/forensics/examinations/{xid}/export"); save("forensic.export", "GET", ".../export", st, j)
st, j = call(F, "GET", f"/forensics/examinations/{xid}/history"); save("forensic.history", "GET", ".../history", st, j)
st, j = call(C, "GET", f"/forensics/examinations/{xid}"); save("forensic.detail.custodian", "GET", ".../{eid}", st, j)
st, j = call(F, "GET", f"/forensics/examinations/{uuid.uuid4()}"); save("forensic.detail.missing", "GET", ".../{random}", st, j)
st, j = call(C, "GET", "/forensics/examinations"); save("forensic.list.custodian", "GET", "/forensics/examinations", st, j)
# custody
st, j = call(C, "GET", f"/evidence/{eid}/custody"); save("custody.timeline.empty", "GET", "/evidence/{id}/custody", st, j)
def prop(tk, body):
    return call(tk, "POST", f"/evidence/{eid}/custody", body, headers={"Idempotency-Key": "f0301-c-" + uuid.uuid4().hex})
st, a1 = prop(C, {"kind": "ESTABLISH", "reason": "Initial custody for capture"}); save("custody.propose", "POST", "/evidence/{id}/custody", st, a1)
st, j = call(C, "POST", f"/custody/actions/{a1.get('action_id')}/decision", {"decision": "APPROVED", "reason": "self approval probe"}); save("custody.decide.self", "POST", ".../decision", st, j)
st, j = call(C2, "POST", f"/custody/actions/{a1.get('action_id')}/decision", {"decision": "APPROVED", "reason": "Approved by distinct custodian"}); save("custody.decide", "POST", ".../decision", st, j)
st, j = call(C, "GET", "/custody/actions"); save("custody.pending", "GET", "/custody/actions", st, j)
st, j = call(C, "GET", f"/custody/actions/{a1.get('action_id')}"); save("custody.action", "GET", "/custody/actions/{aid}", st, j)
st, j = call(C, "POST", f"/custody/actions/{a1.get('action_id')}/record", None); save("custody.record", "POST", ".../record", st, j)
st, j = call(C, "GET", f"/evidence/{eid}/custody"); save("custody.timeline.established", "GET", "/evidence/{id}/custody", st, j)
head = j.get("head", {}).get("action_id") if isinstance(j.get("head"), dict) else None
st, a2 = prop(C, {"kind": "TRANSFER", "reason": "Transfer to forensic examiner", "recipient": "forensic", "expected_predecessor_id": head}); save("custody.propose.transfer", "POST", "/evidence/{id}/custody", st, a2)
st, j = call(C2, "POST", f"/custody/actions/{a2.get('action_id')}/decision", {"decision": "APPROVED", "reason": "Transfer approved"}); save("custody.decide.transfer", "POST", ".../decision", st, j)
st, j = call(F, "POST", f"/custody/actions/{a2.get('action_id')}/decline", {"reason": "Recipient declines transfer for capture"}); save("custody.decline", "POST", ".../decline", st, j)
st, j = call(C2, "POST", f"/custody/actions/{a1.get('action_id')}/challenge", {"reason": "Challenge recorded establish for capture"}); save("custody.challenge", "POST", ".../challenge", st, j)
st, j = call(C, "GET", f"/evidence/{eid}/custody"); save("custody.timeline.disputed", "GET", "/evidence/{id}/custody", st, j)
st, j = call(F, "GET", f"/evidence/{uuid.uuid4()}/custody"); save("custody.timeline.missing", "GET", "/evidence/{random}/custody", st, j)
# provenance
st, nv = call(C, "GET", f"/provenance/lookup?type=EVIDENCE&key={eid}"); save("provenance.lookup", "GET", "/provenance/lookup", st, nv)
nid = nv.get("node_id")
st, j = call(C, "GET", f"/provenance/nodes/{nid}/graph?direction=forward&max_depth=6&max_nodes=500&max_fanout=50"); save("provenance.graph", "GET", "/provenance/nodes/{nid}/graph", st, j)
st, j = call(C, "GET", f"/provenance/nodes/{nid}/graph?direction=forward&max_depth=1&max_nodes=2&max_fanout=1"); save("provenance.graph.partial", "GET", "/provenance/nodes/{nid}/graph", st, j)
st, dn = call(C, "GET", f"/provenance/lookup?type=DERIVED&key={dv.get('derived_id')}"); save("provenance.lookup.derived", "GET", "/provenance/lookup", st, dn)
st, j = call(F, "POST", "/provenance/edges", {"edge_type": "derived_from", "source_node_id": nid, "target_node_id": dn.get("node_id")}); save("provenance.append.cycle_or_dup", "POST", "/provenance/edges", st, j)
st, j = call(F, "POST", "/provenance/edges", {"edge_type": "custody_successor", "source_node_id": nid, "target_node_id": dn.get("node_id")}); save("provenance.append.custody_successor", "POST", "/provenance/edges", st, j)
st, j = call(C, "GET", "/provenance/conflicts"); save("provenance.conflicts", "GET", "/provenance/conflicts", st, j)
st, j = call(C, "GET", "/provenance/consistency"); save("provenance.consistency", "GET", "/provenance/consistency", st, j)
st, j = call(A, "GET", "/audit?limit=5&action_prefix=custody"); save("audit.filtered", "GET", "/audit?limit=5&action_prefix=custody", st, j)
st, j = call(C, "GET", "/forensics/examinations"); save("forensic.list.custodian2", "GET", "/forensics/examinations", st, j)
json.dump({"lab": "isolated laboratory, TEST DOUBLE upstream, MEC05 ce489385", "evidence_id": eid, "examination_id": xid, "samples": samples}, open(os.path.join(out, "mec05-capture.json"), "w"), indent=1, default=str)
for k, v in samples.items():
    if "status" in v and "body" in v: print(f"{v['status']:>4} {k}")

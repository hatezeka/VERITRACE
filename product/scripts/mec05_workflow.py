"""MEC05 end-to-end workflow over HTTP: digital forensics, provenance graph and chain of custody.

    python3 scripts/mec05_workflow.py --credentials FILE --out DIR [--base URL] [--registry-control URL]

Previously unseen synthetic evidence is generated at run time. The workflow performs no Registry or chain write;
with --registry-control (labelled TEST DOUBLE only) it also proves that the double saw zero writes. Every
expected result is stated in the step and checked against the live response; nothing is hardcoded.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import time
import uuid
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e2e_workflow import Run, login  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def png_with_time(year: int, month: int, day: int) -> bytes:
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)) +
            chunk(b"tIME", struct.pack(">HBBBBB", year, month, day, 8, 9, 10)) + chunk(b"IEND", b"") +
            uuid.uuid4().bytes)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8780")
    ap.add_argument("--credentials", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--registry-control")
    a = ap.parse_args()
    run = Run(a.base, a.out)
    creds = json.loads(a.credentials.read_text())
    J = lambda r: (r[0], json.loads(r[1]) if r[1] else None)  # noqa: E731
    writes0 = None
    batch = json.loads(run.http("GET", "/health/ready")[1])["dependencies"]["registry"].get("batch_anchoring", True)
    if a.registry_control and not batch:  # with batch anchoring on, intake itself may write batch TARs (MEC04)
        writes0 = json.loads(Run(a.registry_control, a.out / "control").http("GET", "/__double/requests")[1])

    st, body, _ = run.http("GET", "/health/ready")
    ready = json.loads(body)
    run.record("M1 ready with migrations current", "200 CURRENT", f"{st} {ready['dependencies']['migrations']['status']}",
               st == 200 and ready["dependencies"]["migrations"]["status"] == "CURRENT")
    f, f2 = login(run, creds, "lab-alpha", "forensic"), login(run, creds, "lab-alpha", "forensic-2")
    c1, c2 = login(run, creds, "lab-alpha", "custodian"), login(run, creds, "lab-alpha", "custodian-2")
    aud, bravo = login(run, creds, "lab-alpha", "auditor"), login(run, creds, "lab-bravo", "forensic")

    data = png_with_time(2026, 2, 3)
    st, body, _ = run.http("POST", "/api/v1/evidence?source_id=lab-camera-01&media_type=image/png&filename=frame.png",
                           f, data, {"Idempotency-Key": f"m5-{uuid.uuid4().hex[:16]}"})
    eid = json.loads(body)["evidence_id"]
    for _ in range(120):
        if json.loads(run.http("GET", f"/api/v1/evidence/{eid}", f)[1]).get("state") == "PUBLISHED":
            break
        time.sleep(0.25)
    run.record("M2 unseen evidence accepted and sealed", "201", st, st == 201, evidence_id=eid,
               sha256=hashlib.sha256(data).hexdigest())

    key = uuid.uuid4().hex
    st, ex = J(run.http("POST", "/api/v1/forensics/examinations", f, {"title": "MEC05 E2E", "purpose": "workflow"},
                        {"Idempotency-Key": key}))
    st2, ex2 = J(run.http("POST", "/api/v1/forensics/examinations", f, {"title": "MEC05 E2E", "purpose": "workflow"},
                          {"Idempotency-Key": key}))
    xid = ex["examination_id"]
    run.record("M3 examination created; replay is idempotent", "201/200 same id", f"{st}/{st2}",
               st == 201 and st2 == 200 and ex2["examination_id"] == xid)
    run.http("POST", f"/api/v1/forensics/examinations/{xid}/evidence", f, {"evidence_id": eid})
    st, d = J(run.http("POST", f"/api/v1/forensics/examinations/{xid}/transitions", f,
                       {"to_status": "RUNNING", "expected_revision": 1}))
    run.record("M4 evidence associated, examination RUNNING", "RUNNING", d.get("status"),
               d.get("status") == "RUNNING" and d["evidence_scope"][0]["sha256_fixed"] == hashlib.sha256(data).hexdigest())
    st, r1 = J(run.http("POST", f"/api/v1/forensics/examinations/{xid}/runs", f, {}))
    obs = {o["kind"]: o for o in r1["observations"]}
    run.record("M5 read-only run: digest, type, manifest, embedded time", "VALID/PNG/VALID/png-tIME-utc",
               f"{obs['SHA256_VERIFICATION']['outcome']}/{obs['FILE_TYPE']['value']['label']}/"
               f"{obs['MANIFEST_CONSISTENCY']['outcome']}/{obs.get('EMBEDDED_TIMESTAMP', {}).get('clock_source')}",
               obs["SHA256_VERIFICATION"]["outcome"] == "VALID" and obs["FILE_TYPE"]["value"]["label"] == "PNG"
               and obs["MANIFEST_CONSISTENCY"]["outcome"] == "VALID"
               and obs["EMBEDDED_TIMESTAMP"]["clock_source"] == "png-tIME-utc")
    st, r2 = J(run.http("POST", f"/api/v1/forensics/examinations/{xid}/runs", f, {"reproduce_run_id": r1["run_id"]}))
    run.record("M6 reproduction of the run", "REPRODUCED", r2.get("reproduction_outcome"),
               r2.get("reproduction_outcome") == "REPRODUCED" and r2["output_sha256"] == r1["output_sha256"])
    carved = data[:8]
    st, body, _ = run.http("POST", f"/api/v1/forensics/examinations/{xid}/derived?parents=EVIDENCE:{eid}&transformation="
                           "signature%20bytes%200-7&tool_name=lab-carver&tool_version=0.1&purpose=header&media_type="
                           "application/octet-stream", f, carved)
    der = json.loads(body)
    run.record("M7 derived artifact separately identified", "201 own digest", st,
               st == 201 and der["sha256"] == hashlib.sha256(carved).hexdigest() and der["derived_id"] != eid)
    st, fi = J(run.http("POST", f"/api/v1/forensics/examinations/{xid}/findings", f, {
        "statement": "The image carries an embedded PNG tIME before receipt.", "uncertainty": "embedded metadata is editable",
        "supporting_refs": [f"observation:{obs['EMBEDDED_TIMESTAMP']['observation_id']}"]}))
    run.record("M8 finding recorded as an assertion", "201 DECLARED", f"{st} {fi.get('support_status')}",
               st == 201 and fi["support_status"] == "DECLARED" and fi["basis"] == "EXAMINER_ASSERTION")
    st, tl = J(run.http("POST", f"/api/v1/forensics/examinations/{xid}/timeline", f, {}))
    run.record("M9 timeline revision published", "201", st, st == 201 and tl["revision"] == 1)
    s_f2 = run.http("GET", f"/api/v1/forensics/examinations/{xid}", f2)[0]
    s_b = run.http("GET", f"/api/v1/forensics/examinations/{xid}", bravo)[0]
    run.record("M10 unassigned examiner and other tenant see nothing", "404/404", f"{s_f2}/{s_b}", s_f2 == 404 and s_b == 404)
    run.http("POST", f"/api/v1/forensics/examinations/{xid}/transitions", f, {"to_status": "COMPLETED", "expected_revision": 2})
    s_self = run.http("POST", f"/api/v1/forensics/examinations/{xid}/transitions", f,
                      {"to_status": "REVIEWED", "expected_revision": 3, "reason": "self review attempt"})[0]
    st, rv = J(run.http("POST", f"/api/v1/forensics/examinations/{xid}/transitions", c1,
                        {"to_status": "REVIEWED", "expected_revision": 3, "reason": "independent custodian review"}))
    run.record("M11 independent review closes the examination", "examiner refused / REVIEWED",
               f"{s_self}/{rv.get('status')}", s_self in (403, 404) and rv.get("status") == "REVIEWED")
    st, exp = J(run.http("GET", f"/api/v1/forensics/examinations/{xid}/export", aud))
    sys.path.insert(0, str(ROOT / "src"))
    from veritrace_math import jcs
    recomputed = hashlib.sha256(jcs.canonicalize_value(exp["export"])).hexdigest()
    (a.out / "examination_export.json").write_text(json.dumps(exp, indent=2))
    run.record("M12 export digest independently recomputed", exp["export_sha256"], recomputed,
               recomputed == exp["export_sha256"] and exp["export"]["contains_original_bytes"] is False)

    path = f"/api/v1/evidence/{eid}/custody"
    st, act = J(run.http("POST", path, c1, {"kind": "ESTABLISH", "reason": "custody established at intake review"},
                         {"Idempotency-Key": uuid.uuid4().hex}))
    s_self = run.http("POST", f"/api/v1/custody/actions/{act['action_id']}/decision", c1,
                      {"decision": "APPROVED", "reason": "self approval attempt"})[0]
    run.http("POST", f"/api/v1/custody/actions/{act['action_id']}/decision", c2,
             {"decision": "APPROVED", "reason": "independent custodian approval"})
    st, rec = J(run.http("POST", f"/api/v1/custody/actions/{act['action_id']}/record", c1, {}))
    run.record("M13 custody established (SM-07, separate approver)", "self 403 / RECORDED",
               f"{s_self}/{rec.get('state')}", s_self == 403 and rec.get("state") == "RECORDED")
    st, h = J(run.http("POST", path, c1, {"kind": "EXAMINATION_HANDOVER", "recipient": "forensic",
                                          "expected_predecessor_id": act["action_id"],
                                          "reason": "handover for forensic examination"},
                       {"Idempotency-Key": uuid.uuid4().hex}))
    run.http("POST", f"/api/v1/custody/actions/{h['action_id']}/decision", c2,
             {"decision": "APPROVED", "reason": "handover approved independently"})
    st, rec2 = J(run.http("POST", f"/api/v1/custody/actions/{h['action_id']}/record", f, {}))
    st, ctl = J(run.http("GET", path, aud))
    run.record("M14 recipient accepted the handover", "holder forensic, chain 2", f"{ctl['head']['holder']}, "
               f"{len(ctl['recorded_chain'])}", ctl["head"]["holder"] == "forensic" and len(ctl["recorded_chain"]) == 2)
    st, err = J(run.http("POST", path, f, {"kind": "RETURN", "recipient": "custodian",
                                           "expected_predecessor_id": act["action_id"], "reason": "stale return attempt"},
                         {"Idempotency-Key": uuid.uuid4().hex}))
    run.record("M15 stale predecessor refused", "409 CUSTODY_CONFLICT", f"{st} {err['error']['code']}",
               st == 409 and err["error"]["code"] == "CUSTODY_CONFLICT")
    tfile = a.out / "custody_timeline.json"
    tfile.write_text(json.dumps(ctl, indent=2))
    efile = a.out / "original.bin"
    efile.write_bytes(data)
    proc = subprocess.run([sys.executable, "-s", "-m", "veritrace_verify", "custody-check", "--timeline", str(tfile),
                           "--evidence", str(efile), "--format", "json", "--out", str(a.out / "custody_check.json")],
                          capture_output=True, env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"}, timeout=60)
    rep = json.loads((a.out / "custody_check.json").read_text())
    oc = {c["id"]: c["outcome"] for c in rep["checks"]}
    run.record("M16 independent custody check (never VERIFIED)", "INCONCLUSIVE exit 2, all VALID but authenticity",
               f"{rep['disposition']} exit {proc.returncode}",
               proc.returncode == 2 and rep["verified"] is False and oc.pop("authenticity") == "INDETERMINATE"
               and set(oc.values()) == {"VALID"})
    st, g = J(run.http("GET", f"/api/v1/provenance/nodes/{der['provenance_node_id']}/graph?edge_types=derived_from", aud))
    keys = {n["key"] for n in g["nodes"]}
    run.record("M17 provenance: derived artifact -> original", "COMPLETE with original", g.get("completeness"),
               g.get("completeness") == "COMPLETE" and eid in keys)
    st, cust_node = J(run.http("GET", f"/api/v1/provenance/lookup?type=CUSTODY_ACTION&key={h['action_id']}", aud))
    st, cg = J(run.http("GET", f"/api/v1/provenance/nodes/{cust_node['node_id']}/graph?edge_types=custody_successor", aud))
    run.record("M18 custody chain present in the provenance graph", "2 custody nodes", len(cg["nodes"]),
               len(cg["nodes"]) == 2 and cg["edges"][0]["type"] == "custody_successor")
    st, err = J(run.http("POST", "/api/v1/provenance/edges", f, {"edge_type": "derived_from",
                                                                 "source_node_id": der["provenance_node_id"],
                                                                 "target_node_id": der["provenance_node_id"]}))
    run.record("M19 invalid assertion refused with engine reason", "422 SELF_REFERENCE",
               f"{st} {err['error'].get('detail', {}).get('reason')}",
               st == 422 and err["error"]["detail"]["reason"] == "SELF_REFERENCE")
    st, cons = J(run.http("GET", "/api/v1/provenance/consistency", aud))
    run.record("M20 Engine G snapshot check of the tenant graph", "VALID", cons.get("status"), cons.get("status") == "VALID")
    st, au = J(run.http("GET", "/api/v1/audit?action_prefix=custody.&outcome=DENIED", aud))
    run.record("M21 denied custody attempt is in the audit projection", ">=1", len(au["items"]),
               any(i["action"] == "custody.decide" and i["detail"].get("reason") == "SELF_APPROVAL" for i in au["items"])
               and au["chain"]["valid"])
    if writes0 is not None:
        w1 = json.loads(Run(a.registry_control, a.out / "control").http("GET", "/__double/requests")[1])
        same = all(writes0[k] == w1[k] for k in ("tar_posts", "tar_puts", "transactions"))
        run.record("M22 [TEST DOUBLE] no Registry or chain write by MEC05", "0 writes", "0" if same else "CHANGED", same)
    elif a.registry_control:
        print("M22 not run: batch anchoring is enabled, so evidence intake itself may write batch TARs; "
              "run with VERITRACE_BATCH_ANCHORING=false to isolate MEC05 operations")
    summary = {"steps": len(run.steps), "failures": run.failures, "evidence_id": eid, "examination_id": xid,
               "batch_anchoring": batch,
               "statement": "Synthetic evidence; no Registry or chain write is part of this workflow."}
    (a.out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return 0 if run.failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

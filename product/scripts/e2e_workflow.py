#!/usr/bin/env python3
"""MEC03 §18 end-to-end workflow driver with evidence capture (extended for MEC04 chain binding).

Runs against a running VERITRACE API and whatever Registry/RPC it is configured for.
The run records which upstream it observed (genuine or TEST DOUBLE) and never asserts
genuine integration when the readiness report shows a test double.

    python3 scripts/e2e_workflow.py --credentials FILE --trust FILE --out DIR [--base URL]
        [--registry-control URL]   # only for the labelled test double: enables fault-mode steps

Every step records the request, HTTP status, a response digest, and expected versus
observed outcome in DIR/steps.jsonl and DIR/summary.json. Exit 0 only if every expectation held.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Run:
    def __init__(self, base: str, out: Path, *, fail_fast: bool = False):
        self.base, self.out = base.rstrip("/"), out
        out.mkdir(parents=True, exist_ok=not fail_fast)
        self.steps: list[dict] = []
        self.failures = 0
        self.fail_fast = fail_fast

    def http(self, method, path, token=None, body=None, headers=None):
        h = {"Host": "127.0.0.1"}
        h.update(headers or {})
        if token:
            h["Authorization"] = "Bearer " + token
        data = body
        if body is not None and not isinstance(body, bytes):
            data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, r.read(), dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers)

    def record(self, step: str, expected, observed, ok: bool, **evidence):
        entry = {"step": step, "expected": expected, "observed": observed, "result": "PASS" if ok else "FAIL",
                 "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **evidence}
        self.steps.append(entry)
        if not ok:
            self.failures += 1
        with open(self.out / "steps.jsonl", "a") as fh:
            fh.write(json.dumps(entry, default=str) + "\n")
        print(f"[{entry['result']}] {step}: expected={expected} observed={observed}", flush=True)
        if not ok and self.fail_fast:
            raise SystemExit("STOP: genuine workflow check failed. No retry.")
        return ok


def login(run: Run, creds: dict, tenant: str, user: str) -> str:
    pw = creds["tenants"][tenant]["principals"][user]["password"]
    st, body, _ = run.http("POST", "/api/v1/auth/login", body={"tenant": tenant, "username": user, "password": pw})
    run.record(f"login {tenant}/{user}", 200, st, st == 200)
    return json.loads(body)["token"]


def wait_for(run: Run, fn, predicate, timeout=60.0, interval=0.5):
    t0 = time.time()
    val = fn()
    while not predicate(val) and time.time() - t0 < timeout:
        time.sleep(interval)
        val = fn()
    return val


def rpc_head(url: str) -> int:
    req = urllib.request.Request(url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber",
                                                        "params": []}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        return int(json.loads(r.read())["result"], 16)


def wait_for_depth(run: Run, ready: dict, trust: Path, intent_id: str, token: str, timeout: float = 120.0) -> None:
    """Wait until the intent's containing block is ``min_confirmations`` deep (head - block + 1)."""
    need = int((ready["dependencies"].get("chain_trust") or {}).get("min_confirmations") or 1)
    if need <= 1:
        return
    d = json.loads(run.http("GET", f"/api/v1/registry/intents/{intent_id}", token)[1])
    blocks = [b.get("block_number") for b in d.get("bindings") or [] if b.get("block_number") is not None]
    obs = (((d.get("latest_attempt") or {}).get("observations") or {}).get("binding") or {}).get("evidence") or {}
    block = blocks[0] if blocks else obs.get("block_number")
    rpc_url = json.loads(trust.read_text())["networks"][0]["rpc_url"]
    t0 = time.time()
    while time.time() - t0 < timeout:
        head = rpc_head(rpc_url)
        if block is None and head is not None:
            block = head  # unknown containing block: wait the full depth from now
        if head - int(block) + 1 >= need:
            return
        time.sleep(0.5)


def verify_cli(package: Path, trust: Path, out: Path, *extra) -> tuple[int, dict]:
    env = {"PYTHONPATH": str(ROOT / "src"), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    proc = subprocess.run([sys.executable, "-s", "-m", "veritrace_verify", "verify", str(package), "--trust",
                           str(trust), "--format", "json", "--out", str(out), *extra], capture_output=True, env=env,
                          timeout=180)
    return proc.returncode, (json.loads(out.read_text()) if out.exists() else {})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8780")
    ap.add_argument("--credentials", required=True, type=Path)
    ap.add_argument("--trust", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--registry-control")
    ap.add_argument("--tar-profile", action="store_true",
                    help="register the VERITRACE evidence-manifest TAR profile first; the manifest TAR then points "
                         "to it (@context/@type). Writes one additional TAR.")
    ap.add_argument("--require-genuine", action="store_true",
                    help="abort unless readiness reports the declared GENUINE_LAB upstream (no test-double fallback)")
    a = ap.parse_args()
    if a.out.exists():
        if a.require_genuine:
            raise SystemExit("STOP: genuine workflow requires a fresh output directory.")
        shutil.rmtree(a.out)
    run = Run(a.base, a.out, fail_fast=a.require_genuine)
    creds = json.loads(a.credentials.read_text())

    # 1. readiness and upstream identity
    st, body, _ = run.http("GET", "/health/ready")
    ready = json.loads(body)
    (a.out / "readiness.json").write_text(json.dumps(ready, indent=2))
    upstream = ready["dependencies"]["registry"]["status"]
    genuine = ready["dependencies"]["registry"].get("genuine_compellio") is True
    run.record("1 application ready", 200, st, st == 200, registry=upstream, genuine_compellio=genuine)
    if a.require_genuine:
        registry = ready["dependencies"]["registry"]
        chain = ready["dependencies"].get("chain_trust", {})
        checks = {
            "genuine_registry_up": genuine and upstream == "UP",
            "single_tar": registry.get("batch_anchoring") is False,
            "migration_head_current": ready["dependencies"].get("migrations", {}).get("status") == "CURRENT",
            "pinned_chain": chain.get("status") == "PINNED" and chain.get("genesis_observed") == "MATCHES_PIN",
            "double_controls_disabled": not a.registry_control,
        }
        run.record("1b genuine preflight", "all checks true", checks, all(checks.values()))
    expect_status = "CONFIRMED_COMMITMENT" if genuine else "SIMULATED_COMMITMENT_TEST_DOUBLE"
    # With batch anchoring disabled (fixed-TAR-count authorizations) only the manifest TAR is written.
    batch_anchoring = ready["dependencies"]["registry"].get("batch_anchoring", True)

    # 2. authenticate; unauthenticated access is refused
    st, _, _ = run.http("GET", "/api/v1/evidence")
    run.record("2a unauthenticated product API refused", 401, st, st == 401)
    forensic = login(run, creds, "lab-alpha", "forensic")
    custodian = login(run, creds, "lab-alpha", "custodian")
    orgadmin = login(run, creds, "lab-alpha", "orgadmin")
    auditor = login(run, creds, "lab-alpha", "auditor")
    bravo = login(run, creds, "lab-bravo", "custodian")

    # 3-5. submit previously unknown synthetic evidence; persist; seal
    content = (f"SYNTHETIC EVIDENCE {uuid.uuid4()}\n" + "auth: Failed password for root from 198.51.100.23\n").encode()
    raw_sha = hashlib.sha256(content).hexdigest()
    st, body, _ = run.http("POST", "/api/v1/evidence?source_id=lab-host-01&media_type=text/plain&filename=auth.log",
                           forensic, content, {"Idempotency-Key": f"e2e-{uuid.uuid4().hex[:16]}"})
    receipt = json.loads(body)
    run.record("3 submit unknown synthetic evidence", 201, st, st == 201 and receipt.get("raw_sha256") == raw_sha,
               raw_sha256=raw_sha, receipt=receipt)
    eid = receipt["evidence_id"]
    st, body, _ = run.http("POST", "/api/v1/evidence?source_id=lab-host-01&media_type=text/plain", custodian, b"x",
                           {"Idempotency-Key": "e2e-denied-0001"})
    run.record("3b custodian lacks CAP-06-01 submit", 403, st, st == 403)
    detail = wait_for(run, lambda: json.loads(run.http("GET", f"/api/v1/evidence/{eid}", custodian)[1]),
                      lambda d: d.get("state") == "PUBLISHED")
    run.record("4-5 persisted, sealed, chained", "PUBLISHED", detail.get("state"),
               detail.get("state") == "PUBLISHED" and detail["raw_sha256"] == raw_sha and detail["chain"] is not None,
               manifest_sha256=(detail.get("manifest") or {}).get("sha256"), chain=detail.get("chain"))
    st, body, hdr = run.http("GET", f"/api/v1/evidence/{eid}/content", forensic)
    run.record("4b exact bytes retrievable", raw_sha, hashlib.sha256(body).hexdigest(),
               st == 200 and hashlib.sha256(body).hexdigest() == raw_sha)

    # 5c (optional). TAR profile: a record points to a profile that describes its type (Getting Started p.1)
    profile_tar = None
    if a.tar_profile:
        st, body, _ = run.http("POST", "/api/v1/registry/profiles/veritrace.evidence-manifest", custodian)
        pi = json.loads(body)
        run.record("5c TAR profile registration requested", 202, st, st == 202, intent_id=pi.get("intent_id"))
        pd = wait_for(run, lambda: json.loads(run.http("GET", f"/api/v1/registry/intents/{pi['intent_id']}",
                                                       custodian)[1]),
                      lambda d: d.get("state") in ("VERIFIED", "INVALID", "REJECTED", "MANUAL_REVIEW"), timeout=60)
        (a.out / "profile_intent.json").write_text(json.dumps(pd, indent=2, default=str))
        profile_tar = pd.get("tar_id")
        run.record("5d TAR profile anchored" + ("" if genuine else " [TEST DOUBLE]"), "VERIFIED", pd.get("state"),
                   pd.get("state") == "VERIFIED" and pd.get("genuine_anchor") is genuine and
                   pd.get("subject_type") == "TAR_PROFILE", tar_id=profile_tar, reason=pd.get("reason"))

    # 6-7. register through the secure gateway; independent chain verification
    st, body, _ = run.http("POST", f"/api/v1/evidence/{eid}/commitments", custodian)
    intent = json.loads(body)
    run.record("6 commitment requested through gateway", 202, st, st == 202, intent_id=intent.get("intent_id"))
    iid = intent["intent_id"]
    final = wait_for(run, lambda: json.loads(run.http("GET", f"/api/v1/registry/intents/{iid}", custodian)[1]),
                     lambda d: d.get("state") in ("VERIFIED", "INVALID", "REJECTED", "MANUAL_REVIEW"), timeout=60)
    (a.out / "intent.json").write_text(json.dumps(final, indent=2, default=str))
    run.record("7 commitment independently verified on chain" + ("" if genuine else " [TEST DOUBLE]"),
               "VERIFIED", final.get("state"), final.get("state") == "VERIFIED" and
               final.get("genuine_anchor") is genuine, tar_id=final.get("tar_id"), reason=final.get("reason"),
               upstream_kind=final.get("upstream_kind"), genuine_anchor=final.get("genuine_anchor"))
    if a.tar_profile:
        body7 = json.loads(final.get("payload") or "{}")
        run.record("7a manifest TAR points to its profile", f"@context {profile_tar}", body7.get("@context"),
                   bool(profile_tar) and body7.get("@context") == profile_tar and
                   body7.get("@type") == "veritrace:EvidenceManifestCommitment", record_type=body7.get("@type"))
    # 7b. MEC04: the eight assurance dimensions are reported separately; none may stand in for another.
    dims = {d["dimension"]: d["status"] for d in final.get("assurance", [])}
    ext = ("registry_submission", "registry_receipt", "event_binding", "network_identity", "confirmation")
    want_ext = "VALID" if genuine else "SIMULATED"
    run.record("7b assurance dimensions reported separately" + ("" if genuine else " [TEST DOUBLE]"),
               f"local VALID, signature VALID, external {want_ext}, final {'VALID' if genuine else 'SIMULATED'}",
               dims, len(dims) == 8 and dims.get("local_evidence_integrity") == "VALID" and
               dims.get("signature_validity") == "VALID" and all(dims.get(k) == want_ext for k in ext) and
               dims.get("final_disposition") == ("VALID" if genuine else "SIMULATED"))
    b0 = (final.get("bindings") or [{}])[0]
    run.record("7c receipt, event and confirmation evidence recorded", "MEC04_V1/SUCCESS/index 0/confirmed",
               f"{b0.get('evidence_profile')}/{b0.get('receipt_status')}/index {b0.get('chain_index')}/"
               f"{b0.get('confirmation_status')}",
               b0.get("evidence_profile") == "MEC04_V1" and b0.get("receipt_status") == "SUCCESS" and
               b0.get("chain_index") == 0 and b0.get("confirmation_status") == "CONFIRMED_LAB_POLICY" and
               bool(b0.get("tx_hash")) and bool(b0.get("genesis_hash")),
               tx_hash=b0.get("tx_hash"), log_index=b0.get("log_index"), confirmations=b0.get("confirmations"))
    # batch anchoring (innovation IN-05) happens asynchronously
    if batch_anchoring:
        wait_for(run, lambda: json.loads(run.http("GET", f"/api/v1/evidence/{eid}", custodian)[1]),
                 lambda d: d.get("batch") and any(i["subject_type"] == "MERKLE_BATCH" and i["state"] == "VERIFIED"
                                                  for i in d.get("registry_intents", [])), timeout=45)
    else:
        wait_for(run, lambda: json.loads(run.http("GET", f"/api/v1/evidence/{eid}", custodian)[1]),
                 lambda d: d.get("batch"), timeout=45)

    # 8. retrieve durable record
    st, body, _ = run.http("GET", f"/api/v1/evidence/{eid}", custodian)
    rec = json.loads(body)
    (a.out / "evidence_record.json").write_text(json.dumps(rec, indent=2, default=str))
    run.record("8 durable record retrieved", expect_status, rec.get("registry_status"),
               st == 200 and rec.get("registry_status") == expect_status,
               batch=rec.get("batch"), intents=[(i["subject_type"], i["state"]) for i in rec["registry_intents"]])

    # tenant isolation
    st, _, _ = run.http("GET", f"/api/v1/evidence/{eid}", bravo)
    run.record("T1 other tenant cannot see evidence", 404, st, st == 404)
    st, _, _ = run.http("GET", f"/api/v1/registry/intents/{iid}", bravo)
    run.record("T2 other tenant cannot see intent", 404, st, st == 404)

    # 9. package with separation of duties
    st, body, _ = run.http("POST", f"/api/v1/evidence/{eid}/packages", custodian)
    pkg = json.loads(body)
    run.record("9a package prepared", 201, st, st == 201, package_id=pkg.get("package_id"),
               includes_registry=pkg.get("includes_registry"), includes_merkle=pkg.get("includes_merkle"))
    pid = pkg["package_id"]
    st, _, _ = run.http("GET", f"/api/v1/packages/{pid}/download", custodian)
    run.record("9b download refused before approval", 409, st, st == 409)
    st, _, _ = run.http("POST", f"/api/v1/packages/{pid}/approve", custodian)
    run.record("9c requester cannot approve (CAP-23-02 approve not granted)", 404, st, st == 404)
    st, _, _ = run.http("POST", f"/api/v1/packages/{pid}/approve", orgadmin)
    run.record("9d distinct organization administrator approves", 200, st, st == 200)
    st, data, hdr = run.http("GET", f"/api/v1/packages/{pid}/download", custodian)
    pkg_path = a.out / "package.zip"
    pkg_path.write_bytes(data)
    run.record("9e package released", 200, st, st == 200 and hashlib.sha256(data).hexdigest() == pkg["package_sha256"],
               package_sha256=hashlib.sha256(data).hexdigest())
    with zipfile.ZipFile(pkg_path) as z:
        inv = json.loads(z.read("veritrace-package.json"))
        chain_ev = sorted(n for n in z.namelist() if n.endswith("/chain-evidence.json"))
    want_ev = (2 if batch_anchoring else 1) + (1 if a.tar_profile else 0)
    run.record("9f package v1 carries producer chain evidence (re-derived, not trusted, by the verifier)",
               f"v1 + {want_ev} chain-evidence files", f"{inv.get('schema')} + {len(chain_ev)}",
               inv.get("schema") == "veritrace-lab.verification-package/v1" and len(chain_ev) == want_ev,
               files=chain_ev, batch_anchoring=batch_anchoring)

    # 10. independent verification (separate process, own trust, own chain reads)
    code, rep = verify_cli(pkg_path, a.trust, a.out / "verify_original.json")
    main_rep = rep
    if genuine:
        run.record("10 independent verifier (genuine anchoring)", "VERIFIED/0", f"{rep.get('disposition')}/{code}",
                   code == 0 and rep.get("genuine_anchoring") is True,
                   checks={c["id"]: c["outcome"] for c in rep.get("checks", [])})
    else:
        run.record("10a [TEST DOUBLE] default profile cannot claim genuine anchoring", "INCONCLUSIVE/2",
                   f"{rep.get('disposition')}/{code}", code == 2 and rep.get("genuine_anchoring") is False,
                   checks={c["id"]: c["outcome"] for c in rep.get("checks", [])})
        code, rep = verify_cli(pkg_path, a.trust, a.out / "verify_original_simulated.json", "--profile",
                               "simulated-anchor")
        main_rep = rep
        run.record("10b [TEST DOUBLE] simulated-anchor profile", "VERIFIED_SIMULATED/4",
                   f"{rep.get('disposition')}/{code}", code == 4 and rep.get("genuine_anchoring") is False,
                   checks={c["id"]: c["outcome"] for c in rep.get("checks", [])})
        lie = json.loads(a.trust.read_text())
        for n in lie["networks"]:
            n["kind"] = "GENUINE"
        lp = a.out / "trust_double_declared_genuine.json"
        lp.write_text(json.dumps(lie))
        code, rep = verify_cli(pkg_path, lp, a.out / "verify_double_declared_genuine.json")
        run.record("10c [TEST DOUBLE] network falsely declared GENUINE is rejected", "FAILED/1",
                   f"{rep.get('disposition')}/{code}", code == 1 and any(
                       c["outcome"] == "UNTRUSTED" and c["reason"] == "SIMULATED_NETWORK_DECLARED_GENUINE"
                       for c in rep.get("checks", [])))

    if a.tar_profile:
        ref = next((c for c in main_rep.get("checks", [])
                    if c["id"] == "commitment_1_evidence_manifest_profile_reference"), {})
        run.record("10d independent verifier checks the profile reference", "VALID/MATCH",
                   f"{ref.get('outcome')}/{ref.get('reason')}", ref.get("outcome") == "VALID")

    # 11. outcome displayed by the frontend comes from this API (producer-hosted diagnostic run)
    st, body, _ = run.http("POST", f"/api/v1/packages/{pid}/verify", custodian)
    vr = json.loads(body)
    want = "VERIFIED" if genuine else "VERIFIED_SIMULATED"
    run.record("11 verification outcome available to frontend", want, vr.get("disposition"),
               st == 200 and vr.get("disposition") == want and vr.get("genuine_anchoring") is genuine,
               host_kind=vr.get("host_kind"), profile=vr.get("profile"))

    # 12. deliberately modified copies are rejected
    prof = () if genuine else ("--profile", "simulated-anchor")

    def tampered(name: str, mutate) -> Path:
        dst = a.out / f"tampered_{name}.zip"
        with zipfile.ZipFile(pkg_path) as zin, zipfile.ZipFile(dst, "w") as zout:
            for info in zin.infolist():
                zout.writestr(info, mutate(info.filename, zin.read(info.filename)))
        return dst
    flip = lambda f, b: (b[:-2] + bytes([b[-2] ^ 1]) + b[-1:]) if f == "evidence/original.bin" else b  # noqa: E731
    code, rep = verify_cli(tampered("evidence", flip), a.trust, a.out / "verify_tampered_evidence.json", *prof)
    run.record("12a modified evidence rejected", "FAILED/1", f"{rep.get('disposition')}/{code}",
               code == 1 and rep.get("disposition") == "FAILED")

    def rewrite_raw(f, b):
        return b.replace(b"198.51.100.23", b"198.51.100.24") if f == "evidence/original.bin" else b
    code, rep = verify_cli(tampered("evidence_resealed_inventory", rewrite_raw), a.trust, a.out / "verify_t2.json", *prof)
    run.record("12b modified evidence with consistent length rejected", "FAILED/1", f"{rep.get('disposition')}/{code}",
               code == 1)
    untrusted = json.loads(a.trust.read_text())
    untrusted["signing_keys"] = [k for k in untrusted["signing_keys"] if k["purpose"] != "MANIFEST"]
    ut = a.out / "trust_without_manifest_key.json"
    ut.write_text(json.dumps(untrusted))
    code, rep = verify_cli(pkg_path, ut, a.out / "verify_untrusted.json", *prof)
    run.record("12c unknown signer is UNTRUSTED not VERIFIED", "FAILED/1", f"{rep.get('disposition')}/{code}",
               code == 1 and any(c["id"] == "manifest_signer_trust" and c["outcome"] == "UNTRUSTED"
                                 for c in rep.get("checks", [])))
    traversal = a.out / "tampered_traversal.zip"
    shutil.copy(pkg_path, traversal)
    with zipfile.ZipFile(traversal, "a") as z:
        z.writestr("../escape.txt", b"x")
    code, rep = verify_cli(traversal, a.trust, a.out / "verify_traversal.json", *prof)
    run.record("12d path traversal package rejected before extraction", "FAILED/1",
               f"{rep.get('disposition')}/{code}", code == 1 and not (a.out.parent / "escape.txt").exists())
    # 12e/12f (MEC04.PUBLICATION): signer trust is tenant-scoped; no cross-tenant or unscoped authorization.
    foreign = json.loads(a.trust.read_text())
    for k in foreign["signing_keys"]:
        k["tenant_scope"] = [str(uuid.uuid4())]
    ft = a.out / "trust_scoped_to_other_tenant.json"
    ft.write_text(json.dumps(foreign))
    code, rep = verify_cli(pkg_path, ft, a.out / "verify_other_tenant_trust.json", *prof)
    run.record("12e trust scoped to another tenant cannot authorize this tenant's signer", "FAILED/1",
               f"{rep.get('disposition')}/{code}", code == 1 and any(
                   c["id"] == "manifest_signer_trust" and c["reason"] == "KEY_OUT_OF_SCOPE"
                   for c in rep.get("checks", [])))
    unscoped = json.loads(a.trust.read_text())
    for k in unscoped["signing_keys"]:
        k.pop("tenant_scope", None)
    ut2 = a.out / "trust_without_tenant_scope.json"
    ut2.write_text(json.dumps(unscoped))
    code, rep = verify_cli(pkg_path, ut2, a.out / "verify_unscoped_trust.json", *prof)
    run.record("12f trust without tenant scope authorizes no signer", "INCONCLUSIVE/2",
               f"{rep.get('disposition')}/{code}", code == 2 and any(
                   c["id"] == "manifest_signer_trust" and c["reason"] == "KEY_SCOPE_NOT_DECLARED"
                   for c in rep.get("checks", [])))

    # 13. dependency unavailable: verifier chain outage is INCONCLUSIVE, never VERIFIED
    dead = json.loads(a.trust.read_text())
    for n in dead["networks"]:
        n["rpc_url"] = "http://127.0.0.1:9"
    dt_ = a.out / "trust_rpc_unreachable.json"
    dt_.write_text(json.dumps(dead))
    code, rep = verify_cli(pkg_path, dt_, a.out / "verify_rpc_unavailable.json", *prof)
    run.record("13a chain unavailable -> INCONCLUSIVE", "INCONCLUSIVE/2", f"{rep.get('disposition')}/{code}",
               code == 2 and rep.get("disposition") == "INCONCLUSIVE")
    if a.registry_control:
        ctl = Run(a.registry_control, a.out / "control")
        ctl.http("POST", "/__double/fault", body={"mode": "ack_without_commit"})
        e2 = (f"SYNTHETIC {uuid.uuid4()}").encode()
        st, body, _ = run.http("POST", "/api/v1/evidence?source_id=lab-host-02&media_type=text/plain", forensic, e2,
                               {"Idempotency-Key": f"e2e-{uuid.uuid4().hex[:16]}"})
        e2id = json.loads(body)["evidence_id"]
        wait_for(run, lambda: json.loads(run.http("GET", f"/api/v1/evidence/{e2id}", custodian)[1]),
                 lambda d: d.get("state") == "PUBLISHED")
        i2 = json.loads(run.http("POST", f"/api/v1/evidence/{e2id}/commitments", custodian)[1])["intent_id"]
        d2 = wait_for(run, lambda: json.loads(run.http("GET", f"/api/v1/registry/intents/{i2}", custodian)[1]),
                      lambda d: d.get("state") in ("AMBIGUOUS", "MANUAL_REVIEW", "VERIFIED"), timeout=30)
        ctl.http("POST", "/__double/fault", body={"mode": "normal"})
        run.record("13b [TEST DOUBLE] Registry 201 without chain commitment is never VERIFIED",
                   "AMBIGUOUS|MANUAL_REVIEW", d2.get("state"), d2.get("state") in ("AMBIGUOUS", "MANUAL_REVIEW"),
                   reason=d2.get("reason"))

        def fault_case(step, mode, states, reason_prefix):
            ctl.http("POST", "/__double/fault", body={"mode": mode})
            try:
                body = (f"SYNTHETIC {mode} {uuid.uuid4()}").encode()
                st, b, _ = run.http("POST", "/api/v1/evidence?source_id=lab-host-02&media_type=text/plain", forensic,
                                    body, {"Idempotency-Key": f"e2e-{uuid.uuid4().hex[:16]}"})
                ev = json.loads(b)["evidence_id"]
                wait_for(run, lambda: json.loads(run.http("GET", f"/api/v1/evidence/{ev}", custodian)[1]),
                         lambda d: d.get("state") == "PUBLISHED")
                ii = json.loads(run.http("POST", f"/api/v1/evidence/{ev}/commitments", custodian)[1])["intent_id"]
                d = wait_for(run, lambda: json.loads(run.http("GET", f"/api/v1/registry/intents/{ii}", custodian)[1]),
                             lambda d: d.get("state") in states + ("VERIFIED",), timeout=40)
            finally:
                ctl.http("POST", "/__double/fault", body={"mode": "normal"})
            fd = {x["dimension"]: x["status"] for x in d.get("assurance", [])}
            run.record(step, f"{'|'.join(states)} ({reason_prefix}…)", f"{d.get('state')} ({d.get('reason')})",
                       d.get("state") in states and (d.get("reason") or "").startswith(reason_prefix) and
                       fd.get("final_disposition") != "VALID", assurance=fd)

        fault_case("13c [TEST DOUBLE] reverted receipt is never VERIFIED", "receipt_reverted", ("INVALID",),
                   "TRANSACTION_REVERTED")
        fault_case("13d [TEST DOUBLE] missing receipt is never VERIFIED", "receipt_missing", ("MANUAL_REVIEW",),
                   "RECEIPT_UNAVAILABLE")
        fault_case("13e [TEST DOUBLE] event for another version index is never VERIFIED", "event_wrong_index",
                   ("INVALID",), "WRONG_VERSION")
        fault_case("13f [TEST DOUBLE] contradictory Registry receipt route is never VERIFIED",
                   "receipt_route_contradiction", ("INVALID",), "REGISTRY_MISMATCH")

        # MEC04.02: a synthetic reproduction of the historical raw-representation INVALID, then a read-only
        # requalification through the API. The original INVALID is retained; no Registry or chain write occurs.
        ctl.http("POST", "/__double/fault", body={"mode": "raw_quoted_mislabelled"})
        try:
            body = (f"SYNTHETIC requalification {uuid.uuid4()}").encode()
            st, b, _ = run.http("POST", "/api/v1/evidence?source_id=lab-host-02&media_type=text/plain", forensic,
                                body, {"Idempotency-Key": f"e2e-{uuid.uuid4().hex[:16]}"})
            ev = json.loads(b)["evidence_id"]
            wait_for(run, lambda: json.loads(run.http("GET", f"/api/v1/evidence/{ev}", custodian)[1]),
                     lambda d: d.get("state") == "PUBLISHED")
            iq = json.loads(run.http("POST", f"/api/v1/evidence/{ev}/commitments", custodian)[1])["intent_id"]
            dq = wait_for(run, lambda: json.loads(run.http("GET", f"/api/v1/registry/intents/{iq}", custodian)[1]),
                          lambda d: d.get("state") in ("INVALID", "VERIFIED"), timeout=40)
        finally:
            ctl.http("POST", "/__double/fault", body={"mode": "normal"})
        # Under a minimum-depth rule (PUBLIC_TESTNET_DEPTH) a requalification read right after inclusion is
        # correctly CONFIRMATION_PENDING; wait for the configured depth first. No-op for LAB_ANVIL_INCLUSION (1).
        wait_for_depth(run, ready, a.trust, iq, custodian)
        writes0 = json.loads(ctl.http("GET", "/__double/requests")[1])
        rpath = f"/api/v1/registry/intents/{iq}/requalifications"
        st_a, _, _ = run.http("POST", rpath, auditor, {"reason": "auditor must not be able to requalify"})
        st_r, rb, _ = run.http("POST", rpath, custodian, {"reason": "MEC04.02 E2E read-only requalification"})
        rq = json.loads(rb) if st_r == 201 else {}
        writes1 = json.loads(ctl.http("GET", "/__double/requests")[1])
        dq2 = json.loads(run.http("GET", f"/api/v1/registry/intents/{iq}", auditor)[1])
        no_writes = all(writes0[k] == writes1[k] for k in ("tar_posts", "tar_puts", "transactions"))
        run.record("13g [TEST DOUBLE] quoted raw bytes are an exact-byte mismatch (historical INVALID reproduced)",
                   "INVALID (REGISTRY_MISMATCH)", f"{dq.get('state')} ({dq.get('reason')})",
                   dq.get("state") == "INVALID" and dq.get("reason") == "REGISTRY_MISMATCH")
        run.record("13h [TEST DOUBLE] read-only requalification: new record, original INVALID retained, zero writes",
                   "404/201 REQUALIFIED_SIMULATED INVALID genuine=False writes=0",
                   f"{st_a}/{st_r} {rq.get('outcome')} {dq2.get('state')} "
                   f"genuine={dq2.get('disposition', {}).get('genuine')} writes={0 if no_writes else 'CHANGED'}",
                   st_a == 404 and st_r == 201 and rq.get("outcome") == "REQUALIFIED_SIMULATED" and
                   rq.get("dispatches_before") == rq.get("dispatches_after") == 1 and dq2.get("state") == "INVALID"
                   and dq2.get("disposition", {}).get("genuine") is False and no_writes and
                   all(x.get("accept") == "text/plain" for x in writes1["raw_requests"][len(writes0["raw_requests"]):]),
                   requalification=rq, double_writes={"before": {k: writes0[k] for k in ("tar_posts", "tar_puts",
                                                                                           "transactions")},
                                                      "after": {k: writes1[k] for k in ("tar_posts", "tar_puts",
                                                                                         "transactions")}})
    summary = {"steps": len(run.steps), "failures": run.failures, "registry_upstream": upstream,
               "genuine_compellio": genuine,
               "evidence_id": eid, "intent_id": iid, "package_id": pid,
               "statement": ("TEST DOUBLE run: demonstrates product logic only; not genuine Compellio evidence."
                             if upstream == "UP_TEST_DOUBLE" else "Upstream reported as genuine by readiness.")}
    (a.out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return 0 if run.failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

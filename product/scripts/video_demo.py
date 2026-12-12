#!/usr/bin/env python3
"""Presenter for the demo video (SUB-05): runs the live shots of docs/competition/VIDEO_SCRIPT.md one scene at a time.

Every live scene calls the running laboratory API and the standalone verifier for real; nothing on screen is
pre-recorded except scene 4, which reads the committed genuine-run records and re-checks their SHA256SUMS.

Safety rules (VIDEO_SCRIPT.md, "Recording rules"):
  * the API must be on loopback, and its readiness must report a TEST DOUBLE Registry. A genuine Registry is refused:
    filming never makes a genuine write; genuine material is shown only as recorded evidence (scene 4);
  * no registry-control or fault injection is used;
  * tokens, passwords, credentials and host paths are never printed. Files are named relative to --out.

  LAB_DIR=$(mktemp -d) scripts/lab-up.sh fresh --double
  python3 scripts/video_demo.py --credentials "$LAB_DIR/credentials.json" --trust "$LAB_DIR/trust.json" \\
      --out "$LAB_DIR/video"            # Enter advances; --auto 6 advances every 6 s; --scene 4 runs one scene
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import time
import uuid
import zipfile
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
_spec = importlib.util.spec_from_file_location("e2e_workflow", ROOT / "scripts" / "e2e_workflow.py")
e2e = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(e2e)

LAB = "LABORATORY · TEST DOUBLE"
EVIDENCE = REPO / "docs" / "evidence"
# Scene 4 shows every committed genuine run, oldest first. In each group the first directory that exists is shown:
# a later complete run replaces the earlier PARTIAL one of the same kind.
RECORD_GROUPS = (
    ("COMPETITION_GENUINE",),                                                   # AUTH-02, 10 Dec, local chain
    ("COMPETITION_GENUINE_PROFILE",),                                           # AUTH-03, TAR Profile
    ("COMPETITION_TESTNET_V5", "COMPETITION_TESTNET_V4", "COMPETITION_TESTNET"),  # testnet (AUTH-09 / -07 / -04)
    ("BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5", "BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4",
     "BCBCTI_PRODUCT_SUBMISSION_GENUINE"),                                      # BCBCTI (AUTH-08 / -06 / -05)
)
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
BOLD, DIM, GREEN, RED, YELLOW, CYAN, RESET = "\033[1m", "\033[2m", "\033[32m", "\033[31m", "\033[33m", "\033[36m", "\033[0m"


class Refused(SystemExit):
    pass


def width() -> int:
    return max(60, min(110, shutil.get_terminal_size((100, 30)).columns))


_ANSI = re.compile(r"\033\[[0-9;]*m")


def clip(line: str) -> str:
    """Clip to the terminal width, counting visible characters only (colour codes take no columns)."""
    w = width()
    if len(_ANSI.sub("", line)) <= w:
        return line
    out, seen = [], 0
    for part in re.split(r"(\033\[[0-9;]*m)", line):
        if _ANSI.fullmatch(part):
            out.append(part)
            continue
        take = part[: max(0, w - 1 - seen)]
        out.append(take)
        seen += len(take)
    return "".join(out) + "…" + RESET


def banner(n: int, title: str, label: str) -> None:
    w = width()
    print("\n" + CYAN + "═" * w + RESET)
    print(f"{BOLD}  {n}. {title}{RESET}")
    print(f"{YELLOW}  [{label}]{RESET}")
    print(CYAN + "═" * w + RESET)


def row(name: str, value, ok: bool | None = None) -> None:
    mark = "  " if ok is None else (f"{GREEN}✔{RESET} " if ok else f"{RED}✘{RESET} ")
    print(clip(f"  {mark}{name:<32} {value}"))


def cmd(text: str) -> None:
    for i, part in enumerate(textwrap.wrap(text, width() - 6, break_on_hyphens=False)):
        print(f"{DIM}  {'$' if i == 0 else ' '} {part}{RESET}")


class Demo:
    def __init__(self, a):
        self.a = a
        self.out = a.out
        self.run = e2e.Run(a.base, a.out)
        self.creds = json.loads(a.credentials.read_text())
        self.state: dict = {}

    # ---- pacing ------------------------------------------------------------------------------------------------
    def pause(self) -> None:
        if self.a.auto is not None:
            time.sleep(self.a.auto)
        elif sys.stdin.isatty():
            input(f"{DIM}  ↵{RESET}")

    def http(self, method, path, token=None, body=None, headers=None):
        st, raw, _ = self.run.http(method, path, token, body, headers)
        return st, raw

    def login(self, tenant: str, user: str) -> str:
        pw = self.creds["tenants"][tenant]["principals"][user]["password"]
        st, raw = self.http("POST", "/api/v1/auth/login", body={"tenant": tenant, "username": user, "password": pw})
        if st != 200:
            raise Refused(f"STOP: login {tenant}/{user} returned {st}")
        return json.loads(raw)["token"]

    # ---- admission -----------------------------------------------------------------------------------------------
    def admit(self) -> dict:
        host = urlparse(self.a.base).hostname
        if host not in LOOPBACK:
            raise Refused(f"REFUSED_NON_LOOPBACK_API: {host}. Film only the local laboratory.")
        st, raw = self.http("GET", "/health/ready")
        ready = json.loads(raw) if st == 200 else {}
        reg = (ready.get("dependencies") or {}).get("registry") or {}
        if reg.get("genuine_compellio") is not False or reg.get("declared_upstream_kind") != "TEST_DOUBLE":
            raise Refused("REFUSED_GENUINE_REGISTRY: readiness does not report a TEST DOUBLE Registry. Filming "
                          "never writes to a genuine Registry; genuine runs appear only as recorded evidence "
                          "(scene 4).")
        return ready

    # ---- scenes --------------------------------------------------------------------------------------------------
    def s1_intake(self) -> None:
        banner(1, "Evidence intake: exact bytes, hashed, signed and sealed per tenant", LAB)
        s = self.state
        s["forensic"], s["custodian"] = self.login("lab-alpha", "forensic"), self.login("lab-alpha", "custodian")
        s["orgadmin"], s["bravo"] = self.login("lab-alpha", "orgadmin"), self.login("lab-bravo", "custodian")
        content = (f"SYNTHETIC EVIDENCE {uuid.uuid4()}\nauth: Failed password for root from 198.51.100.23\n").encode()
        sha = hashlib.sha256(content).hexdigest()
        cmd("POST /api/v1/evidence   (analyst, tenant lab-alpha, synthetic auth.log)")
        st, raw = self.http("POST", "/api/v1/evidence?source_id=lab-host-01&media_type=text/plain&filename=auth.log",
                            s["forensic"], content, {"Idempotency-Key": f"video-{uuid.uuid4().hex[:16]}"})
        rec = json.loads(raw)
        s["eid"] = rec["evidence_id"]
        row("HTTP status", st, st == 201)
        row("SHA-256 of submitted bytes", sha)
        row("SHA-256 recorded by product", rec.get("raw_sha256"), rec.get("raw_sha256") == sha)
        d = e2e.wait_for(self.run, lambda: json.loads(self.http("GET", f"/api/v1/evidence/{s['eid']}",
                                                                s["custodian"])[1]),
                         lambda d: d.get("state") == "PUBLISHED")
        row("state", d.get("state"), d.get("state") == "PUBLISHED")
        row("signed manifest SHA-256", (d.get("manifest") or {}).get("sha256"))
        row("audit chain entry", "present" if d.get("chain") else "missing", bool(d.get("chain")))
        st, _ = self.http("GET", f"/api/v1/evidence/{s['eid']}", s["bravo"])
        row("other tenant (lab-bravo) reads it", f"{st} (not visible)", st == 404)
        st, _ = self.http("POST", "/api/v1/evidence?source_id=x&media_type=text/plain", s["custodian"], b"x",
                          {"Idempotency-Key": f"video-deny-{uuid.uuid4().hex[:8]}"})
        row("custodian submits (no CAP-06-01)", f"{st} refused", st == 403)

    def s2_commit(self) -> None:
        banner(2, "Registry commitment through the gateway, then independent chain check", LAB)
        s = self.state
        cmd(f"POST /api/v1/evidence/{s['eid'][:8]}…/commitments")
        st, raw = self.http("POST", f"/api/v1/evidence/{s['eid']}/commitments", s["custodian"])
        iid = json.loads(raw)["intent_id"]
        row("request accepted (durable intent)", st, st == 202)
        f = e2e.wait_for(self.run, lambda: json.loads(self.http("GET", f"/api/v1/registry/intents/{iid}",
                                                                s["custodian"])[1]),
                         lambda d: d.get("state") in ("VERIFIED", "INVALID", "REJECTED", "MANUAL_REVIEW"), timeout=60)
        b0 = (f.get("bindings") or [{}])[0]
        row("TAR", f.get("tar_id"))
        row("block / transaction", f"{b0.get('block_number')} / {b0.get('tx_hash')}")
        row("receipt", b0.get("receipt_status"), b0.get("receipt_status") == "SUCCESS")
        row("intent state", f.get("state"), f.get("state") == "VERIFIED")
        row("genuine anchor", f"{f.get('genuine_anchor')}  (TEST DOUBLE, labelled)", f.get("genuine_anchor") is False)
        dims = {d["dimension"]: d["status"] for d in f.get("assurance", [])}
        row("assurance dimensions", f"{len(dims)} reported separately; external = "
            f"{dims.get('registry_submission')}", len(dims) == 8)
        e2e.wait_for(self.run, lambda: json.loads(self.http("GET", f"/api/v1/evidence/{s['eid']}",
                                                            s["custodian"])[1]), lambda d: d.get("batch"), timeout=45)

    def s3_release(self) -> None:
        banner(3, "Release package: a second person must approve", LAB)
        s = self.state
        st, raw = self.http("POST", f"/api/v1/evidence/{s['eid']}/packages", s["custodian"])
        pkg = json.loads(raw)
        pid = pkg["package_id"]
        row("package prepared (custodian)", st, st == 201)
        st, _ = self.http("GET", f"/api/v1/packages/{pid}/download", s["custodian"])
        row("download before approval", f"{st} refused", st == 409)
        st, _ = self.http("POST", f"/api/v1/packages/{pid}/approve", s["custodian"])
        row("requester approves own package", f"{st} refused", st in (403, 404))
        st, _ = self.http("POST", f"/api/v1/packages/{pid}/approve", s["orgadmin"])
        row("second administrator approves", st, st == 200)
        st, data, _ = self.run.http("GET", f"/api/v1/packages/{pid}/download", s["custodian"])
        path = self.out / "package.zip"
        path.write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        row("package released", st, st == 200)
        row("package SHA-256 = prepared digest", sha, sha == pkg.get("package_sha256"))
        s["package"] = path

    def s4_recorded(self) -> None:
        shown = 0
        for group in RECORD_GROUPS:
            name = next((n for n in group if (EVIDENCE / n).is_dir()), None)
            if name is None or (self.a.records and name not in self.a.records):
                continue
            d = EVIDENCE / name
            if (d / "RECORD.json").is_file():
                self._registry_record(name, d)
            elif (d / "summary.json").is_file():
                self._bcbcti_record(name, d)
            elif (d / "run-context" / "RUN_CONTEXT.json").is_file():
                self._context_only_record(name, d)
            else:
                continue
            for sub in (d, d / "run-context"):
                if (sub / "SHA256SUMS").is_file():
                    rel = sub.relative_to(REPO).as_posix()
                    cmd(f"sha256sum -c {rel}/SHA256SUMS")
                    ok, total = self.sha256sums(sub)
                    row("checksums" if sub == d else "run-context checksums", f"{ok}/{total} OK",
                        ok == total and total > 0)
            shown += 1
            self.pause()
        if not shown:
            banner(4, "Recorded genuine run", "RECORDED EVIDENCE")
            row("records", "none found in this checkout", False)

    def _registry_record(self, name: str, d: Path) -> None:
        rec = json.loads((d / "RECORD.json").read_text())
        when = ((rec.get("intent") or {}).get("created_at") or "")[:10]
        banner(4, f"Recorded genuine run: docs/evidence/{name}",
               f"RECORDED EVIDENCE \u00b7 {when} \u00b7 {rec.get('label', 'NO LABEL')}")
        print(clip(f"  {rec.get('statement', '')}"))
        for key in ("tar_profile", "intent"):
            i = rec.get(key) or {}
            if not i:
                continue
            b0 = (i.get("bindings") or [{}])[0]
            row(f"{key} TAR", i.get("tar_id"))
            row(f"{key} block / tx", f"{b0.get('block_number')} / {b0.get('tx_hash')}")
            row(f"{key} state", f"{i.get('state')}  genuine_anchor={i.get('genuine_anchor')}",
                i.get("state") == "VERIFIED")
        v = rec.get("independent_verifier") or {}
        if v:
            row("independent verifier", f"{v.get('disposition')}  exit {v.get('exit_code')}  genuine_anchoring="
                f"{v.get('genuine_anchoring')}", v.get("disposition") == "VERIFIED" and v.get("exit_code") == 0)
        for link in rec.get("explorer_links") or []:
            row("explorer", link)

    def _bcbcti_record(self, name: str, d: Path) -> None:
        """bcbcti_submission_run.py output (steps.jsonl, summary.json); PARTIAL when any step failed. From v5 the
        binding may be VERIFIED by the M12 Registry-and-chain check."""
        summ = json.loads((d / "summary.json").read_text())
        sub, rec = summ.get("submission") or {}, summ.get("reconciliation") or {}
        failures, steps = summ.get("failures"), summ.get("steps")
        partial = " \u00b7 PARTIAL" if failures else ""
        banner(4, f"Recorded genuine BCBCTI submission: docs/evidence/{name}",
               f"RECORDED EVIDENCE \u00b7 {(sub.get('created_at') or '')[:10]} \u00b7 GENUINE BCBCTI \u00b7 LOCAL LAB "
               f"CHAIN{partial}")
        print(clip(f"  {summ.get('statement', '')}"))
        row("steps", f"{steps - failures}/{steps} passed" if isinstance(steps, int) else steps, failures == 0)
        dispatch = sub.get("dispatch") or {}
        row("dispatch (write-once)", f"HTTP {dispatch.get('http_status')}  external_writes={sub.get('external_writes')}",
            dispatch.get("http_status") == 202 and sub.get("external_writes") == 1)
        row("submission state", sub.get("state"), sub.get("state") == "MANIFEST_PENDING")
        b = rec.get("binding") or {}
        if b.get("reason") == "M12_REGISTRY_AND_CHAIN_VERIFIED":
            # v5: the TAR was read back from the Registry, references the object and is bound on chain.
            m12 = b.get("m12") or {}
            row("manifest TAR binding", f"{b.get('binding')} {b.get('reason')}", b.get("binding") == "VERIFIED")
            reg, chain = m12.get("registry") or {}, m12.get("chain") or {}
            if reg or chain:
                row("Registry / chain", f"{reg.get('outcome')} / {chain.get('classification')}",
                    reg.get("outcome") == "MATCH" and chain.get("classification") == "BOUND")
        else:
            row("manifest reconciliation", f"{b.get('binding')} {b.get('reason')}  (never VERIFIED without M12)",
                b.get("binding") == "INDETERMINATE")

    def _context_only_record(self, name: str, d: Path) -> None:
        """A genuine run that stopped before the record tool ran: only run-context/RUN_CONTEXT.json exists."""
        ctx = json.loads((d / "run-context" / "RUN_CONTEXT.json").read_text())
        tar, net, stop = ctx.get("profileTar") or {}, ctx.get("network") or {}, ctx.get("stop") or {}
        banner(4, f"Recorded genuine run: docs/evidence/{name}",
               f"RECORDED EVIDENCE \u00b7 {(tar.get('requestedAt') or '')[:10]} \u00b7 GENUINE COMPELLIO REGISTRY \u00b7 "
               f"{(net.get('name') or '').upper()} \u00b7 {ctx.get('result', 'PARTIAL')}")
        print(clip(f"  {ctx.get('statement', '')}"))
        row("TAR", tar.get("tar_id"))
        row("block / tx", f"{tar.get('block')} / {tar.get('transaction')}", tar.get("receiptStatus") == 1)
        row("stopped at", f"{stop.get('step')}: {stop.get('observed')} {stop.get('reason')}", False)

    @staticmethod
    def sha256sums(d: Path) -> tuple[int, int]:
        ok = total = 0
        for line in (d / "SHA256SUMS").read_text().splitlines():
            if not line.strip():
                continue
            digest, name = line.split(None, 1)
            name = name.lstrip("*")
            total += 1
            f = d / name
            if f.is_file() and hashlib.sha256(f.read_bytes()).hexdigest() == digest:
                ok += 1
        return ok, total

    def verifier(self, package: Path, trust: Path, *extra) -> int:
        env = {"PYTHONPATH": str(ROOT / "src"), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        shown = " ".join(["veritrace-verify verify", package.name, "--trust", trust.name, *extra])
        cmd(shown)
        p = subprocess.run([sys.executable, "-s", "-m", "veritrace_verify", "verify", str(package), "--trust",
                            str(trust), *extra], capture_output=True, text=True, env=env, timeout=180)
        lines = p.stdout.splitlines()
        checks = [ln for ln in lines if ln.startswith("  ") and ln.split()[0] in
                  ("VALID", "INVALID", "SIMULATED", "UNVERIFIED", "INDETERMINATE", "NOT_APPLICABLE")]
        bad = [ln for ln in checks if ln.split()[0] not in ("VALID", "NOT_APPLICABLE")]
        print(f"  {len(checks)} checks: {len(checks) - len(bad)} VALID or not applicable, {len(bad)} other")
        for ln in bad[:4]:
            print(clip(f"  {RED}{ln.strip()}{RESET}"))
        for ln in lines:
            if ln.startswith(("DISPOSITION", "GENUINE ANCHORING")):
                colour = GREEN if "VERIFIED" in ln and "exit 0" in ln else YELLOW if "exit 4" in ln else RED
                print(f"  {BOLD}{colour}{ln}{RESET}")
        return p.returncode

    def s5_verify(self) -> None:
        banner(5, "Recipient runs the standalone verifier: own trust file, own chain reads", LAB)
        pkg, trust = self.state["package"], self.a.trust
        code = self.verifier(pkg, trust)
        row("default profile on a TEST DOUBLE", f"exit {code}: cannot claim genuine anchoring", code == 2)
        self.pause()
        code = self.verifier(pkg, trust, "--profile", "simulated-anchor")
        row("simulated-anchor profile", f"exit {code}: VERIFIED_SIMULATED, never VERIFIED", code == 4)

    def s6_tamper(self) -> None:
        banner(6, "One changed byte fails; an unreachable chain is inconclusive", LAB)
        pkg = self.state["package"]
        bad = self.out / "package-one-byte-changed.zip"
        with zipfile.ZipFile(pkg) as zin, zipfile.ZipFile(bad, "w") as zout:
            for info in zin.infolist():
                b = zin.read(info.filename)
                if info.filename == "evidence/original.bin":
                    b = b[:-2] + bytes([b[-2] ^ 1]) + b[-1:]
                zout.writestr(info, b)
        code = self.verifier(bad, self.a.trust, "--profile", "simulated-anchor")
        row("one byte of the evidence changed", f"exit {code}", code == 1)
        self.pause()
        dead = json.loads(self.a.trust.read_text())
        for n in dead["networks"]:
            n["rpc_url"] = "http://127.0.0.1:9"
        dtrust = self.out / "trust-chain-unreachable.json"
        dtrust.write_text(json.dumps(dead))
        code = self.verifier(pkg, dtrust, "--profile", "simulated-anchor")
        row("chain unreachable", f"exit {code}", code == 2)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="http://127.0.0.1:8780")
    ap.add_argument("--credentials", required=True, type=Path)
    ap.add_argument("--trust", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--auto", type=float, help="advance every N seconds instead of waiting for Enter")
    ap.add_argument("--scene", type=int, choices=range(1, 7), help="run scenes 1..N needed for this scene, show N")
    ap.add_argument("--records", nargs="*", help="scene 4: only these evidence directories (default: every one)")
    a = ap.parse_args()
    if a.out.exists():
        shutil.rmtree(a.out)
    a.out.mkdir(parents=True)
    demo = Demo(a)
    try:
        if a.scene != 4:
            demo.admit()
    except Refused as r:
        print(str(r), file=sys.stderr)
        return 3
    scenes = [demo.s1_intake, demo.s2_commit, demo.s3_release, demo.s4_recorded, demo.s5_verify, demo.s6_tamper]
    if a.scene == 4:
        demo.s4_recorded()
        return 0
    for i, scene in enumerate(scenes, 1):
        if a.scene and i == 4 and a.scene != 4:
            continue
        silent = a.scene is not None and i < a.scene
        if silent:
            with open(os.devnull, "w") as null:
                saved, sys.stdout = sys.stdout, null
                try:
                    scene()
                finally:
                    sys.stdout = saved
            continue
        scene()
        if i != 4:
            demo.pause()
        if a.scene and i == a.scene:
            break
    print(f"\n{DIM}  end of demo. Files in --out: {', '.join(sorted(p.name for p in a.out.iterdir()))}{RESET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

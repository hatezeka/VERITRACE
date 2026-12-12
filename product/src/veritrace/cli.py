"""VERITRACE operator CLI (isolated-laboratory profile).

    python -m veritrace db migrate | db status
    python -m veritrace keys init --tenant-id UUID
    python -m veritrace tenant create --slug SLUG --name NAME
    python -m veritrace principal create --tenant SLUG --username U --display D --roles ACT-X[,ACT-Y] [--service]
    python -m veritrace principal set-state --tenant SLUG --username U --state SUSPENDED|ACTIVE|REVOKED
    python -m veritrace lab bootstrap --credentials-out FILE   (demo tenant + principals, generated passwords)
    python -m veritrace admission configure-lab --tenant SLUG [--tenant SLUG]   (laboratory admission budgets)
    python -m veritrace ai register-synthetic-model --tenant SLUG --submitted-by USER   (SYNTHETIC ML candidate)
    python -m veritrace verifier export-trust --tenant-id UUID --out FILE   (keys scoped to that tenant only)
    python -m veritrace registry pin-code --tar-id URN       (observe and print the contract code hash)
    python -m veritrace registry observe-network             (read-only: chain ID and genesis for operator review)
    python -m veritrace registry observe-creation --tar-id URN  (read-only: creation-code digest of a TAR's creation tx)
    python -m veritrace registry export-commitment --tenant-id UUID --intent-id UUID --out DIR  (read-only export)
    python -m veritrace audit verify --tenant SLUG
    python -m veritrace serve | worker run [--once]

Administrative commands connect as the owner role; ``serve``/``worker`` use the runtime role.
Passwords are read from stdin or generated; they are never accepted as arguments.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import secrets
import sys
import uuid
from pathlib import Path

from . import logs
from .config import load_settings
from .db import migrate, pgwire
from .db.pool import Tx
from .identity import hash_password
from .keys import KeyNotProvisioned, Keyring, init_keys

DEMO_PRINCIPALS = [
    ("forensic", "Forensic acquisition workstation (lab)", ["ACT-FORENSIC", "ACT-COLLECTOR"], "HUMAN"),
    ("custodian", "Evidence custodian (lab)", ["ACT-CUSTODIAN"], "HUMAN"),
    ("orgadmin", "Organization administrator (lab)", ["ACT-ORG-ADMIN"], "HUMAN"),
    ("auditor", "Security auditor (lab)", ["ACT-AUDITOR"], "HUMAN"),
    ("platform", "Platform administrator (lab)", ["ACT-PLATFORM"], "HUMAN"),
    ("collector-01", "Automated collector (lab)", ["ACT-COLLECTOR"], "SERVICE"),
    # MEC05: second examiner and second custodian, so separation of duties (requester, approver, recipient,
    # reviewer) can be exercised with distinct identities.
    ("forensic-2", "Second forensic examiner (lab)", ["ACT-FORENSIC"], "HUMAN"),
    ("custodian-2", "Second evidence custodian (lab)", ["ACT-CUSTODIAN"], "HUMAN"),
    # v6: ML inference and model lifecycle (CAP-18-01..03) with distinct submitter, validator and approver.
    ("analyst", "Security analyst (lab)", ["ACT-ANALYST"], "HUMAN"),
    ("analyst-2", "Second security analyst (lab, model validation)", ["ACT-ANALYST"], "HUMAN"),
    ("soc-manager", "SOC manager (lab, model approval)", ["ACT-SOC-MANAGER"], "HUMAN"),
]


def owner_conn(s) -> pgwire.Connection:
    if s.db_owner_password is None:
        sys.exit("VERITRACE_DB_OWNER_PASSWORD is required for administrative commands")
    return pgwire.connect(host=s.db_host, port=s.db_port, user=s.db_owner_user, database=s.db_name,
                          password=s.db_owner_password.get_secret_value(), application_name="veritrace-admin")


def _tx(conn, tenant_id=None):
    conn.execute("BEGIN")
    conn.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (str(tenant_id) if tenant_id else "",))


def _tenant_id(conn, slug: str) -> str:
    row = conn.execute("SELECT vt.admin_tenant_by_slug($1) AS tenant_id", (slug,)).one()
    if row["tenant_id"] is None:
        sys.exit(f"unknown tenant {slug}")
    return row["tenant_id"]


def create_tenant(conn, slug: str, name: str) -> str:
    tid = str(uuid.uuid4())
    _tx(conn, tid)
    conn.execute("INSERT INTO vt.tenant (tenant_id, slug, display_name) VALUES ($1,$2,$3)", (tid, slug, name))
    conn.execute("COMMIT")
    return tid


def provision_lab_keys(conn, data_dir: Path, tenant_id: str | None) -> tuple[list[str], list[dict]]:
    keyring = Keyring(data_dir, tenant_id)
    _tx(conn, keyring.tenant_id)
    try:
        if keyring.tenant_id and conn.execute(
            "SELECT tenant_id FROM vt.tenant WHERE tenant_id = $1", (keyring.tenant_id,)
        ).one() is None:
            raise KeyNotProvisioned("Unknown laboratory tenant.")
        created = init_keys(keyring.data_dir)
        keyring.register(Tx(conn))
        public = keyring.public_trust_entries()
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    return created, public


def create_principal(conn, tenant_id: str, username: str, display: str, roles: list[str], password: str,
                     kind: str = "HUMAN") -> str:
    pid = str(uuid.uuid4())
    _tx(conn, tenant_id)
    conn.execute("INSERT INTO vt.principal (principal_id, tenant_id, username, display_name, password_hash, kind) "
                 "VALUES ($1,$2,$3,$4,$5,$6)", (pid, tenant_id, username, display, hash_password(password), kind))
    conn.execute("INSERT INTO vt.membership (tenant_id, principal_id, roles) VALUES ($1,$2,$3)",
                 (tenant_id, pid, tuple(roles)))
    conn.execute("COMMIT")
    return pid


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="veritrace")
    sub = ap.add_subparsers(dest="cmd", required=True)
    db = sub.add_parser("db").add_subparsers(dest="sub", required=True)
    db.add_parser("migrate")
    db.add_parser("status")
    key_init = sub.add_parser("keys").add_subparsers(dest="sub", required=True).add_parser("init")
    key_init.add_argument("--tenant-id", help="bind new laboratory signing keys to this tenant UUID")
    tn = sub.add_parser("tenant").add_subparsers(dest="sub", required=True).add_parser("create")
    tn.add_argument("--slug", required=True)
    tn.add_argument("--name", required=True)
    pr = sub.add_parser("principal").add_subparsers(dest="sub", required=True)
    pc = pr.add_parser("create")
    for a in ("--tenant", "--username", "--display", "--roles"):
        pc.add_argument(a, required=True)
    pc.add_argument("--service", action="store_true")
    ps = pr.add_parser("set-state")
    for a in ("--tenant", "--username", "--state"):
        ps.add_argument(a, required=True)
    lab = sub.add_parser("lab").add_subparsers(dest="sub", required=True).add_parser("bootstrap")
    lab.add_argument("--credentials-out", required=True)
    lab.add_argument("--tenant", default="lab-alpha")
    lab.add_argument("--second-tenant", default="lab-bravo")
    ai = sub.add_parser("ai").add_subparsers(dest="sub", required=True).add_parser("register-synthetic-model")
    ai.add_argument("--tenant", required=True)
    ai.add_argument("--submitted-by", required=True, help="username holding ai.ml.candidate.train")
    ai.add_argument("--model-id", default="b01-synthetic")
    ai.add_argument("--version", default="1")
    ai.add_argument("--algorithm", default="RANDOM_FOREST",
                    choices=("ISOLATION_FOREST", "LOGISTIC_REGRESSION", "RANDOM_FOREST"))
    ai.add_argument("--units", type=int, default=3000)
    ai.add_argument("--seed", type=int, default=20261208)
    adm = sub.add_parser("admission").add_subparsers(dest="sub", required=True).add_parser("configure-lab")
    adm.add_argument("--tenant", action="append", required=True, help="tenant slug; repeat for several")
    ve = sub.add_parser("verifier").add_subparsers(dest="sub", required=True).add_parser("export-trust")
    ve.add_argument("--out", required=True)
    ve.add_argument("--tenant-id", required=True,
                    help="tenant UUID; every exported key is scoped to this tenant only (no cross-tenant trust)")
    rgs = sub.add_parser("registry").add_subparsers(dest="sub", required=True)
    rg = rgs.add_parser("pin-code")
    rg.add_argument("--tar-id", required=True)
    rgs.add_parser("observe-network")
    rx = rgs.add_parser("export-commitment", help="read-only export of an intent's exact payload and write response")
    rx.add_argument("--tenant-id", required=True)
    rx.add_argument("--intent-id", required=True)
    rx.add_argument("--out", required=True)
    rc = rgs.add_parser("observe-creation")
    rc.add_argument("--tar-id", required=True)
    rc.add_argument("--creation-code-length", type=int, default=8690,
                    help="length from the pinned upstream source (DCAPv2Definition.cs at 341ddd7a: 8690)")
    au = sub.add_parser("audit").add_subparsers(dest="sub", required=True).add_parser("verify")
    au.add_argument("--tenant", required=True)
    sub.add_parser("serve")
    wk = sub.add_parser("worker").add_subparsers(dest="sub", required=True).add_parser("run")
    wk.add_argument("--once", action="store_true")
    args = ap.parse_args(argv)
    logs.configure(os.environ.get("VERITRACE_LOG_LEVEL", "INFO"))
    s = load_settings()

    if args.cmd == "db":
        conn = owner_conn(s)
        if args.sub == "migrate":
            print(json.dumps({"applied": migrate.upgrade(conn), "status": migrate.status(conn)}, default=str))
        else:
            print(json.dumps(migrate.status(conn), default=str))
        return 0
    if args.cmd == "keys":
        conn = owner_conn(s)
        try:
            created, keys = provision_lab_keys(conn, s.data_dir, args.tenant_id)
        except (ValueError, KeyNotProvisioned) as e:
            sys.exit(str(e))
        finally:
            conn.close()
        print(json.dumps({"created": created, "keys": keys}))
        return 0
    if args.cmd == "tenant":
        conn = owner_conn(s)
        try:
            tenant_id = create_tenant(conn, args.slug, args.name)
            provision_lab_keys(conn, s.data_dir, tenant_id)
        finally:
            conn.close()
        print(json.dumps({"tenant_id": tenant_id}))
        return 0
    if args.cmd == "admission":
        # Laboratory budgets for the shared admission queue (analysis jobs). Not approved production budgets.
        from vt_admission.client import AdmissionStore
        conn = owner_conn(s)
        store = AdmissionStore()
        try:
            tids = [_tenant_id(conn, slug) for slug in args.tenant]
            _tx(conn)
            conn.execute("SET LOCAL ROLE veritrace_definer")
            store.set_global_config(Tx(conn), max_running=2, max_queued=50, lease_seconds=120, max_attempts=2,
                                    actor="lab-configure")
            for tid in tids:
                store.set_tenant_quota(Tx(conn), tenant_id=tid, max_running=1, max_queued=10,
                                       byte_budget=8 * 1024 * 1024, window_seconds=600, max_job_bytes=256 * 1024,
                                       max_run_seconds=90, actor="lab-configure")
            conn.execute("COMMIT")
        finally:
            conn.close()
        print(json.dumps({"configured": args.tenant, "profile": "LAB_PROVISIONAL"}))
        return 0
    if args.cmd == "ai":
        from .ai_models import register_synthetic_model
        conn = owner_conn(s)
        try:
            out = register_synthetic_model(conn, s.data_dir, _tenant_id(conn, args.tenant), args.submitted_by,
                                           model_id=args.model_id, version=args.version, algorithm=args.algorithm,
                                           units=args.units, seed=args.seed)
        finally:
            conn.close()
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "principal":
        conn = owner_conn(s)
        tid = _tenant_id(conn, args.tenant)
        if args.sub == "create":
            pw = sys.stdin.readline().rstrip("\n") if not sys.stdin.isatty() else getpass.getpass("password: ")
            pid = create_principal(conn, tid, args.username, args.display, args.roles.split(","), pw,
                                   "SERVICE" if args.service else "HUMAN")
            print(json.dumps({"principal_id": pid}))
        else:
            _tx(conn, tid)
            n = conn.execute("UPDATE vt.principal SET state = $1 WHERE username = $2", (args.state, args.username))
            if args.state != "ACTIVE":
                conn.execute("UPDATE vt.session SET revoked_at = now(), revoked_reason = 'PRINCIPAL_' || $1 "
                             "WHERE revoked_at IS NULL AND principal_id IN (SELECT principal_id FROM vt.principal "
                             "WHERE username = $2)", (args.state, args.username))
            conn.execute("COMMIT")
            print(json.dumps({"updated": n.rowcount}))
        return 0
    if args.cmd == "lab":
        conn = owner_conn(s)
        creds = {"profile": "isolated-laboratory", "tenants": {}}
        for slug in (args.tenant, args.second_tenant):
            tid = create_tenant(conn, slug, f"Laboratory tenant {slug}")
            provision_lab_keys(conn, s.data_dir, tid)
            creds["tenants"][slug] = {"tenant_id": tid, "principals": {}}
            for username, display, roles, kind in DEMO_PRINCIPALS:
                pw = secrets.token_urlsafe(18)
                create_principal(conn, tid, username, display, roles, pw, kind)
                creds["tenants"][slug]["principals"][username] = {"password": pw, "roles": roles}
        out = Path(args.credentials_out)
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(creds, fh, indent=2)
        print(json.dumps({"tenants": list(creds["tenants"]), "credentials_file": str(out)}))
        return 0
    if args.cmd == "verifier":
        tenant_id = str(uuid.UUID(args.tenant_id))
        kr = Keyring(s.data_dir, tenant_id)
        conn = owner_conn(s)
        _tx(conn, tenant_id)  # the tenant_self RLS policy shows only this tenant's own row
        row = conn.execute("SELECT slug FROM vt.tenant WHERE tenant_id = $1", (tenant_id,)).one()
        # MEC04.01: each key's lifecycle state comes from the authoritative key registry (vt.keyref).
        states = {r["key_id"]: (r["state"], bytes(r["public_key"]).hex(), r["purpose"]) for r in conn.execute(
            "SELECT k.key_id, k.state, k.public_key, k.purpose FROM vt.keyref AS k "
            "JOIN vt.key_tenant_binding AS b USING (key_id) WHERE b.tenant_id = $1", (tenant_id,)).dicts()}
        conn.execute("ROLLBACK")
        conn.close()
        if row is None:
            sys.exit(f"unknown tenant {tenant_id}")
        try:
            public = kr.public_trust_entries()
        except KeyNotProvisioned as e:
            sys.exit(str(e))
        keys = []
        for k in public:
            reg = states.get(k["key_id"])
            if reg is None or reg[1:] != (k["public_key_hex"], k["purpose"]):
                sys.exit(f"key {k['key_id']} is not registered consistently in vt.keyref; refusing to export trust")
            keys.append(dict(k, tenant_scope=[tenant_id], key_state=reg[0]))
        trust = {"schema": "veritrace.verifier-trust/v1",
                 "note": "Independent trust configuration for the laboratory verifier. Distribute out of band.",
                 "tenant_scope": {"tenant_id": tenant_id, "tenant_slug": row["slug"],
                                  "rule": "keys authorize packages of this tenant only; only ACTIVE keys verify; "
                                          "time-bounded keys are INDETERMINATE (no trusted signing time); "
                                          "laboratory policy, PD-04 open"},
                 "signing_keys": keys, "networks": []}
        if s.rpc_url:
            # MEC04: every identity value below must come from trusted provisioning evidence, never from the
            # endpoint being trusted. The producer exports them only as a convenience for its own diagnostics.
            trust["networks"].append({"chain_id": s.chain_id, "rpc_url": s.rpc_url,
                                      "kind": "GENUINE" if s.upstream_kind == "GENUINE_LAB" else "TEST_DOUBLE",
                                      "genesis_hash": s.genesis_hash,
                                      "expected_code_sha256": s.expected_tar_code_sha256,
                                      "expected_creation_code_sha256": s.expected_creation_code_sha256,
                                      "creation_code_length": s.creation_code_length,
                                      "confirmation_policy": s.confirmation_policy,
                                      "min_confirmations": s.min_confirmations,
                                      "registry_base_url": s.registry_base_url})
        Path(args.out).write_text(json.dumps(trust, indent=2))
        print(json.dumps({"written": args.out, "networks": len(trust["networks"])}))
        return 0
    if args.cmd == "registry" and args.sub == "export-commitment":
        # MEC04.02: inputs for `veritrace_verify verify-commitment`; read-only, tenant-scoped by RLS.
        tenant_id, intent_id = str(uuid.UUID(args.tenant_id)), str(uuid.UUID(args.intent_id))
        conn = owner_conn(s)
        _tx(conn, tenant_id)
        it = conn.execute("SELECT intent_id, state, reason, tar_id, registry_version, payload, upstream_kind "
                          "FROM vt.reg_intent WHERE intent_id = $1", (intent_id,)).one()
        resp = conn.execute("SELECT response_body FROM vt.ext_attempt WHERE intent_id = $1 AND kind = 'DISPATCH' "
                            "AND state = 'RESPONDED' AND http_status IN (200, 201) ORDER BY attempt_no DESC LIMIT 1",
                            (intent_id,)).one()
        dispatches = conn.execute("SELECT count(*) AS n FROM vt.ext_attempt WHERE intent_id = $1 AND kind = 'DISPATCH'",
                                  (intent_id,)).one()["n"]
        conn.execute("ROLLBACK")
        conn.close()
        if it is None:
            sys.exit("intent not visible in this tenant")
        if resp is None or not it["tar_id"]:
            sys.exit("no acknowledged Registry write response is retained for this intent")
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "payload.bin").write_bytes(bytes(it["payload"]))
        (out / "write-response.json").write_bytes(bytes(resp["response_body"]))
        meta = {"intent_id": intent_id, "state": it["state"], "reason": it["reason"], "tar_id": it["tar_id"],
                "registry_version": it["registry_version"], "upstream_kind": it["upstream_kind"],
                "dispatch_attempts": dispatches,
                "payload_sha256": hashlib.sha256(bytes(it["payload"])).hexdigest()}
        (out / "intent.json").write_text(json.dumps(meta, indent=2))
        print(json.dumps(meta))
        return 0
    if args.cmd == "registry" and args.sub == "observe-creation":
        from .registry import binding as B
        from .registry.commitment import parse_tar_id
        from .registry.transport import Rpc
        _, address = parse_tar_id(args.tar_id)
        rpc = Rpc(s.rpc_url)
        head = rpc.head()
        creates = [lg for lg in rpc.logs(address, B.UPDATED_TOPIC, head) or []
                   if len(lg.get("topics", [])) > 1 and int(lg["topics"][1], 16) == 0]
        if len(creates) != 1:
            print(json.dumps({"error": f"expected exactly one Updated(0, ...) log, found {len(creates)}"}))
            return 1
        lg = creates[0]
        tx = rpc.transaction(lg["transactionHash"]) or {}
        inp = bytes.fromhex((tx.get("input") or "0x")[2:])
        n = args.creation_code_length
        event_checksum = (B.decode_string(lg.get("data", "")) or "").lower()
        print(json.dumps({"tar_id": args.tar_id, "tx_hash": lg["transactionHash"], "to": tx.get("to"),
                          "input_size": len(inp), "creation_code_length": n,
                          "creation_code_sha256": hashlib.sha256(inp[:n]).hexdigest(),
                          "constructor_checksum_at_offset": "0x" + inp[n + 32:n + 64].hex(),
                          "event_checksum": event_checksum,
                          "decomposition_consistent": tx.get("to") in (None, "") and
                          "0x" + inp[n + 32:n + 64].hex() == event_checksum,
                          "action": "Read-only. Pin VERITRACE_EXPECTED_CREATION_CODE_SHA256 and "
                                    "VERITRACE_CREATION_CODE_LENGTH only if creation_code_sha256 equals the value "
                                    "derived from the pinned upstream source and decomposition_consistent is true."}))
        return 0
    if args.cmd == "registry" and args.sub == "observe-network":
        from .registry.transport import Rpc
        rpc = Rpc(s.rpc_url)
        genesis = (rpc.block_at(0) or {}).get("hash")
        print(json.dumps({"rpc_url": s.rpc_url, "chain_id": rpc.chain_id(), "genesis_hash": genesis, "head": rpc.head(),
                          "configured_genesis_hash": s.genesis_hash,
                          "matches_configured": (genesis == s.genesis_hash) if s.genesis_hash else None,
                          "action": "Read-only observation. Compare with the genesis recorded independently at "
                                    "laboratory provisioning before setting VERITRACE_GENESIS_HASH; never adopt an "
                                    "endpoint-reported value without that comparison."}))
        return 0
    if args.cmd == "registry":
        from .registry.commitment import parse_tar_id
        from .registry.transport import Rpc
        chain_id, address = parse_tar_id(args.tar_id)
        rpc = Rpc(s.rpc_url)
        block, block_hash = rpc.block()
        code = rpc.code(address, block)
        print(json.dumps({"chain_id": rpc.chain_id(), "tar_chain_id": chain_id, "address": address, "block": block,
                          "block_hash": block_hash, "code_size": len(code),
                          "code_sha256": hashlib.sha256(code).hexdigest(),
                          "action": "Review, then set VERITRACE_EXPECTED_TAR_CODE_SHA256 to pin the contract identity"}))
        return 0
    if args.cmd == "audit":
        from .audit import verify_chain
        from .db.pool import Database
        conn = owner_conn(s)
        tid = _tenant_id(conn, args.tenant)
        d = Database(host=s.db_host, port=s.db_port, name=s.db_name, user=s.db_app_user,
                     password=s.db_app_password.get_secret_value())
        with d.tenant_tx(tid) as t:
            res = verify_chain(t, tid)
        print(json.dumps(res))
        return 0 if res["valid"] else 1
    if args.cmd == "serve":
        import uvicorn
        from .api import create_app
        uvicorn.run(create_app(s), host=s.bind_host, port=s.bind_port, log_config=None, server_header=False,
                    proxy_headers=False, access_log=False)
        return 0
    if args.cmd == "worker":
        from .api import Services
        services = Services(s)
        if args.once:
            n = 0
            while services.worker.run_once():
                n += 1
            print(json.dumps({"processed": n}))
        else:
            services.worker._loop()
        return 0
    return 64

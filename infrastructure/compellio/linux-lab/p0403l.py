"""P04.03L — Linux cloud laboratory contract experiments.

New experiment identities; historical P04.01–P04.02.02 Windows-native results
are not modified or re-labelled. Every verdict below is computed from captured
bytes and independent chain reads, never asserted.

Usage: python3 p0403l.py --work DIR --anvil BIN --registry DLL --bcbcti DLL --out EVIDENCE_DIR
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import concurrent.futures as cf
import json
import platform
import subprocess
import time
import uuid
from pathlib import Path

import lablib as L

REPO = Path(__file__).resolve().parents[3]
JSON_HDR = {"Content-Type": "application/json", "Accept": "application/json"}
TAR = "/api/v1/TAR"
JSON_WS = b" \t\r\n"


def root_slice(raw: bytes) -> bytes:
    """Lexical root element: the transmitted bytes minus insignificant outer whitespace (RFC 8259 §2)."""
    return raw.strip(JSON_WS)


class Run:
    def __init__(self, args):
        self.args = args
        self.out = Path(args.out)
        self.out.mkdir(parents=True, exist_ok=True)
        self.work = Path(args.work)
        self.lab = L.Lab(self.work, Path(args.anvil), Path(args.registry), Path(args.bcbcti),
                         registry_image=args.registry_image or None)
        self.rpc = L.Rpc()
        self.http_log = open(self.out / "HTTP_EVIDENCE.jsonl", "w")
        self.results = {}

    def req(self, label, method, path, body=None, headers=None, port=L.REGISTRY_PORT, timeout=120):
        ex = L.http(port, method, path, body, headers if headers is not None else JSON_HDR, label, timeout)
        self.http_log.write(json.dumps(ex.record()) + "\n")
        self.http_log.flush()
        return ex

    def create(self, label, raw: bytes):
        return self.req(label, "POST", TAR, raw)

    def write(self, name, obj):
        (self.out / name).write_text(json.dumps(obj, indent=1, ensure_ascii=False) + "\n")

    # --------------------------------------------------------------- E0
    def e0_identity(self):
        def sh(cmd):
            return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
        accounts, _ = self.lab.accounts()
        ident = {
            "experiment": "P04.03L-E0", "utc": L.utc_now(), "host": platform.platform(),
            "registry": {"commit": sh(["git", "-C", self.args.registry_src, "rev-parse", "HEAD"]),
                         "mode": "locked OCI image" if self.args.registry_image else "source build",
                         "image": self.args.registry_image or None,
                         "image_id": sh(["docker", "image", "inspect", "-f", "{{.Id}}", self.args.registry_image])
                         if self.args.registry_image else None,
                         "assembly_sha256": None if self.args.registry_image
                         else L.sha256_hex(Path(self.args.registry).read_bytes())},
            "bcbcti": {"commit": sh(["git", "-C", self.args.bcbcti_src, "rev-parse", "HEAD"]),
                       "assembly_sha256": L.sha256_hex(Path(self.args.bcbcti).read_bytes()),
                       "patched": False},
            "anvil": {"version": sh([self.args.anvil, "--version"]),
                      "binary_sha256": L.sha256_hex(Path(self.args.anvil).read_bytes())},
            "dotnet": {"sdks": sh(["dotnet", "--list-sdks"]).splitlines(),
                       "runtimes": sh(["dotnet", "--list-runtimes"]).splitlines()},
            "chain_id": int(self.rpc.call("eth_chainId", []), 16),
            "signer_address": accounts[0],
            "selectors": {"getChecksum(uint256)": L.SEL_GET_CHECKSUM, "totalVersions()": L.SEL_TOTAL_VERSIONS,
                          "owner()": L.SEL_OWNER},
            "bindings": {"rpc": f"{L.HOST}:{L.RPC_PORT}", "registry": f"{L.HOST}:{L.REGISTRY_PORT}",
                         "bcbcti": f"{L.HOST}:{L.BCBCTI_PORT}"},
        }
        self.write("IDENTITY.json", ident)
        return ident

    # --------------------------------------------------------------- E1
    def e1_checksum(self):
        """Registry commitment representation vs transmitted bytes, lexical root and RFC 8785."""
        vectors = json.loads((REPO / "docs/integrations/runtime/P04_JCS_VECTORS.json").read_text())["vectors"]
        cases = []
        for v in vectors:
            for i, text in enumerate(v.get("inputs_utf8", [])):
                cases.append((f"{v['id']}.{i}", text.encode("utf-8"), v.get("expected_sha256"), v.get("expected_jcs_utf8")))
        extra = {
            "X01-outer-whitespace": b'\n  {"a":1,"b":2}  \n',
            "X02-escaped-ascii": b'{"a":"\\u0041"}',
            "X03-number-lexeme": b'{"a":1.0,"b":1e2}',
            "X04-duplicate-key": b'{"a":1,"a":2}',
            "X05-compact-canonical": b'{"a":1,"b":2}',
        }
        for k, raw in extra.items():
            cases.append((k, raw, None, None))
        rows = []
        for cid, raw, jcs_sha, jcs_text in cases:
            start = self.rpc.block_number()
            ex = self.create(f"E1-{cid}", raw)
            row = {"case": cid, "transmitted_sha256": L.sha256_hex(raw),
                   "root_slice_sha256": L.sha256_hex(root_slice(raw)),
                   "jcs_reference_sha256": jcs_sha, "status": ex.status}
            if ex.status == 201:
                doc = ex.json()
                addr = L.address_of(doc["id"])
                row.update(tar_id=doc["id"], receipt=doc["receipt"],
                           registry_checksum=doc["checksum"].lower().removeprefix("0x"),
                           chain_checksum=self.rpc.checksum(addr, 0),
                           chain_versions=self.rpc.total_versions(addr))
                rawr = self.req(f"E1-{cid}-raw", "GET", f"{TAR}/version/raw/{doc['id']}:1", headers={"Accept": "text/plain"})
                canr = self.req(f"E1-{cid}-canon", "GET", f"{TAR}/version/canonicalized/{doc['id']}:1",
                                headers={"Accept": "text/plain"})
                row.update(raw_route_sha256=L.sha256_hex(rawr.body), canonical_route_sha256=L.sha256_hex(canr.body),
                           raw_equals_canonical_route=rawr.body == canr.body)
                row["registry_eq_chain"] = row["registry_checksum"] == row["chain_checksum"]
                row["registry_eq_root_slice"] = row["registry_checksum"] == row["root_slice_sha256"]
                row["registry_eq_transmitted"] = row["registry_checksum"] == row["transmitted_sha256"]
                row["registry_eq_jcs"] = (jcs_sha is not None and row["registry_checksum"] == jcs_sha)
                row["raw_route_eq_root_slice"] = rawr.body == root_slice(raw)
            row["blocks"] = [start, self.rpc.block_number()]
            rows.append(row)
        created = [r for r in rows if r["status"] == 201]
        summary = {
            "cases": len(rows), "created": len(created),
            "registry_eq_chain": sum(r["registry_eq_chain"] for r in created),
            "registry_eq_root_slice": sum(r["registry_eq_root_slice"] for r in created),
            "registry_eq_transmitted": sum(r["registry_eq_transmitted"] for r in created),
            "registry_eq_jcs_where_reference": f"{sum(r['registry_eq_jcs'] for r in created if r['jcs_reference_sha256'])}"
                                               f"/{sum(1 for r in created if r['jcs_reference_sha256'])}",
            "raw_equals_canonical_route": sum(r["raw_equals_canonical_route"] for r in created),
            "raw_route_eq_root_slice": sum(r["raw_route_eq_root_slice"] for r in created),
        }
        summary["verdict"] = ("ROOT_SLICE_SHA256_CONFIRMED" if created and
                              summary["registry_eq_root_slice"] == summary["registry_eq_chain"] == len(created)
                              else "UNEXPLAINED")
        self.results["E1"] = summary
        self.write("E1_CHECKSUM_REPRESENTATION.json", {"experiment": "P04.03L-E1", "summary": summary, "rows": rows})

    # --------------------------------------------------------------- E2
    def e2_errors_and_limits(self):
        """REG01.1 wire errors and request limits; every case also checks for chain side effects."""
        big = lambda n: b'{"p":"' + b"a" * n + b'"}'
        cases = [
            ("empty-body", b"", JSON_HDR),
            ("malformed", b'{"a":', JSON_HDR),
            ("text-plain", b'{"a":1}', {"Content-Type": "text/plain"}),
            ("no-content-type", b'{"a":1}', {}),
            ("root-null", b"null", JSON_HDR),
            ("root-number", b"42", JSON_HDR),
            ("root-array", b"[1,2]", JSON_HDR),
            ("trailing-garbage", b'{"a":1} x', JSON_HDR),
            ("deep-nesting-65", b"[" * 65 + b"]" * 65, JSON_HDR),
            ("size-1MiB", big(1 << 20), JSON_HDR),
        ]
        if self.args.approved_protocol:  # oversize cases exceed approved sizing (CONTINUATION 01 §7)
            cases += [("size-29MB", big(29_000_000), JSON_HDR), ("size-31MB", big(31_000_000), JSON_HDR)]
        rows = []
        for name, body, hdr in cases:
            b0 = self.rpc.block_number()
            ex = self.req(f"E2-{name}", "POST", TAR, body, hdr, timeout=300)
            b1 = self.rpc.block_number()
            rows.append({"case": name, "request_bytes": len(body), "status": ex.status,
                         "content_type": ex.response_headers.get("content-type"),
                         "elapsed_ms": round(ex.elapsed_ms, 1), "new_blocks": b1 - b0,
                         "transport_error": ex.error,
                         "body_prefix": ex.body[:300].decode("utf-8", "replace")})
        reads = []
        for name, path in [("get-unknown-urn", f"{TAR}/urn:tar:eip155.31337:0x0000000000000000000000000000000000000001"),
                           ("version-no-colon", f"{TAR}/version/raw/abc"),
                           ("version-not-number", f"{TAR}/version/raw/urn:tar:x"),
                           ("receipt-short", f"{TAR}/receipt/123"),
                           ("receipt-absent", f"{TAR}/receipt/{uuid.UUID(int=0)}")]:
            ex = self.req(f"E2-{name}", "GET", path)
            reads.append({"case": name, "status": ex.status, "content_type": ex.response_headers.get("content-type"),
                          "body_prefix": ex.body[:200].decode("utf-8", "replace")})
        ex = self.req("E2-put-unknown", "PUT", f"{TAR}/urn:tar:eip155.31337:0x0000000000000000000000000000000000000001",
                      b'{"a":1}')
        reads.append({"case": "put-unknown", "status": ex.status, "content_type": ex.response_headers.get("content-type")})
        self.results["E2"] = {"writes": {r["case"]: r["status"] for r in rows},
                              "writes_with_chain_side_effect": [r["case"] for r in rows if r["new_blocks"]],
                              "reads": {r["case"]: r["status"] for r in reads}}
        self.write("E2_ERRORS_AND_LIMITS.json", {"experiment": "P04.03L-E2", "writes": rows, "reads": reads})

    # --------------------------------------------------------------- E3
    def e3_chain_failure(self):
        """REG03.1 chain-failure mapping: unreachable RPC and reverted push, then reconciliation."""
        rows = {}
        base = self.create("E3-base", b'{"fixture":"E3","v":1}').json()
        tar_id, addr = base["id"], L.address_of(base["id"])
        rows["base"] = {"tar_id": tar_id, "chain_versions": self.rpc.total_versions(addr)}

        # (a) RPC unreachable: restart the Registry pointing at a closed loopback port.
        storage = self.work / "registry-main"
        self.lab.start_registry(storage, rpc_port=1)
        upd = self.req("E3-update-rpc-down", "PUT", f"{TAR}/{tar_id}", b'{"fixture":"E3","v":2}')
        crt = self.create("E3-create-rpc-down", b'{"fixture":"E3","v":"create-while-down"}')
        self.lab.start_registry(storage, rpc_port=L.RPC_PORT)
        latest = self.req("E3-latest-after-rpc-down", "GET", f"{TAR}/{tar_id}")
        rows["rpc_down"] = {
            "update_status": upd.status, "update_body": upd.body[:400].decode("utf-8", "replace"),
            "create_status": crt.status, "create_body_prefix": crt.body[:200].decode("utf-8", "replace"),
            "registry_latest_version": latest.json().get("version") if latest.status == 200 else None,
            "chain_versions": self.rpc.total_versions(addr),
        }

        # (b) Reverted push: Registry signs with a different development account (not the contract owner).
        self.lab.start_registry(storage, signer_index=1)
        upd2 = self.req("E3-update-wrong-signer", "PUT", f"{TAR}/{tar_id}", b'{"fixture":"E3","v":3}')
        self.lab.start_registry(storage, signer_index=0)
        latest2 = self.req("E3-latest-after-revert", "GET", f"{TAR}/{tar_id}")
        rows["revert"] = {"update_status": upd2.status,
                          "registry_latest_version": latest2.json().get("version") if latest2.status == 200 else None,
                          "chain_versions": self.rpc.total_versions(addr),
                          "contract_owner": self.rpc.owner(addr)}

        # (c) A subsequent successful update: does Registry version N still bind to chain index N-1?
        upd3 = self.req("E3-update-ok", "PUT", f"{TAR}/{tar_id}", b'{"fixture":"E3","v":4}')
        doc3 = upd3.json() if upd3.status in (200, 201) else {}
        chain_n = self.rpc.total_versions(addr)
        binding = []
        for v in range(1, (doc3.get("version") or 0) + 1):
            r = self.req(f"E3-raw-v{v}", "GET", f"{TAR}/version/raw/{tar_id}:{v}", headers={"Accept": "text/plain"})
            digest = L.sha256_hex(r.body) if r.status == 200 else None
            idx = v - 1
            on_chain = self.rpc.checksum(addr, idx) if idx < chain_n else None
            found_at = next((i for i in range(chain_n) if self.rpc.checksum(addr, i) == digest), None)
            binding.append({"registry_version": v, "payload_sha256": digest, "candidate_index": idx,
                            "chain_checksum_at_candidate": on_chain, "matches_candidate": digest == on_chain,
                            "found_at_index": found_at})
        rows["after_success"] = {"update_status": upd3.status, "registry_version": doc3.get("version"),
                                 "chain_versions": chain_n, "binding": binding}
        reg_versions = doc3.get("version") or 0
        silent = [k for k in ("rpc_down", "revert") if rows[k]["update_status"] in (200, 201)]
        self.results["E3"] = {
            "silent_success_without_commitment": silent,
            "registry_versions": reg_versions, "chain_versions": chain_n,
            "uncommitted_registry_versions": [b["registry_version"] for b in binding if b["found_at_index"] is None],
            "index_binding_broken": [b["registry_version"] for b in binding if not b["matches_candidate"]],
            "create_while_rpc_down_status": rows["rpc_down"]["create_status"],
        }
        self.write("E3_CHAIN_FAILURE.json", {"experiment": "P04.03L-E3", "summary": self.results["E3"], "rows": rows})

    # --------------------------------------------------------------- E4
    def e4_find_bounds(self):
        """REG06.1 find result size and latency versus stored corpus size (bounded)."""
        marker = "E4-" + uuid.uuid4().hex[:8]
        rows = []
        created = 0
        for target in (10, 40, 80):
            while created < target:
                self.create(f"E4-seed-{created}", json.dumps({"marker": marker, "n": created}).encode())
                created += 1
            total = len(list((self.work / "registry-main").glob("*.json")))
            lat = []
            for _ in range(3):
                ex = self.req(f"E4-find-{target}", "POST", f"{TAR}/find", json.dumps({"m": marker}).encode())
                lat.append(ex.elapsed_ms)
            rows.append({"marker_tars": target, "stored_payload_files": total, "status": ex.status,
                         "result_count": len(ex.json()) if ex.status == 200 else None,
                         "response_bytes": len(ex.body), "latency_ms": [round(x, 1) for x in lat]})
        broad = self.req("E4-find-match-all", "POST", f"{TAR}/find", json.dumps({"m": "{"}).encode())
        self.results["E4"] = {"rows": rows, "match_all_count": len(broad.json()) if broad.status == 200 else broad.status,
                              "paging_parameters_honoured": False if broad.status == 200 else None}
        self.write("E4_FIND_BOUNDS.json", {"experiment": "P04.03L-E4", **self.results["E4"]})

    # --------------------------------------------------------------- E5
    def _e5_trial(self, trial: int) -> dict:
        storage = self.work / f"registry-w01-t{trial}"
        L.reset_dir(storage)
        self.lab.start_registry(storage)
        idx = storage / "TARReceipts.csv"
        b0 = self.rpc.block_number()
        bodies = [json.dumps({"fixture": "W01", "trial": trial, "n": i}).encode() for i in range(8)]
        with cf.ThreadPoolExecutor(8) as pool:
            creates = list(pool.map(lambda ib: self.create(f"E5-t{trial}-create-{ib[0]}", ib[1]), enumerate(bodies)))
        acked = [c.json()["id"] for c in creates if c.status == 201]
        b1 = self.rpc.block_number()
        create_txs = self.rpc.txs_in_range(b0 + 1, b1)
        rows = idx.read_text().splitlines() if idx.exists() else []
        indexed = {r.split(";")[0] for r in rows}
        acked_missing = [t for t in acked if t not in indexed]
        unreadable = [t for t in acked if self.req(f"E5-t{trial}-get", "GET", f"{TAR}/{t}").status != 200]
        # Concurrent updates against an acknowledged TAR that is present in the index.
        target = next((t for t in acked if t in indexed), None)
        ups = []
        if target:
            with cf.ThreadPoolExecutor(6) as pool:
                ups = list(pool.map(lambda i: self.req(f"E5-t{trial}-update-{i}", "PUT", f"{TAR}/{target}",
                                                       json.dumps({"fixture": "W01", "trial": trial, "u": i}).encode()),
                                    range(6)))
        rows_after = idx.read_text().splitlines() if idx.exists() else []
        versions = sorted(int(r.split(";")[3]) for r in rows_after if target and r.startswith(target + ";"))
        resp_versions = sorted(u.json().get("version") for u in ups if u.status in (200, 201))
        push_txs = [t for t in self.rpc.txs_in_range(b1 + 1, self.rpc.block_number()) if not t["contract"]]
        chain_n = self.rpc.total_versions(L.address_of(target)) if target else None
        return {
            "trial": trial,
            "create_statuses": [c.status for c in creates],
            "creates_acknowledged": len(acked),
            "deploy_txs_success": sum(1 for t in create_txs if t["contract"] and t["status"] == 1),
            "acknowledged_tars_missing_from_index": len(acked_missing),
            "acknowledged_tars_unreadable": len(unreadable),
            "update_statuses": [u.status for u in ups],
            "update_response_versions": resp_versions,
            "duplicate_response_versions": sorted({v for v in resp_versions if resp_versions.count(v) > 1}),
            "push_txs_success": sum(1 for t in push_txs if t["status"] == 1),
            "chain_versions_target": chain_n,
            "index_versions_target": versions,
            "acknowledged_updates_absent_from_index": max(len(resp_versions) - max(len(versions) - 1, 0), 0),
            "acknowledged_updates_absent_from_chain": (max(len(resp_versions) - (chain_n - 1), 0)
                                                       if chain_n is not None else None),
            "orphan_payload_files": len(list(storage.glob("*.json"))) - len(rows_after),
        }

    def e5_concurrency(self):
        """W01 controlled concurrency: 5 independent trials of 8 creates then 6 updates, each on a fresh instance."""
        trials = [self._e5_trial(t) for t in range(5)]
        keys = ["creates_acknowledged", "acknowledged_tars_missing_from_index", "acknowledged_tars_unreadable",
                "acknowledged_updates_absent_from_index", "acknowledged_updates_absent_from_chain",
                "orphan_payload_files"]
        summary = {k: [t[k] for t in trials] for k in keys}
        summary["trials_with_duplicate_response_versions"] = sum(1 for t in trials if t["duplicate_response_versions"])
        summary["trials_with_any_acknowledged_loss"] = sum(
            1 for t in trials if t["acknowledged_tars_missing_from_index"] or t["acknowledged_updates_absent_from_index"])
        self.results["E5"] = summary
        self.write("E5_CONCURRENCY.json", {"experiment": "P04.03L-E5", "summary": summary, "trials": trials})
        self.lab.start_registry(self.work / "registry-main")

    # --------------------------------------------------------------- E6
    def e6_string_root(self):
        """Representation hazard: JSON string root; run on an isolated instance (may corrupt its index)."""
        storage = self.work / "registry-e6"
        L.reset_dir(storage)
        self.lab.start_registry(storage)
        obj = self.create("E6-object", b'{"a":1}')
        s1 = self.create("E6-string-json", b'"{\\"a\\":1}"')
        rows = {"object": {"status": obj.status, "checksum": obj.json().get("checksum") if obj.status == 201 else None},
                "string_containing_json": {"status": s1.status,
                                           "checksum": s1.json().get("checksum") if s1.status == 201 else None}}
        rows["distinct_inputs_same_commitment"] = (rows["object"]["checksum"] is not None and
                                                   rows["object"]["checksum"] == rows["string_containing_json"]["checksum"])
        s2 = self.create("E6-string-plain", b'"synthetic plain text"')
        rows["string_plain"] = {"status": s2.status}
        after = self.req("E6-read-after", "GET", f"{TAR}/{obj.json()['id']}") if obj.status == 201 else None
        after_create = self.create("E6-create-after", b'{"b":2}')
        rows["subsequent_read_status"] = after.status if after else None
        rows["subsequent_create_status"] = after_create.status
        self.results["E6"] = rows
        self.write("E6_STRING_ROOT.json", {"experiment": "P04.03L-E6", **rows})
        self.lab.start_registry(self.work / "registry-main")

    # --------------------------------------------------------------- E7
    def e7_bcbcti(self):
        """T01 replay on the unpatched upstream BCBCTI (Linux FileSystem) plus read-contract probes."""
        taxii = "application/taxii+json;version=2.1"
        coll = "1e9a75e0-0a6b-412f-a445-fb050f3523b7"
        self.lab.start_bcbcti(self.work / "bcbcti-data")
        ind_id = f"indicator--{uuid.uuid4()}"
        ts = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
        ind = {"type": "indicator", "spec_version": "2.1", "id": ind_id, "created": ts, "modified": ts,
               "name": "Synthetic reserved domain", "pattern": "[domain-name:value = 'example.invalid']",
               "pattern_type": "stix", "valid_from": ts}
        env = json.dumps({"objects": [ind]}).encode()
        b0 = self.rpc.block_number()
        sub = self.req("E7-submit", "POST", f"/api/collections/{coll}/objects/", env,
                       {"Content-Type": taxii, "Accept": taxii}, port=L.BCBCTI_PORT)
        status_doc, polls = None, 0
        if sub.status == 202:
            sid = sub.json()["id"]
            deadline = time.time() + 120
            while time.time() < deadline:
                polls += 1
                st = self.req("E7-status", "GET", f"/api/status/{sid}", headers={"Accept": taxii}, port=L.BCBCTI_PORT)
                status_doc = st.json() if st.status == 200 else None
                if status_doc and status_doc.get("status") == "complete":
                    break
                time.sleep(2)
        man = self.req("E7-manifest", "GET", f"/api/collections/{coll}/manifest/", headers={"Accept": taxii},
                       port=L.BCBCTI_PORT)
        obj = self.req("E7-object", "GET", f"/api/collections/{coll}/objects/{ind_id}/", headers={"Accept": taxii},
                       port=L.BCBCTI_PORT)
        txs = self.rpc.txs_in_range(b0 + 1, self.rpc.block_number())
        deployed = [t["contract"] for t in txs if t["contract"]]
        man_objs = man.json().get("objects", []) if man.status == 200 and man.body else []
        entry = next((m for m in man_objs if m.get("id") == ind_id), None)
        binding = {"manifest_entry": entry}
        if entry and entry.get("x_bcbcti_registry_tar_id"):
            tid, ver = entry["x_bcbcti_registry_tar_id"], int(entry["x_bcbcti_registry_version_id"])
            raw = self.req("E7-tar-raw", "GET", f"{TAR}/version/raw/{tid}:{ver}", headers={"Accept": "text/plain"})
            wrapper = json.loads(raw.body) if raw.status == 200 else {}
            art = (wrapper.get("bundle", {}).get("objects") or [{}])[0]
            binding.update(tar_raw_status=raw.status, tar_payload_sha256=L.sha256_hex(raw.body),
                           chain_checksum=self.rpc.checksum(L.address_of(tid), ver - 1),
                           tar_address_deployed_in_run=L.address_of(tid).lower() in [d.lower() for d in deployed],
                           artifact_url=art.get("url"), artifact_sha256_b64=art.get("hashes", {}).get("SHA-256"))
            # Artifact bytes: try the advertised URL; fall back to a labelled storage-side read.
            path = "/" + art.get("url", "").split("/", 3)[-1] if art.get("url") else None
            art_http = self.req("E7-artifact", "GET", path, headers={}, port=L.BCBCTI_PORT) if path else None
            if art_http is not None and art_http.status == 200:
                blob, source = art_http.body, "http"
            else:
                key = art.get("url", "").rsplit("/", 1)[-1]
                f = self.work / "bcbcti-data" / "objects" / key
                blob, source = (f.read_bytes() if key and f.exists() else b""), "storage-side read (lab only)"
            binding.update(artifact_http_status=art_http.status if art_http else None, artifact_source=source,
                           artifact_digest_matches=base64.b64encode(hashlib.sha256(blob).digest()).decode()
                           == binding["artifact_sha256_b64"],
                           artifact_equals_submitted=(json.loads(blob) == ind) if blob else False)
            binding["tar_commitment_matches_chain"] = binding["tar_payload_sha256"] == binding["chain_checksum"]
        probes = {}
        for name, path in [("unknown-status", f"/api/status/{uuid.uuid4()}"),
                           ("unknown-collection", f"/api/collections/{uuid.uuid4()}/manifest/"),
                           ("manifest-limit-0", f"/api/collections/{coll}/manifest/?limit=0"),
                           ("objects-match-id", f"/api/collections/{coll}/objects/?match[id]={ind_id}"),
                           ("object-versions", f"/api/collections/{coll}/objects/{ind_id}/versions/")]:
            ex = self.req(f"E7-{name}", "GET", path, headers={"Accept": taxii}, port=L.BCBCTI_PORT)
            probes[name] = {"status": ex.status, "content_type": ex.response_headers.get("content-type"),
                            "body_prefix": ex.body[:240].decode("utf-8", "replace")}
        res = {"submit_status": sub.status, "polls": polls,
               "terminal_status": status_doc and {k: status_doc.get(k) for k in
                                                  ("status", "success_count", "failure_count", "pending_count")},
               "manifest_status": man.status, "manifest_contains_indicator": any(m.get("id") == ind_id for m in man_objs),
               "object_read_status": obj.status, "chain_deployments": len(deployed), "binding": binding,
               "probes": probes}
        b = binding
        res["t01_criteria"] = {
            "accepted_202": sub.status == 202,
            "terminal_success": bool(res["terminal_status"] and res["terminal_status"]["status"] == "complete"
                                     and res["terminal_status"]["success_count"] == 1),
            "manifest_binds_tar": bool(b.get("manifest_entry") and b.get("tar_raw_status") == 200),
            "tar_commitment_matches_chain": bool(b.get("tar_commitment_matches_chain")),
            "artifact_digest_matches_tar": bool(b.get("artifact_digest_matches")),
            "artifact_equals_submitted_stix": bool(b.get("artifact_equals_submitted")),
        }
        res["t01_verdict"] = "PASS" if all(res["t01_criteria"].values()) else "FAIL"
        self.results["E7"] = {k: v for k, v in res.items() if k != "probes"} | {
            "probes": {k: v["status"] for k, v in probes.items()}}
        self.write("E7_BCBCTI.json", {"experiment": "P04.03L-E7", "indicator_id": ind_id, **res})

    # --------------------------------------------------------------- E8
    def e8_receipt_routes(self):
        """REG02.1/REG05.1/REG10.1/REG11.1 receipt and TAR-ID wire parity."""
        from urllib.parse import quote
        raw = b'{"fixture":"E8","b":2,"a":1}'
        c = self.create("E8-create", raw)
        doc = c.json()
        tid, rid = doc["id"], doc["receipt"]
        u = self.req("E8-update", "PUT", f"{TAR}/{tid}", b'{"fixture":"E8","v":2}')
        rid2 = u.json()["receipt"]
        t = {"Accept": "text/plain"}
        r = {
            "receipt_json": self.req("E8-receipt", "GET", f"{TAR}/receipt/{rid}"),
            "receipt_raw": self.req("E8-receipt-raw", "GET", f"{TAR}/receipt/raw/{rid}", headers=t),
            "receipt_canon": self.req("E8-receipt-canon", "GET", f"{TAR}/receipt/canonicalized/{rid}", headers=t),
            "tarid_by_receipt": self.req("E8-tarid", "GET", f"{TAR}/tarId/{rid}"),
            "tarid_by_receipt_v2": self.req("E8-tarid-v2", "GET", f"{TAR}/tarId/{rid2}"),
            "get_literal": self.req("E8-get-literal", "GET", f"{TAR}/{tid}"),
            "get_encoded": self.req("E8-get-encoded", "GET", f"{TAR}/{quote(tid, safe='')}"),
            "version_json_v1": self.req("E8-version-v1", "GET", f"{TAR}/version/{tid}:1"),
        }
        rec = {k: {"status": v.status, "content_type": v.response_headers.get("content-type"),
                   "sha256": L.sha256_hex(v.body)} for k, v in r.items()}
        j = lambda k: r[k].json() if r[k].status == 200 else {}
        res = {
            "receipt_raw_equals_submitted_root": r["receipt_raw"].body == raw,
            "receipt_canon_equals_raw": r["receipt_canon"].body == r["receipt_raw"].body,
            "receipt_raw_sha256_equals_chain_v1": L.sha256_hex(r["receipt_raw"].body) == self.rpc.checksum(L.address_of(tid), 0),
            "receipt_json_tar_id": j("receipt_json").get("id"),
            "tarid_by_receipt_returns_tar": j("tarid_by_receipt").get("id") == tid,
            "tarid_by_receipt_version": j("tarid_by_receipt").get("version"),
            "tarid_by_receipt_v2_version": j("tarid_by_receipt_v2").get("version"),
            "literal_and_encoded_same_body": r["get_literal"].body == r["get_encoded"].body and r["get_literal"].status == 200,
            "get_latest_version": j("get_literal").get("version"),
            "version_json_v1_version": j("version_json_v1").get("version"),
        }
        res["receipt_json_matches_tar"] = res["receipt_json_tar_id"] == tid
        self.results["E8"] = res
        self.write("E8_RECEIPT_ROUTES.json", {"experiment": "P04.03L-E8", "summary": res, "responses": rec})

    def run(self):
        t0 = L.utc_now()
        self.lab.start_anvil(fresh=True)
        L.reset_dir(self.work / "registry-main")
        self.lab.start_registry(self.work / "registry-main")
        self.e0_identity()
        steps = [("E1", self.e1_checksum), ("E2", self.e2_errors_and_limits), ("E3", self.e3_chain_failure),
                 ("E4", self.e4_find_bounds), ("E5", self.e5_concurrency), ("E6", self.e6_string_root),
                 ("E7", self.e7_bcbcti), ("E8", self.e8_receipt_routes)]
        only = set(self.args.only.split(",")) if self.args.only else None
        # CONTINUATION 01 §7: interruption, concurrent-writer and destructive experiments, and oversize
        # payloads, need a separately approved bounded protocol. Refuse them unless one is named.
        gated = {"E3", "E5", "E6"}
        if not self.args.approved_protocol:
            steps = [(n, f) for n, f in steps if n not in gated]
            self.results["gated_not_run"] = sorted(gated)
        try:
            for name, fn in steps:
                if only and name not in only:
                    continue
                try:
                    fn()
                except Exception as exc:  # an experiment failure is recorded, never hidden
                    self.results[name] = {"harness_error": f"{type(exc).__name__}: {exc}"}
        finally:
            self.lab.stop_all()
            self.http_log.close()
        self.write("RESULTS.json", {"run": "P04.03L", "approved_protocol": self.args.approved_protocol or None, "utc_start": t0, "utc_end": L.utc_now(), "results": self.results})
        print(json.dumps(self.results, indent=1)[:6000])


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for a in ("work", "anvil", "registry", "bcbcti", "out", "registry-src", "bcbcti-src"):
        p.add_argument("--" + a, required=True)
    p.add_argument("--only", default="")
    p.add_argument("--registry-image", default="")
    p.add_argument("--approved-protocol", default="",
                   help="identifier of a developer-approved bounded protocol; required for E3, E5, E6 and oversize E2")
    Run(p.parse_args()).run()

"""MEC04 external-commitment verification for v1 packages (anchored and simulated-anchor profiles).

Per commitment, every check below is required; any missing, unavailable or contradictory mandatory
evidence withholds VERIFIED:

* payload binding to the internal subject (manifest digest or Merkle root);
* Registry-reported checksum in the retained write response;
* network identity (chain ID, trusted genesis, runtime and creation code), event binding, receipt and
  transaction, canonical confirmation - derived independently from the chain (``chainbind.derive``);
* producer reference consistency: package-supplied references must equal the independently derived
  ones (they are compared, never trusted);
* live Registry cross-check through the trust configuration's Registry (REG07, REG09, REG10);
* PUB-01 network kind: only a network declared GENUINE, not self-identifying as a TEST DOUBLE, anchors.
"""

from __future__ import annotations

import hashlib
import http.client
import json
from urllib.parse import quote, urlsplit

from veritrace_math import jcs

from . import chainbind
from .core import Report, RpcError, _strict_canonical, rpc_call

STAGES = ("network", "event", "receipt", "confirmation")
STAGE_CHECK = {"network": "network_identity", "event": "event_binding", "receipt": "receipt",
               "confirmation": "confirmation"}


def _registry_get(base: str, path: str, seen: dict) -> tuple[int | None, bytes]:
    u = urlsplit(base)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=10)
    try:
        conn.request("GET", (u.path.rstrip("/") + path))
        r = conn.getresponse()
        if r.getheader("X-Test-Double"):
            seen["test_double"] = True
        return r.status, r.read(8 << 20)
    except OSError:
        return None, b""
    finally:
        conn.close()


def _registry_crosscheck(net: dict, tar_id: str, version: int, payload: bytes, commitment: str,
                         receipt_id: str | None, seen: dict) -> tuple[str, str, dict]:
    base = net.get("registry_base_url")
    if not base:
        return "MISSING", "REGISTRY_ACCESS_NOT_CONFIGURED", {}
    if not isinstance(receipt_id, str) or len(receipt_id) != 36:
        return "MISSING", "MISSING_REGISTRY_REFERENCE", {}
    observed: dict = {}
    st, body = _registry_get(base, f"/api/v1/TAR/version/raw/{quote(tar_id, safe='')}:{version}", seen)
    if st is None:
        return "UNAVAILABLE", "REGISTRY_UNAVAILABLE", observed
    observed["version_raw_status"] = st
    if st != 200 or body.strip(b" \t\r\n") != payload:
        return "INVALID", "REGISTRY_MISMATCH", dict(observed, route="version/raw")
    st, body = _registry_get(base, f"/api/v1/TAR/receipt/{receipt_id}", seen)
    observed["receipt_status"] = st
    if st is None:
        return "UNAVAILABLE", "REGISTRY_UNAVAILABLE", observed
    if st != 200:
        return "INVALID", "REGISTRY_REFERENCE_UNRESOLVED", dict(observed, route="receipt")
    try:
        m = {k.lower(): v for k, v in json.loads(body).items()}
        same = (m.get("id") == tar_id and m.get("version") == version and m.get("receipt") == receipt_id and
                str(m.get("checksum", "")).lower().removeprefix("0x") == commitment)
    except (ValueError, AttributeError):
        same = False
    if not same:
        return "INVALID", "REGISTRY_REFERENCE_CONTRADICTION", dict(observed, route="receipt")
    st, body = _registry_get(base, f"/api/v1/TAR/receipt/raw/{receipt_id}", seen)
    if st != 200 or body.strip(b" \t\r\n") != payload:
        return ("UNAVAILABLE", "REGISTRY_UNAVAILABLE", observed) if st is None else \
            ("INVALID", "REGISTRY_MISMATCH", dict(observed, route="receipt/raw"))
    return "VALID", "MATCH", observed


def verify_commitments_v1(files, inv, trust, manifest, h_m, incl, rep: Report, *, profile: str, offline: bool):
    anchored_by = []
    commitments = inv.get("commitments", [])
    for n, c in enumerate(commitments, start=1):
        base, stype = c["path"], c["subject_type"]
        cid = f"commitment_{n}_{stype.lower()}"
        payload = files.get(f"{base}/submitted-payload.json")
        try:
            binding = json.loads(files.get(f"{base}/binding.json", b"{}"))
            produced = json.loads(files.get(f"{base}/chain-evidence.json", b"null"))
            env = {k.lower(): v for k, v in json.loads(files.get(f"{base}/registry-response.json", b"{}")).items()}
        except (ValueError, AttributeError):
            rep.add(f"{cid}_payload_binding", "INVALID", "MALFORMED_INPUT", "commitment metadata is not JSON")
            continue
        if payload is None or not binding.get("tar_id"):
            rep.add(f"{cid}_payload_binding", "MISSING", "MISSING_EVIDENCE", "payload or binding absent")
            continue
        try:
            pv, canon = _strict_canonical(payload)
            if not isinstance(pv, dict) or payload != payload.strip(b" \t\r\n") or not canon:
                raise ValueError("payload is not an admitted canonical object")
            if stype == "EVIDENCE_MANIFEST":
                bound = pv.get("manifest_sha256") == h_m.hex() and pv.get("size") == manifest["original"]["size"]
            else:
                bound = incl is not None and pv.get("root") == incl["root"] and pv.get("leaf_count") == incl["tree_size"]
        except (jcs.JCSError, ValueError) as e:
            rep.add(f"{cid}_payload_binding", "INVALID", "MALFORMED_INPUT", str(e)[:200])
            continue
        rep.add(f"{cid}_payload_binding", "VALID" if bound else "INVALID", "MATCH" if bound else "CONTENT_MISMATCH",
                "submitted Registry payload binds the internal subject digest")
        commitment = hashlib.sha256(payload).hexdigest()
        version = binding.get("registry_version")
        reported = str(env.get("checksum", "")).lower().removeprefix("0x")
        ok = bool(env) and reported == commitment and env.get("id") == binding["tar_id"] and env.get("version") == version
        rep.add(f"{cid}_registry_reported_checksum", "VALID" if ok else ("MISSING" if not env else "INVALID"),
                "MATCH" if ok else ("MISSING_EVIDENCE" if not env else "REGISTRY_MISMATCH"),
                "retained Registry write response names this record, version 1 and the exact commitment")
        try:
            parts = binding["tar_id"].split(":")
            tar_chain, address = int(parts[2].removeprefix("eip155.")), parts[3].lower()
        except (IndexError, ValueError, KeyError):
            rep.add(f"{cid}_network_identity", "INVALID", "INVALID_REFERENCE", "malformed TAR identifier")
            continue
        net = next((x for x in trust.get("networks", []) if x.get("chain_id") == tar_chain), None)
        if net is None:
            rep.add(f"{cid}_network_identity", "UNTRUSTED", "UNTRUSTED_NETWORK", f"chain {tar_chain} is not trusted")
            continue
        if offline:
            rep.add(f"{cid}_network_identity", "UNAVAILABLE", "OFFLINE", "offline mode: chain and Registry not read")
            continue
        seen = {"test_double": False}

        def call(method, params, _net=net, _seen=seen):
            try:
                return rpc_call(_net["rpc_url"], method, params, seen=_seen)
            except RpcError as e:
                raise chainbind.ChainUnavailable(str(e)) from e
        outcome, reason, obs = chainbind.derive(call, net, address, commitment)
        reached = obs.get("stage", "network")
        for stage in STAGES:  # report each stage separately (MEC04 section 19)
            name = f"{cid}_{STAGE_CHECK[stage]}"
            if STAGES.index(stage) < STAGES.index(reached):
                rep.add(name, "VALID", "MATCH", f"{stage} verified independently")
            elif stage == reached:
                rep.add(name, outcome, reason, f"{stage}: {reason}", **{k: v for k, v in obs.items() if k != "stage"})
            else:
                rep.add(name, "NOT_APPLICABLE", "MATCH", required=False, detail=f"not evaluated after {reached} result")
        chain_ok = outcome == "VALID"
        # Producer references are compared with the independent derivation and never trusted on their own.
        keys = ("tx_hash", "block_hash", "block_number", "log_index", "chain_index", "genesis_hash")
        if produced is None:
            rep.add(f"{cid}_producer_reference", "MISSING", "MISSING_EVIDENCE", "package lacks chain-evidence.json")
        elif chain_ok:
            diff = {k: (produced.get(k), obs.get(k)) for k in keys if produced.get(k) != obs.get(k)}
            rep.add(f"{cid}_producer_reference", "INVALID" if diff else "VALID",
                    "CONTRADICTORY_PRODUCER_REFERENCE" if diff else "MATCH",
                    "package-supplied chain references equal the independent derivation", differences=diff)
        else:
            rep.add(f"{cid}_producer_reference", "NOT_APPLICABLE", "MATCH", required=False,
                    detail="not compared: chain binding did not succeed")
        r_out, r_reason, r_obs = _registry_crosscheck(net, binding["tar_id"], version, payload, commitment,
                                                      env.get("receipt"), seen)
        rep.add(f"{cid}_registry_crosscheck", r_out, r_reason,
                "Registry version, receipt and receipt-raw routes resolve to the same record and bytes", **r_obs)
        declared = net.get("kind")
        effective = "TEST_DOUBLE" if (seen["test_double"] or declared == "TEST_DOUBLE") else (declared or "UNDECLARED")
        rep.network.append({"chain_id": obs.get("chain_id"), "head": obs.get("head"), "genesis_hash": obs.get(
            "genesis_hash"), "address": address, "declared_kind": declared, "test_double_observed": seen["test_double"],
            "effective_kind": effective})
        if declared == "GENUINE" and seen["test_double"]:
            rep.add(f"{cid}_upstream_kind", "UNTRUSTED", "SIMULATED_NETWORK_DECLARED_GENUINE",
                    "trust configuration declares this network GENUINE but it identifies itself as a TEST DOUBLE")
            continue
        if effective == "GENUINE":
            rep.add(f"{cid}_upstream_kind", "VALID", "MATCH", "network declared GENUINE in trust configuration")
        elif effective == "TEST_DOUBLE" and profile == "simulated-anchor":
            rep.add(f"{cid}_upstream_kind", "VALID", "MATCH",
                    "SIMULATED: TEST DOUBLE network accepted only under --profile simulated-anchor")
            rep.simulated_anchor = True
        else:
            rep.add(f"{cid}_upstream_kind", "INDETERMINATE", "SIMULATED_OR_UNDECLARED_NETWORK",
                    f"{effective} network cannot satisfy genuine anchoring")
            continue
        if chain_ok and r_out == "VALID" and bound and ok:
            anchored_by.append(stype)
    if "MERKLE_BATCH" in anchored_by and incl is None:
        anchored_by.remove("MERKLE_BATCH")
    if anchored_by:
        rep.add("evidence_anchored", "VALID", "MATCH",
                "manifest committed on chain directly or through an anchored Merkle batch", via=sorted(anchored_by))
    else:
        rep.add("evidence_anchored", "MISSING" if not commitments else "INDETERMINATE",
                "MISSING_EVIDENCE" if not commitments else "CONTRACT_UNRESOLVED",
                "no fully bound external commitment covers this manifest")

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

from . import chainbind, tar_profiles
from .core import Report, RpcError, _strict_canonical, rpc_call

STAGES = ("network", "event", "receipt", "confirmation")
STAGE_CHECK = {"network": "network_identity", "event": "event_binding", "receipt": "receipt",
               "confirmation": "confirmation"}


RAW_ACCEPT = "text/plain"          # the raw routes return ActionResult<string>; JSON-first yields a quoted string
JSON_ACCEPT = "application/json"   # structured routes (receipt model)
RAW_LIMIT = 1 << 20


def _registry_get(base: str, path: str, seen: dict, accept: str = JSON_ACCEPT) -> tuple[int | None, bytes, str | None]:
    u = urlsplit(base)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=10)
    try:
        conn.request("GET", (u.path.rstrip("/") + path), headers={"Accept": accept,
                                                                  "User-Agent": "veritrace-verify/0.4"})
        r = conn.getresponse()
        if r.getheader("X-Test-Double"):
            seen["test_double"] = True
        return r.status, r.read(8 << 20), r.getheader("Content-Type")
    except OSError:
        return None, b"", None
    finally:
        conn.close()


def _raw_get(base: str, path: str, seen: dict, observed: dict, label: str) -> tuple[str, bytes]:
    """Independent raw-route retrieval: explicit text/plain, then the representation must be text/plain UTF-8.

    Returns (status, exact body). The body is never unquoted, decoded into another form, normalized or
    trimmed. Status: OK, UNAVAILABLE, NOT_FOUND, HTTP_ERROR or UNSUPPORTED_REPRESENTATION."""
    st, body, ctype = _registry_get(base, path, seen, accept=RAW_ACCEPT)
    observed[f"{label}_http_status"], observed[f"{label}_content_type"] = st, ctype
    if st is None:
        return "UNAVAILABLE", b""
    if st == 404:
        return "NOT_FOUND", b""
    if st != 200:
        return "HTTP_ERROR", b""
    parts = [x.strip() for x in (ctype or "").split(";")]
    params = {k.strip().lower(): v.strip().strip('"').lower() for k, _, v in (x.partition("=") for x in parts[1:])}
    ok = parts[0].lower() == "text/plain" and params.get("charset", "utf-8") in ("utf-8", "utf8") and \
        len(body) <= RAW_LIMIT
    if ok:
        try:
            body.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            ok = False
    observed[f"{label}_sha256"] = hashlib.sha256(body).hexdigest()
    return ("OK" if ok else "UNSUPPORTED_REPRESENTATION"), body


def _registry_crosscheck(net: dict, tar_id: str, version: int, payload: bytes, commitment: str,
                         receipt_id: str | None, seen: dict) -> tuple[str, str, dict]:
    base = net.get("registry_base_url")
    if not base:
        return "MISSING", "REGISTRY_ACCESS_NOT_CONFIGURED", {}
    if not isinstance(receipt_id, str) or len(receipt_id) != 36:
        return "MISSING", "MISSING_REGISTRY_REFERENCE", {}
    observed: dict = {}
    if version != 1:
        return "INVALID", "REGISTRY_MISMATCH", dict(observed, reason="a CREATE must be Registry version 1")
    status, body = _raw_get(base, f"/api/v1/TAR/version/raw/{quote(tar_id, safe='')}:{version}", seen, observed,
                            "version_raw")
    if status == "UNAVAILABLE":
        return "UNAVAILABLE", "REGISTRY_UNAVAILABLE", observed
    if status == "UNSUPPORTED_REPRESENTATION":
        return "UNAVAILABLE", "REGISTRY_REPRESENTATION_UNSUPPORTED", dict(observed, route="version/raw")
    if status != "OK" or body != payload:  # exact bytes; no trimming or unquoting
        return "INVALID", "REGISTRY_MISMATCH", dict(observed, route="version/raw")
    st, body, _ct = _registry_get(base, f"/api/v1/TAR/receipt/{receipt_id}", seen)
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
    status, body = _raw_get(base, f"/api/v1/TAR/receipt/raw/{receipt_id}", seen, observed, "receipt_raw")
    if status == "UNAVAILABLE":
        return "UNAVAILABLE", "REGISTRY_UNAVAILABLE", observed
    if status == "UNSUPPORTED_REPRESENTATION":
        return "UNAVAILABLE", "REGISTRY_REPRESENTATION_UNSUPPORTED", dict(observed, route="receipt/raw")
    if status != "OK" or body != payload:
        return "INVALID", "REGISTRY_MISMATCH", dict(observed, route="receipt/raw")
    return "VALID", "MATCH", observed


def assess_external(rep: Report, cid: str, *, trust: dict, tar_id: str, version_in, payload: bytes, env: dict,
                    produced, profile: str, offline: bool, producer_required: bool = True) -> bool:
    """Independent external assessment of one CREATE commitment (shared by package and standalone checks).

    Re-derives everything from the chain and the Registry; nothing reported by the producer or the gateway
    is trusted. Returns True only if every mandatory external check holds."""
    commitment = hashlib.sha256(payload).hexdigest()
    version = version_in
    reported = str(env.get("checksum", "")).lower().removeprefix("0x")
    ok = bool(env) and reported == commitment and env.get("id") == tar_id and env.get("version") == version
    rep.add(f"{cid}_registry_reported_checksum", "VALID" if ok else ("MISSING" if not env else "INVALID"),
            "MATCH" if ok else ("MISSING_EVIDENCE" if not env else "REGISTRY_MISMATCH"),
            "retained Registry write response names this record, version 1 and the exact commitment")
    try:
        parts = tar_id.split(":")
        tar_chain, address = int(parts[2].removeprefix("eip155.")), parts[3].lower()
    except (IndexError, ValueError, KeyError):
        rep.add(f"{cid}_network_identity", "INVALID", "INVALID_REFERENCE", "malformed TAR identifier")
        return False
    net = next((x for x in trust.get("networks", []) if x.get("chain_id") == tar_chain), None)
    if net is None:
        rep.add(f"{cid}_network_identity", "UNTRUSTED", "UNTRUSTED_NETWORK", f"chain {tar_chain} is not trusted")
        return False
    if offline:
        rep.add(f"{cid}_network_identity", "UNAVAILABLE", "OFFLINE", "offline mode: chain and Registry not read")
        return False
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
    if produced is None and not producer_required:
        rep.add(f"{cid}_producer_reference", "NOT_APPLICABLE", "MATCH", required=False,
                detail="standalone check: no producer chain evidence supplied")
    elif produced is None:
        rep.add(f"{cid}_producer_reference", "MISSING", "MISSING_EVIDENCE", "package lacks chain-evidence.json")
    elif chain_ok:
        diff = {k: (produced.get(k), obs.get(k)) for k in keys if produced.get(k) != obs.get(k)}
        rep.add(f"{cid}_producer_reference", "INVALID" if diff else "VALID",
                "CONTRADICTORY_PRODUCER_REFERENCE" if diff else "MATCH",
                "package-supplied chain references equal the independent derivation", differences=diff)
    else:
        rep.add(f"{cid}_producer_reference", "NOT_APPLICABLE", "MATCH", required=False,
                detail="not compared: chain binding did not succeed")
    r_out, r_reason, r_obs = _registry_crosscheck(net, tar_id, version, payload, commitment,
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
        return False
    if effective == "GENUINE":
        rep.add(f"{cid}_upstream_kind", "VALID", "MATCH", "network declared GENUINE in trust configuration")
    elif effective == "TEST_DOUBLE" and profile == "simulated-anchor":
        rep.add(f"{cid}_upstream_kind", "VALID", "MATCH",
                "SIMULATED: TEST DOUBLE network accepted only under --profile simulated-anchor")
        rep.simulated_anchor = True
    else:
        rep.add(f"{cid}_upstream_kind", "INDETERMINATE", "SIMULATED_OR_UNDECLARED_NETWORK",
                f"{effective} network cannot satisfy genuine anchoring")
        return False
    return chain_ok and r_out == "VALID" and ok


def verify_commitments_v1(files, inv, trust, manifest, h_m, incl, rep: Report, *, profile: str, offline: bool):
    anchored_by = []
    commitments = inv.get("commitments", [])
    seen: list[dict] = []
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
            elif stype == "TAR_PROFILE":
                # The verifier's own copy of the profile is the reference, never the producer's claim.
                name = tar_profiles.profile_named_by(pv)
                bound = name is not None and tar_profiles.document_matches(name, pv)
            else:
                bound = incl is not None and pv.get("root") == incl["root"] and pv.get("leaf_count") == incl["tree_size"]
        except (jcs.JCSError, ValueError) as e:
            rep.add(f"{cid}_payload_binding", "INVALID", "MALFORMED_INPUT", str(e)[:200])
            continue
        rep.add(f"{cid}_payload_binding", "VALID" if bound else "INVALID", "MATCH" if bound else "CONTENT_MISMATCH",
                "submitted profile TAR is the canonical VERITRACE profile document" if stype == "TAR_PROFILE"
                else "submitted Registry payload binds the internal subject digest")
        external = assess_external(rep, cid, trust=trust, tar_id=binding["tar_id"],
                                   version_in=binding.get("registry_version"), payload=payload, env=env,
                                   produced=produced, profile=profile, offline=offline)
        seen.append({"cid": cid, "stype": stype, "tar_id": binding["tar_id"], "pv": pv, "bound": bound,
                     "external": external})
    for r in seen:
        if r["stype"] == "TAR_PROFILE":
            continue
        if _profile_reference(rep, r, seen) and r["bound"] and r["external"]:
            anchored_by.append(r["stype"])
    if "MERKLE_BATCH" in anchored_by and incl is None:
        anchored_by.remove("MERKLE_BATCH")
    if anchored_by:
        rep.add("evidence_anchored", "VALID", "MATCH",
                "manifest committed on chain directly or through an anchored Merkle batch", via=sorted(anchored_by))
    else:
        rep.add("evidence_anchored", "MISSING" if not commitments else "INDETERMINATE",
                "MISSING_EVIDENCE" if not commitments else "CONTRACT_UNRESOLVED",
                "no fully bound external commitment covers this manifest")


def verify_commitment_standalone(trust: dict, *, tar_id: str, version: int, payload: bytes, write_response: dict,
                                 profile: str) -> Report:
    """MEC04.02: independent verification of one Registry CREATE without a package.

    Inputs are the exact submitted payload bytes, the retained Registry write response and the TAR identity,
    for example a calibration commitment the gateway once classified INVALID. Every mandatory external check
    is re-derived from the chain and the Registry: network identity, event, receipt, confirmation, the
    Registry cross-check including both raw routes, and the PUB-01 network kind. The gateway's verdict is
    neither read nor trusted."""
    rep = Report(profile)
    rep.package_schema = "standalone-commitment"
    try:
        _strict_canonical(payload)
        admitted = payload == payload.strip(b" \t\r\n") and not payload.startswith(b"\xef\xbb\xbf")
    except (jcs.JCSError, ValueError):
        admitted = False
    rep.add("commitment_payload_admitted", "VALID" if admitted else "INVALID", "MATCH" if admitted else
            "MALFORMED_INPUT", "payload bytes are an admitted JSON object without outer whitespace",
            payload_sha256=hashlib.sha256(payload).hexdigest(), bytes=len(payload))
    env = {k.lower(): v for k, v in (write_response or {}).items()}
    bound = assess_external(rep, "commitment_1", trust=trust, tar_id=tar_id, version_in=version, payload=payload,
                            env=env, produced=None, profile=profile, offline=False, producer_required=False)
    rep.add("commitment_bound", "VALID" if bound else "INDETERMINATE", "MATCH" if bound else "CONTRACT_UNRESOLVED",
            "every mandatory external check holds for this commitment")
    return rep


def _profile_reference(rep: Report, r: dict, seen: list[dict]) -> bool:
    """A record naming a profile TAR in ``@context`` is bound only if that profile TAR is in the package, is the
    canonical VERITRACE profile, is itself externally anchored, and describes the record's ``@type``
    (Getting Started Guide v1.1, p.1: "a record points to a profile that describes its type")."""
    cid, pv = r["cid"], r["pv"]
    ctx = pv.get("@context")
    if ctx is None:
        rep.add(f"{cid}_profile_reference", "NOT_APPLICABLE", "MATCH", required=False,
                detail="record names no TAR profile (records produced before profiles were registered)")
        return True
    prof = next((x for x in seen if x["stype"] == "TAR_PROFILE" and x["tar_id"] == ctx), None)
    if not isinstance(ctx, str) or prof is None:
        rep.add(f"{cid}_profile_reference", "MISSING", "MISSING_EVIDENCE",
                "the profile TAR named by @context is not in the package", context=ctx)
        return False
    if not prof["bound"]:
        rep.add(f"{cid}_profile_reference", "INVALID", "PROFILE_NOT_BOUND",
                "the profile TAR named by @context is not the canonical VERITRACE profile document", context=ctx)
        return False
    if not prof["external"]:
        # Same rule as every commitment: unavailable or unestablished anchoring is not a contradiction.
        rep.add(f"{cid}_profile_reference", "INDETERMINATE", "PROFILE_NOT_ANCHORED",
                "the profile TAR named by @context is canonical but its external anchoring is not established",
                context=ctx)
        return False
    name = tar_profiles.profile_named_by(prof["pv"])
    if pv.get("@type") != tar_profiles.record_type(name) or pv.get("profile") != name:
        rep.add(f"{cid}_profile_reference", "INVALID", "PROFILE_TYPE_MISMATCH",
                "the record's @type and profile name are not the type the profile describes",
                record_type=pv.get("@type"), profile=name)
        return False
    rep.add(f"{cid}_profile_reference", "VALID", "MATCH",
            "record points to the anchored canonical profile that describes its type", context=ctx,
            profile=name, profile_document_sha256=tar_profiles.document_sha256(name))
    return True

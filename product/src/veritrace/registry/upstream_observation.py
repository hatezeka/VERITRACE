"""Reviewer bring-up: observe a caller-supplied Registry and RPC and write LABELLED LABORATORY PINS.

    python -m veritrace.registry.upstream_observation --registry URL --rpc URL --env-out FILE --record-out FILE
        [--expect-genesis 0x<64 hex>] [--reference-tar urn:tar:eip155.31337:0x<address>] [--network lab|testnet]

Used by ``scripts/lab-up.sh fresh --registry URL --rpc URL``. Read-only: it sends GET requests to the Registry
and read-only JSON-RPC calls (``eth_chainId``, ``eth_blockNumber``, ``eth_getBlockByNumber``, and for a named
reference TAR ``eth_getCode``, ``eth_getLogs``, ``eth_getTransactionByHash``). It never writes to the Registry
or the chain.

What it records, each value with its provenance:

* chain ID and genesis hash, observed at setup. The genesis is trust-on-first-use unless ``--expect-genesis``
  supplies the value recorded when the chain was provisioned; a mismatch is refused.
* the contract runtime and creation code identity. With ``--reference-tar`` both are observed from that TAR and
  must equal the reference pins. Without one (a fresh Registry has no TAR yet) the pins are the reference values
  of the qualified build, and the first commitment's verification observes and compares them (MEC04).
* the upstream kind: TEST_DOUBLE when any TEST DOUBLE signal is observed, otherwise GENUINE_LAB. Setup records
  only the absence of a double signal; it does not establish that an endpoint is genuine Compellio, and
  readiness re-checks the signal on every probe.

Laboratory pins configure the isolated laboratory only. They are not production trust configuration.

``--network testnet`` (owner decision C6) accepts only an approved public testnet (``veritrace_verify.networks``:
Etherlink Shadownet, chain 127823). The Registry stays a local loopback instance; the RPC may be the public node
over https (verified TLS). The pins then carry ``PUBLIC_TESTNET_DEPTH`` and its minimum confirmation depth, which
is not finality. Mainnets are refused under both profiles.

Exit codes: 0 pins written; 64 usage or a URL that is not loopback HTTP(S) (testnet RPC: not https); 65 identity
conflict (chain,
genesis, code); 69 upstream unavailable. Nothing is written unless every check passes.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from veritrace_verify import networks

from . import binding as B
from .commitment import parse_tar_id
from .transport import Rpc, RpcUnavailable, http_request

LAB_CHAIN_ID = networks.LAB_CHAIN_ID  # profile "lab": LAB_ANVIL_INCLUSION on chain 31337 only
# profile "testnet": PUBLIC_TESTNET_DEPTH on an approved public testnet only (veritrace_verify.networks); the Registry
# stays a local instance and the RPC may be the public node over verified TLS.
LABEL = "LABORATORY PINS (isolated laboratory only; not production trust configuration)"
GENUINE_REFERENCE = {
    "provenance": "REFERENCE_PIN_DCAP_WEB_341DDD7A",
    "source": "compellio/DCAP.Web@341ddd7a9b171c89b0411ce63199cb0b41623379, pinned image "
              "ghcr.io/compellio/dcap-web@sha256:3784b77cf3e416f0d289b357ecd01be08916c66d6479be13a7e87927ed2569b7 "
              "(infrastructure/compellio/config/image-lock.json); observed in docs/evidence/P04.01/RESULTS.json",
    "runtime_code_sha256": "20f41f90c9e8ce400f6a70943af2d304f4ce209772729c8e3ea41df238255d29",
    "runtime_code_size": 5727,
    "creation_code_sha256": "e3da2f68b7e874d4d86914c579d5f07d2d2d11f3177c95ee80be1eacba736a08",
    "creation_code_length": 8690,
}
_HASH32 = re.compile(r"^0x[0-9a-f]{64}$")


class Refusal(Exception):
    def __init__(self, code: int, reason: str, detail: str):
        super().__init__(f"{reason}: {detail}")
        self.code, self.reason = code, reason


def double_reference() -> dict:
    """The TEST DOUBLE's simulated code identity, read from its source in this repository (not from the endpoint)."""
    path = Path(__file__).resolve().parents[3] / "lab" / "registry_double.py"
    spec = importlib.util.spec_from_file_location("_veritrace_registry_double_constants", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return {"provenance": "TEST_DOUBLE_SOURCE_CONSTANT",
            "source": "product/lab/registry_double.py (TEST DOUBLE - NOT GENUINE COMPELLIO; simulated values)",
            "runtime_code_sha256": hashlib.sha256(mod.RUNTIME_CODE).hexdigest(),
            "runtime_code_size": len(mod.RUNTIME_CODE),
            "creation_code_sha256": hashlib.sha256(mod.CREATION_CODE).hexdigest(),
            "creation_code_length": len(mod.CREATION_CODE)}


def require_loopback_http(name: str, url: str) -> str:
    u = urlsplit(url)
    host = u.hostname or ""
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if u.scheme not in ("http", "https") or not loopback:
        raise Refusal(64, "REFUSED_NOT_LOOPBACK_HTTP",
                      f"{name} must be an http(s) URL on a LOOPBACK address in the isolated-laboratory profile")
    return url.rstrip("/")


def require_testnet_rpc(name: str, url: str) -> str:
    u = urlsplit(url)
    try:
        return require_loopback_http(name, url)
    except Refusal:
        if u.scheme != "https" or not u.hostname:
            raise Refusal(64, "REFUSED_REMOTE_RPC_NOT_HTTPS",
                          f"{name}: a public testnet node is reached over https (verified TLS) only") from None
        return url.rstrip("/")


def _observe_reference_tar(rpc: Rpc, tar_id: str, chain_id: int, ref: dict) -> dict:
    try:
        tar_chain, address = parse_tar_id(tar_id)
    except ValueError as e:
        raise Refusal(64, "REFERENCE_TAR_INVALID", str(e)) from e
    if tar_chain != chain_id:
        raise Refusal(65, "REFERENCE_TAR_CHAIN_MISMATCH", f"TAR names chain {tar_chain}, RPC reports {chain_id}")
    head = rpc.head()
    code = rpc.code(address, head)
    runtime = {"sha256": hashlib.sha256(code).hexdigest(), "size": len(code), "block": head}
    runtime["matchesPin"] = runtime["sha256"] == ref["runtime_code_sha256"]
    if not runtime["matchesPin"]:
        raise Refusal(65, "RUNTIME_CODE_MISMATCH",
                      f"{tar_id} runtime code sha256 {runtime['sha256']} != pin {ref['runtime_code_sha256']}")
    creates = [lg for lg in rpc.logs(address, B.UPDATED_TOPIC, head) or []
               if len(lg.get("topics", [])) > 1 and int(lg["topics"][1], 16) == 0]
    if len(creates) != 1:
        raise Refusal(65, "REFERENCE_TAR_CREATION_NOT_FOUND",
                      f"expected exactly one Updated(0, ...) log, found {len(creates)}")
    lg = creates[0]
    tx = rpc.transaction(lg["transactionHash"]) or {}
    inp = bytes.fromhex((tx.get("input") or "0x")[2:])
    n = ref["creation_code_length"]
    event_checksum = (B.decode_string(lg.get("data", "")) or "").lower()
    creation = {"sha256": hashlib.sha256(inp[:n]).hexdigest(), "length": n, "txHash": lg["transactionHash"],
                "decompositionConsistent": tx.get("to") in (None, "") and "0x" + inp[n + 32:n + 64].hex() ==
                event_checksum}
    creation["matchesPin"] = creation["sha256"] == ref["creation_code_sha256"]
    if not creation["matchesPin"]:
        raise Refusal(65, "CREATION_CODE_MISMATCH",
                      f"{tar_id} creation code sha256 {creation['sha256']} != pin {ref['creation_code_sha256']}")
    if not creation["decompositionConsistent"]:
        raise Refusal(65, "CREATION_DECOMPOSITION_INCONSISTENT",
                      "the creation input does not decompose into creation code + constructor checksum")
    return {"tarId": tar_id, "runtimeCode": runtime, "creationCode": creation}


def observe(registry_url: str, rpc_url: str, *, expect_genesis: str | None = None,
            reference_tar: str | None = None, network: str = "lab") -> dict:
    if network not in ("lab", "testnet"):
        raise Refusal(64, "NETWORK_PROFILE_UNKNOWN", f"--network must be lab or testnet, not {network!r}")
    registry_url = require_loopback_http("--registry", registry_url)
    rpc_url = require_loopback_http("--rpc", rpc_url) if network == "lab" else require_testnet_rpc("--rpc", rpc_url)
    if expect_genesis is not None:
        expect_genesis = expect_genesis.lower()
        if not _HASH32.match(expect_genesis):
            raise Refusal(64, "EXPECT_GENESIS_INVALID", "--expect-genesis must be 0x followed by 64 hex characters")

    signals: list[str] = []
    probe = http_request(registry_url, "GET", "/swagger/v1/swagger.json", timeout=5)
    if probe.outcome != "RESPONDED" or not probe.status or probe.status >= 500:
        raise Refusal(69, "REGISTRY_UNAVAILABLE", f"{registry_url}: {probe.outcome} {probe.status} {probe.error}")
    if probe.headers and probe.headers.get("x-test-double"):
        signals.append("registry:x-test-double-header")
    control = http_request(registry_url, "GET", "/__double/requests", timeout=5)
    if control.outcome == "RESPONDED" and control.status == 200:
        signals.append("registry:double-control-route")

    rpc = Rpc(rpc_url, timeout=5)
    try:
        chain_id = rpc.chain_id()
        genesis = ((rpc.block_at(0) or {}).get("hash") or "").lower()
    except RpcUnavailable as e:
        raise Refusal(69, "RPC_UNAVAILABLE", str(e)) from e
    if rpc.test_double_observed:
        signals.append("rpc:x-test-double-header")
    if network == "lab" and chain_id != LAB_CHAIN_ID:
        raise Refusal(65, "CHAIN_NOT_LABORATORY",
                      f"observed chain {chain_id}; the reviewer profile is the local laboratory chain {LAB_CHAIN_ID} "
                      "only (LAB_ANVIL_INCLUSION); a public testnet needs --network testnet and owner authorization")
    if network == "testnet" and chain_id not in networks.APPROVED_TESTNETS:
        raise Refusal(65, "CHAIN_NOT_APPROVED_TESTNET",
                      f"observed chain {chain_id}; the testnet profile accepts only "
                      f"{', '.join(f'{c} ({n})' for c, n in networks.APPROVED_TESTNETS.items())}")
    policy = "LAB_ANVIL_INCLUSION" if network == "lab" else "PUBLIC_TESTNET_DEPTH"
    min_conf = 1 if network == "lab" else networks.TESTNET_MIN_CONFIRMATIONS
    if not _HASH32.match(genesis):
        raise Refusal(65, "GENESIS_UNREADABLE", f"block 0 hash {genesis!r} is not a 32-byte hex value")
    if expect_genesis is not None and genesis != expect_genesis:
        raise Refusal(65, "GENESIS_MISMATCH", f"observed {genesis}, provisioning record {expect_genesis}")

    kind = "TEST_DOUBLE" if signals else "GENUINE_LAB"
    ref = double_reference() if kind == "TEST_DOUBLE" else GENUINE_REFERENCE
    try:
        observed = _observe_reference_tar(rpc, reference_tar, chain_id, ref) if reference_tar else None
    except RpcUnavailable as e:
        raise Refusal(69, "RPC_UNAVAILABLE", str(e)) from e

    limitations = [LABEL + "."]
    if expect_genesis is None:
        limitations.append("The genesis hash was read from the endpoint at setup (trust on first use). Compare it "
                           "with the value recorded when the chain was provisioned, or rerun with --expect-genesis.")
    if observed is None:
        limitations.append("No reference TAR was named, so runtime and creation code were not observed at setup. "
                           f"They are pinned from {ref['source']}, and the first commitment's verification observes "
                           "them and compares them with these pins (MEC04).")
    if network == "testnet":
        limitations.append(f"PUBLIC TESTNET {networks.network_name(chain_id)}: confirmations are counted to a minimum "
                           f"depth of {min_conf} under PUBLIC_TESTNET_DEPTH; this is not finality and not mainnet. "
                           "Every write costs testnet gas from the owner's funded testnet wallet (owner decision C6).")
    if kind == "TEST_DOUBLE":
        limitations.append("TEST DOUBLE observed (NOT GENUINE COMPELLIO): every commitment against it is SIMULATED "
                           "and is never genuine evidence.")
    else:
        limitations.append("Setup records only that no TEST DOUBLE signal was observed. It does not establish that "
                           "the endpoint is genuine Compellio; readiness re-checks the signal on every probe.")
    pins = {
        "VERITRACE_CHAIN_ID": {"value": chain_id, "provenance": "OBSERVED_AT_SETUP"},
        "VERITRACE_GENESIS_HASH": {"value": genesis, "provenance": "OBSERVED_AT_SETUP_TRUST_ON_FIRST_USE"
                                   if expect_genesis is None else "OBSERVED_AND_MATCHED_PROVISIONING_RECORD"},
        "VERITRACE_EXPECTED_TAR_CODE_SHA256": {
            "value": ref["runtime_code_sha256"], "provenance": ref["provenance"],
            "observed": observed["runtimeCode"]["sha256"] if observed else None},
        "VERITRACE_EXPECTED_CREATION_CODE_SHA256": {
            "value": ref["creation_code_sha256"], "provenance": ref["provenance"],
            "observed": observed["creationCode"]["sha256"] if observed else None},
        "VERITRACE_CREATION_CODE_LENGTH": {
            "value": ref["creation_code_length"], "provenance": ref["provenance"],
            "observed": observed["creationCode"]["length"] if observed else None},
    }
    if network == "testnet":  # the laboratory profile keeps the configuration defaults (and its exact output)
        pins["VERITRACE_CONFIRMATION_POLICY"] = {"value": policy, "provenance": "NETWORK_PROFILE_TESTNET"}
        pins["VERITRACE_MIN_CONFIRMATIONS"] = {"value": min_conf, "provenance": "NETWORK_PROFILE_TESTNET"}
    return {"schema": "veritrace.lab-upstream-pins/1", "label": LABEL,
            "observedAt": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "registryUrl": registry_url, "rpcUrl": rpc_url, "upstreamKind": kind, "testDoubleSignals": signals,
            "genuineReadinessPossible": kind == "GENUINE_LAB",
            "registryProbe": {"route": "/swagger/v1/swagger.json", "httpStatus": probe.status},
            "referenceProfile": {"provenance": ref["provenance"], "source": ref["source"]},
            "referenceTar": observed, "pins": pins, "limitations": limitations,
            "network": {"profile": network, "chainId": chain_id, "name": networks.network_name(chain_id),
                        "confirmationPolicy": policy, "minConfirmations": min_conf}}


def env_text(rec: dict, record_path: str) -> str:
    lines = [f"# {LABEL} - written by veritrace.registry.upstream_observation at {rec['observedAt']}; "
             f"provenance of every value: {record_path}",
             f"VERITRACE_REGISTRY_BASE_URL={rec['registryUrl']}", f"VERITRACE_RPC_URL={rec['rpcUrl']}",
             f"VERITRACE_UPSTREAM_KIND={rec['upstreamKind']}"]
    lines += [f"{name}={pin['value']}" for name, pin in rec["pins"].items()]
    return "\n".join(lines) + "\n"


def summary_text(rec: dict, record_path: str) -> str:
    if rec["upstreamKind"] == "TEST_DOUBLE":
        kind = f"TEST_DOUBLE - TEST DOUBLE, NOT GENUINE COMPELLIO (signals: {', '.join(rec['testDoubleSignals'])})"
    else:
        kind = "GENUINE_LAB declared - no TEST DOUBLE signal observed (setup does not establish genuineness)"
    net = rec.get("network") or {}
    out = ["", f"==== VERITRACE {LABEL} ====", f"Registry  {rec['registryUrl']}", f"RPC       {rec['rpcUrl']}",
           f"Network   {net.get('name')} [{net.get('confirmationPolicy')}, min {net.get('minConfirmations')}]",
           f"Upstream  {kind}"]
    for name, pin in rec["pins"].items():
        seen = f"  observed={pin['observed']}" if pin.get("observed") is not None else ""
        out.append(f"  {name}={pin['value']}  [{pin['provenance']}]{seen}")
    out.append("Readiness genuine_compellio can become true: " + ("yes" if rec["genuineReadinessPossible"] else "no"))
    out += [f"Limitation: {lim}" for lim in rec["limitations"]]
    out.append(f"Record    {record_path}")
    return "\n".join(out) + "\n"


def _write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--registry", required=True)
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--env-out", required=True, type=Path)
    ap.add_argument("--record-out", required=True, type=Path)
    ap.add_argument("--expect-genesis")
    ap.add_argument("--reference-tar")
    ap.add_argument("--network", choices=("lab", "testnet"), default="lab",
                    help="lab (default): chain 31337 only; testnet: an approved public testnet (owner decision C6)")
    a = ap.parse_args(argv)
    try:
        rec = observe(a.registry, a.rpc, expect_genesis=a.expect_genesis, reference_tar=a.reference_tar,
                      network=a.network)
    except Refusal as e:
        print(f"REFUSED {e} - no laboratory pins were written", file=sys.stderr)
        return e.code
    _write(a.record_out, json.dumps(rec, indent=2) + "\n")
    _write(a.env_out, env_text(rec, str(a.record_out)))
    sys.stdout.write(summary_text(rec, str(a.record_out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

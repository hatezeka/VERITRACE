"""Bounded eth_getLogs scans (gateway binding and independent verifier).

Found by the genuine AUTH-04 run on the public Etherlink Shadownet testnet (12 December 2026): the profile TAR was
created (block 7,800,786, transaction 0x184bf869...), but the gateway binding asked the public node for the
contract's logs from block 0 to the head and the node answered -32062 "Block range is too large". The binding became
BLOCKCHAIN_UNAVAILABLE, the intent MANUAL_REVIEW, and the guarded run stopped. The independent verifier makes the
same query (veritrace_verify/chainbind.py), so it could not verify a Shadownet TAR either. Anvil and the TEST
DOUBLE accepted any range, so no laboratory run could show it.

TEST DOUBLE notice: the cap below is simulated by lab/registry_double.py (``log_range_cap``), which now answers a
wider range with the same -32062 error. The cap value 500 is the one documented for the public Etherlink nodes.
"""

from __future__ import annotations

import pytest

from conftest import drain, trust_doc
from test_mec04_binding import checks
from test_test_double_boundary import run_verifier
from test_workflow_services import commit, intent_state, login

CAP = 500


@pytest.fixture()
def capped(double):
    double.state.log_range_cap = CAP
    double.advance(CAP * 2 + 37)          # the head is well past one window before anything is created
    try:
        yield double
    finally:
        double.state.log_range_cap = None


def test_gateway_binds_a_tar_created_above_the_cap(lab_env, services, capped):
    c, eid, iid = commit(services)
    d = intent_state(services, c, iid)
    assert (d["state"], d.get("reason")) == ("VERIFIED", "VERIFIED_AGAINST_TEST_DOUBLE_SIMULATED"), \
        (d["state"], d.get("reason"))
    b = d["bindings"][0]
    assert b["block_number"] > CAP and b["chain_index"] == 0 and b["receipt_status"] == "SUCCESS"


def test_verifier_binds_a_tar_created_above_the_cap_after_more_blocks(lab_env, services, capped, tmp_path):
    c, eid, iid = commit(services)
    drain(services)
    pkg = services.packages.create(c, eid, correlation_id="t")
    services.packages.approve(login(services, "t-alpha", "orgadmin"), pkg["package_id"], correlation_id="t")
    data, _ = services.packages.download(c, pkg["package_id"], correlation_id="t")
    path = tmp_path / "capped.zip"
    path.write_bytes(data)
    capped.advance(CAP * 3)                # the recipient verifies later: the creation is several windows down
    code, rep = run_verifier(path, trust_doc(lab_env, capped), tmp_path, "--profile", "simulated-anchor")
    ck = checks(rep)
    assert (code, rep["disposition"]) == (4, "VERIFIED_SIMULATED"), [v for v in ck.items() if v[1][0] != "VALID"]
    assert ck["commitment_1_evidence_manifest_event_binding"] == ("VALID", "MATCH")


def test_verifier_scan_bound_is_indeterminate_not_missing(lab_env, services, capped, tmp_path, monkeypatch):
    from veritrace_verify import chainbind

    calls = []

    def call(method, params):
        calls.append(method)
        if method == "eth_getLogs":
            return []                       # no event in any window: the bound must stop the scan
        raise AssertionError(method)

    with pytest.raises(chainbind.LogScanBound):
        chainbind._updated_logs(call, "0x" + "ab" * 20, head=10 * CAP, max_queries=3)
    assert calls == ["eth_getLogs"] * 3


def test_gateway_scan_bound_is_unavailable_not_missing(monkeypatch):
    from veritrace.registry import transport

    rpc = transport.Rpc("http://127.0.0.1:9")
    seen = []
    monkeypatch.setattr(rpc, "call", lambda m, p: seen.append(p[0]) or [])
    monkeypatch.setattr(rpc, "LOG_MAX_QUERIES", 4)
    with pytest.raises(transport.RpcUnavailable):
        rpc.logs("0x" + "cd" * 20, "0x" + "00" * 32, 10 * CAP)
    spans = [int(f["toBlock"], 16) - int(f["fromBlock"], 16) + 1 for f in seen]
    assert spans == [CAP] * 4                                   # never wider than the node allows
    assert int(seen[0]["toBlock"], 16) == 10 * CAP and int(seen[1]["toBlock"], 16) == 10 * CAP - CAP


def test_small_laboratory_chain_still_one_query_from_block_zero(monkeypatch):
    from veritrace.registry import transport

    rpc = transport.Rpc("http://127.0.0.1:9")
    seen = []
    log = {"address": "0x" + "cd" * 20, "topics": ["0x" + "11" * 32, "0x" + "00" * 32], "blockNumber": "0x2",
           "logIndex": "0x0", "transactionHash": "0x" + "aa" * 32, "blockHash": "0x" + "bb" * 32}
    monkeypatch.setattr(rpc, "call", lambda m, p: seen.append(p[0]) or [log])
    assert rpc.logs("0x" + "cd" * 20, "0x" + "11" * 32, 7) == [log]
    assert [(f["fromBlock"], f["toBlock"]) for f in seen] == [("0x0", "0x7")]

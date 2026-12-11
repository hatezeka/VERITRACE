"""Public testnet support: Etherlink Shadownet as named by the official guide.

Official basis: Getting Started Guide v1.1, p.1 step 6 ("Test on a live network ... DCAP__BlockchainUrl:
https://node.shadownet.etherlink.com, DCAP__BlockchainId: 127823") and p.3 ("A testnet is all you need for live
tests in this challenge"; faucet and explorer for Etherlink Shadownet).

Reproduced on the submission tag c4bc920 (Cloud web, 2026-12-11):
* configuration refuses every chain except 31337 (only LAB_ANVIL_INCLUSION exists);
* the reviewer observer refuses chain 127823 (CHAIN_NOT_LABORATORY) and any non-loopback RPC;
* the standalone verifier speaks plain HTTP only, so it cannot read an https RPC such as the Shadownet node, and
  it reports CONFIRMATION_POLICY_NOT_APPROVED for any chain but 31337.

What is approved here is a laboratory confirmation rule for one named public testnet: a minimum confirmation depth,
never finality, never mainnet. Public mainnets (Ethereum 1, Etherlink 42793) stay refused. Whether a genuine
testnet run happens is the owner's decision (C6); nothing here contacts a public network.

TEST DOUBLE notice: the "Shadownet" chain below is lab/registry_double.py started with chain ID 127823. It is
simulated, and every outcome against it is SIMULATED.
"""

from __future__ import annotations

import time

import pytest

from conftest import drain, make_settings
from test_workflow_services import commit, intent_state

SHADOWNET = 127823


@pytest.fixture(scope="module")
def shadownet_double():
    from registry_double import RegistryDouble

    d = RegistryDouble(chain_id=SHADOWNET).start()
    yield d
    d.stop()


def shadownet_settings(lab_env, d, **over):
    base = dict(registry_base_url=d.registry_url, rpc_url=d.rpc_url, chain_id=SHADOWNET,
                expected_tar_code_sha256=d.code_sha256, upstream_kind="TEST_DOUBLE", genesis_hash=d.genesis_hash,
                expected_creation_code_sha256=d.creation_code_sha256, creation_code_length=d.creation_code_length,
                confirmation_policy="PUBLIC_TESTNET_DEPTH", min_confirmations=3)
    base.update(over)
    return make_settings(lab_env, None, **base)


# ------------------------------------------------------------------ approved networks and policies
def test_network_rules_name_exactly_the_official_testnet():
    from veritrace_verify import networks as N

    assert set(N.APPROVED_TESTNETS) == {SHADOWNET}
    assert N.policy_problem("LAB_ANVIL_INCLUSION", 31337, 1) is None
    assert N.policy_problem("PUBLIC_TESTNET_DEPTH", SHADOWNET, 3) is None
    assert N.policy_problem("PUBLIC_TESTNET_DEPTH", SHADOWNET, 2) is not None      # below the testnet minimum
    assert N.policy_problem("LAB_ANVIL_INCLUSION", SHADOWNET, 3) is not None       # lab rule on a public chain
    for mainnet in (1, 42793):
        assert N.policy_problem("PUBLIC_TESTNET_DEPTH", mainnet, 12) is not None
    assert N.policy_problem("PUBLIC_TESTNET_DEPTH", 31337, 3) is not None          # testnet rule on the lab chain


def test_configuration_accepts_shadownet_only_with_the_testnet_policy(lab_env, shadownet_double):
    s = shadownet_settings(lab_env, shadownet_double)
    assert (s.chain_id, s.confirmation_policy, s.min_confirmations) == (SHADOWNET, "PUBLIC_TESTNET_DEPTH", 3)
    with pytest.raises(ValueError):
        shadownet_settings(lab_env, shadownet_double, confirmation_policy="LAB_ANVIL_INCLUSION")
    with pytest.raises(ValueError):
        shadownet_settings(lab_env, shadownet_double, min_confirmations=1)
    for mainnet in (1, 42793):
        with pytest.raises(ValueError):
            shadownet_settings(lab_env, shadownet_double, chain_id=mainnet)


# ------------------------------------------------------------------ gateway on the (simulated) testnet
def test_gateway_binds_a_commitment_under_the_testnet_depth_rule(lab_env, shadownet_double):
    from veritrace.api import Services

    s = Services(shadownet_settings(lab_env, shadownet_double))
    try:
        c, _, iid = commit(s)
        d = intent_state(s, c, iid)
        assert (d["state"], d["reason"]) == ("SUBMITTED", "CONFIRMATION_PENDING")
        assert d["tar_id"].startswith(f"urn:tar:eip155.{SHADOWNET}:")
        shadownet_double.advance(2)
        time.sleep(2.1)
        drain(s)
        d = intent_state(s, c, iid)
        assert d["state"] == "VERIFIED" and d["bindings"][0]["confirmations"] >= 3
        assert d["bindings"][0]["chain_id"] == SHADOWNET
    finally:
        s.db.close()


def test_readiness_names_the_testnet_policy_scope(lab_env, shadownet_double):
    from veritrace_verify import networks as N

    assert "testnet" in N.policy_scope("PUBLIC_TESTNET_DEPTH").lower()
    assert "not" in N.policy_scope("PUBLIC_TESTNET_DEPTH").lower()  # explicitly not finality / not mainnet


# ------------------------------------------------------------------ independent verifier
def test_verifier_confirmation_rule_on_the_testnet(shadownet_double):
    from veritrace_verify import chainbind

    net = {"chain_id": SHADOWNET, "confirmation_policy": "PUBLIC_TESTNET_DEPTH", "min_confirmations": 3}
    assert chainbind.confirmation_rule(net, 3) == ("VALID", "MATCH")
    assert chainbind.confirmation_rule(net, 2)[1] == "INSUFFICIENT_CONFIRMATIONS"
    assert chainbind.confirmation_rule(dict(net, chain_id=42793), 50)[1] == "CONFIRMATION_POLICY_NOT_APPROVED"
    assert chainbind.confirmation_rule(dict(net, confirmation_policy="LAB_ANVIL_INCLUSION"), 50)[1] == \
        "CONFIRMATION_POLICY_NOT_APPROVED"
    assert chainbind.confirmation_rule({"chain_id": 31337, "confirmation_policy": "LAB_ANVIL_INCLUSION",
                                        "min_confirmations": 1}, 1) == ("VALID", "MATCH")


def test_verifier_reads_an_https_rpc(monkeypatch):
    import http.client

    from veritrace_verify import core

    used = {}

    class FakeTLS:
        def __init__(self, host, port, timeout=None, context=None):
            used.update(host=host, port=port, verifies=context is not None and context.verify_mode != 0)

        def request(self, *a, **k):
            raise OSError("not connected (test)")

        def close(self):
            pass
    monkeypatch.setattr(http.client, "HTTPSConnection", FakeTLS)
    with pytest.raises(core.RpcError):
        core.rpc_call("https://node.shadownet.etherlink.com", "eth_chainId", [])
    assert used == {"host": "node.shadownet.etherlink.com", "port": 443, "verifies": True}


# ------------------------------------------------------------------ reviewer observer
def test_observer_accepts_shadownet_only_when_the_testnet_profile_is_requested(shadownet_double):
    from veritrace.registry import upstream_observation as U

    with pytest.raises(U.Refusal) as e:
        U.observe(shadownet_double.registry_url, shadownet_double.rpc_url)
    assert e.value.reason == "CHAIN_NOT_LABORATORY"
    rec = U.observe(shadownet_double.registry_url, shadownet_double.rpc_url, network="testnet")
    env = U.env_text(rec, "record.json")
    assert f"VERITRACE_CHAIN_ID={SHADOWNET}" in env
    assert "VERITRACE_CONFIRMATION_POLICY=PUBLIC_TESTNET_DEPTH" in env and "VERITRACE_MIN_CONFIRMATIONS=" in env
    assert rec["network"]["name"].startswith("Etherlink Shadownet")


def test_observer_testnet_profile_refuses_the_lab_chain_and_plain_http_remote_rpc(double):
    from veritrace.registry import upstream_observation as U

    with pytest.raises(U.Refusal) as e:
        U.observe(double.registry_url, double.rpc_url, network="testnet")
    assert e.value.reason == "CHAIN_NOT_APPROVED_TESTNET"
    with pytest.raises(U.Refusal) as e:
        U.observe(double.registry_url, "http://node.shadownet.etherlink.com", network="testnet")
    assert e.value.reason == "REFUSED_REMOTE_RPC_NOT_HTTPS"
    with pytest.raises(U.Refusal) as e:
        U.observe("http://registry.example.com", double.rpc_url, network="testnet")
    assert e.value.reason == "REFUSED_NOT_LOOPBACK_HTTP"


# ------------------------------------------------------------------ remote dependencies
def test_only_the_testnet_rpc_may_be_remote_and_only_over_https(lab_env, shadownet_double):
    d = shadownet_double
    s = shadownet_settings(lab_env, d, rpc_url="https://node.shadownet.etherlink.com")
    assert s.rpc_url == "https://node.shadownet.etherlink.com"
    with pytest.raises(ValueError):  # plain HTTP to a public node
        shadownet_settings(lab_env, d, rpc_url="http://node.shadownet.etherlink.com")
    with pytest.raises(ValueError):  # the Registry stays a local instance
        shadownet_settings(lab_env, d, rpc_url="https://node.shadownet.etherlink.com",
                         registry_base_url="https://registry.example.com")
    with pytest.raises(ValueError):  # the lab policy never accepts a remote RPC
        make_settings(lab_env, None, registry_base_url=d.registry_url, rpc_url="https://node.shadownet.etherlink.com",
                      chain_id=31337)


def test_the_non_loopback_switch_never_bypasses_the_network_rules(lab_env, shadownet_double):
    """Found while adding the testnet: allow_non_loopback_dependencies=True skipped the whole validator,
    including the chain/confirmation-policy rule, so chain 1 was accepted under LAB_ANVIL_INCLUSION."""
    d = shadownet_double
    with pytest.raises(ValueError):
        make_settings(lab_env, d, chain_id=1, allow_non_loopback_dependencies=True)
    with pytest.raises(ValueError):
        shadownet_settings(lab_env, d, chain_id=42793, allow_non_loopback_dependencies=True)

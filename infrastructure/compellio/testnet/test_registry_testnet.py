"""Offline checks of the Shadownet Registry helper (no network, no key material from any real wallet).

The key below is Anvil's well-known development account 0 (public in Foundry's documentation); it is used only to
check address derivation and is never a funded wallet.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import registry_testnet as R  # noqa: E402

ANVIL0_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ANVIL0_ADDRESS = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"


def test_address_derivation_matches_the_known_vector():
    assert R.address_of(ANVIL0_KEY) == ANVIL0_ADDRESS


def test_key_file_inside_the_repository_is_refused(tmp_path):
    inside = R.ROOT / ".cache" / "never-a-key.txt"
    with pytest.raises(R.Refused, match="inside the repository"):
        R.read_key(inside)
    outside = tmp_path / "k.txt"
    outside.write_text(ANVIL0_KEY + "\n")
    assert R.read_key(outside) == ANVIL0_KEY
    for bad in ("", "0x00", "zz" * 32, "0" * 64, ANVIL0_KEY + "\nextra"):
        outside.write_text(bad)
        with pytest.raises(R.Refused):
            R.read_key(outside)


def test_registry_environment_is_shadownet_on_loopback_and_drops_inherited_dcap_values(tmp_path):
    env = R.registry_environment({"PATH": "/bin", "DCAP__BlockchainId": "1", "DCAP__PrivateKey": "0xold"},
                                 ANVIL0_KEY, tmp_path)
    assert env["DCAP__BlockchainUrl"] == "https://node.shadownet.etherlink.com/"
    assert env["DCAP__BlockchainId"] == "127823"
    assert env["ASPNETCORE_URLS"] == "http://127.0.0.1:26060"
    assert env["DCAP__PrivateKey"] == ANVIL0_KEY and env["PATH"] == "/bin"


def test_preflight_refuses_another_chain_and_an_unfunded_wallet(monkeypatch):
    answers = {"eth_chainId": hex(42793), "eth_getBalance": "0x0", "eth_blockNumber": "0x10"}
    monkeypatch.setattr(R, "rpc", lambda url, m, p: answers[m])
    with pytest.raises(R.Refused, match="not Etherlink Shadownet"):
        R.preflight(ANVIL0_KEY)
    answers["eth_chainId"] = hex(127823)
    with pytest.raises(R.Refused, match="no testnet funds"):
        R.preflight(ANVIL0_KEY)
    answers["eth_getBalance"] = hex(10**18)
    rec = R.preflight(ANVIL0_KEY)
    assert rec["wallet"] == ANVIL0_ADDRESS and rec["chainId"] == 127823 and "key" not in str(rec).lower()


def test_rpc_is_https_only():
    with pytest.raises(R.Refused, match="https"):
        R.rpc("http://node.shadownet.etherlink.com", "eth_chainId", [])


def test_key_leak_in_the_registry_log_is_detected(tmp_path):
    log = tmp_path / "registry.log"
    log.write_text("info: started\n")
    assert not R.log_leaks_key(log, ANVIL0_KEY)
    log.write_text("debug: key " + ANVIL0_KEY.upper().replace("0X", "") + "\n")
    assert R.log_leaks_key(log, ANVIL0_KEY)

"""Approved networks and confirmation rules (single definition, shared by the product and the verifier).

* ``LAB_ANVIL_INCLUSION``: the local laboratory chain 31337 only; the containing block must be canonical and mined.
* ``PUBLIC_TESTNET_DEPTH``: one named public testnet only, Etherlink Shadownet (chain 127823), as given by the
  BlockJump Getting Started Guide v1.1 (p.1 step 6: ``DCAP__BlockchainUrl: https://node.shadownet.etherlink.com``,
  ``DCAP__BlockchainId: 127823``; p.3: "A testnet is all you need for live tests in this challenge"). The
  containing block must be canonical and at least ``min_confirmations`` deep (at least
  ``TESTNET_MIN_CONFIRMATIONS``).

Neither rule is production finality, and no mainnet is approved: a public mainnet needs a network-specific finality
policy decided by the owner, which does not exist.
"""

from __future__ import annotations

LAB_CHAIN_ID = 31337
APPROVED_TESTNETS = {
    127823: "Etherlink Shadownet (BlockJump Getting Started Guide v1.1, p.1 step 6 and p.3)",
}
TESTNET_MIN_CONFIRMATIONS = 3
POLICIES = ("LAB_ANVIL_INCLUSION", "PUBLIC_TESTNET_DEPTH")

_SCOPE = {
    "LAB_ANVIL_INCLUSION": "isolated laboratory Anvil only; not production finality",
    "PUBLIC_TESTNET_DEPTH": "approved public testnet only (minimum confirmation depth); not finality and not mainnet",
}


def policy_problem(policy: str, chain_id: int | None, min_confirmations: int | None) -> str | None:
    """``None`` if ``policy`` is approved for ``chain_id`` with that depth, otherwise the reason it is not."""
    if policy == "LAB_ANVIL_INCLUSION":
        if chain_id != LAB_CHAIN_ID:
            return (f"LAB_ANVIL_INCLUSION applies only to the laboratory chain {LAB_CHAIN_ID}; production finality "
                    "policy is network-specific and not approved")
        return None
    if policy == "PUBLIC_TESTNET_DEPTH":
        if chain_id not in APPROVED_TESTNETS:
            return (f"PUBLIC_TESTNET_DEPTH applies only to approved public testnets {sorted(APPROVED_TESTNETS)}; "
                    "mainnets and other networks are not approved")
        if min_confirmations is None or min_confirmations < TESTNET_MIN_CONFIRMATIONS:
            return f"PUBLIC_TESTNET_DEPTH requires min_confirmations >= {TESTNET_MIN_CONFIRMATIONS}"
        return None
    return f"unknown confirmation policy {policy!r}"


def policy_scope(policy: str) -> str:
    return _SCOPE.get(policy, "unapproved policy")


def network_name(chain_id: int | None) -> str:
    if chain_id == LAB_CHAIN_ID:
        return "local laboratory chain (Anvil)"
    return APPROVED_TESTNETS.get(chain_id, f"chain {chain_id} (not approved)")

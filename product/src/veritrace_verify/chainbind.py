"""Independent MEC04 chain and Registry binding for the verifier.

Written separately from the producer's gateway (``veritrace.registry.binding``); shares no code with it.
Contract facts (pinned compellio/DCAP.Web@341ddd7a TAR.sol/ITAR.sol, corroborated by genuine P04.01 RPC
evidence): ``event Updated(uint256 indexed version, string checksum)``; the DCAPv2 constructor
``(string, bytes32 checksum_, string)`` pushes version 0; ``owner()`` is the deployer. The Registry
REST model exposes no transaction hash, so the transaction is derived from the chain, and any
package-supplied reference is only compared, never trusted.
"""

from __future__ import annotations

import hashlib
from typing import Callable

from . import keccak
from . import networks

UPDATED = "0x" + keccak.keccak256(b"Updated(uint256,string)").hex()
OWNER_SEL = keccak.selector("owner()")
CHECKSUM_SEL = keccak.selector("getChecksum(uint256)")


class ChainUnavailable(RuntimeError):
    pass


def _int(v):
    try:
        return int(v, 16)
    except (TypeError, ValueError):
        return None


def _abi_string(data: str):
    try:
        b = bytes.fromhex(data[2:])
        if int.from_bytes(b[:32], "big") != 32:
            return None
        n = int.from_bytes(b[32:64], "big")
        return b[64:64 + n].decode("ascii") if n <= len(b) - 64 else None
    except (ValueError, UnicodeDecodeError, TypeError):
        return None


def derive(call: Callable, net: dict, address: str, commitment: str) -> tuple[str, str, dict]:
    """Return (outcome, reason, observed). Outcomes use the canonical verifier vocabulary."""
    obs: dict = {"stage": "network"}
    try:
        cid = _int(call("eth_chainId", []))
        obs["chain_id"] = cid
        if cid != net.get("chain_id"):
            return "INVALID", "WRONG_CHAIN", obs
        genesis = ((call("eth_getBlockByNumber", ["0x0", False]) or {}).get("hash") or "").lower()
        obs["genesis_hash"] = genesis
        pins = ("genesis_hash", "expected_code_sha256", "expected_creation_code_sha256", "creation_code_length")
        if any(not net.get(k) for k in pins):
            return "INDETERMINATE", "UNPINNED_TRUST_REFERENCE", dict(obs, missing=[k for k in pins if not net.get(k)])
        if genesis != net["genesis_hash"].lower():
            return "INVALID", "WRONG_GENESIS", obs
        head = _int(call("eth_blockNumber", []))
        code = bytes.fromhex((call("eth_getCode", [address, hex(head)]) or "0x")[2:])
        obs.update(head=head, code_sha256=hashlib.sha256(code).hexdigest())
        if not code or obs["code_sha256"] != net["expected_code_sha256"].lower():
            return "INVALID", "WRONG_CONTRACT", obs
        obs["stage"] = "event"
        logs = call("eth_getLogs", [{"address": address, "topics": [UPDATED], "fromBlock": "0x0",
                                     "toBlock": hex(head)}]) or []
        want = "0x" + commitment
        if any((lg.get("address") or "").lower() != address or (lg.get("topics") or [""])[0].lower() != UPDATED
               for lg in logs):
            return "INVALID", "WRONG_EVENT", obs
        hits = [lg for lg in logs if _abi_string(lg.get("data", "")) == want]
        obs["updated_logs"] = len(logs)
        if not hits:
            return "INVALID", "MISSING_COMMITMENT_EVENT", obs
        if len(hits) > 1:
            return "INDETERMINATE", "REPEATED_CHECKSUM", dict(obs, matches=len(hits))
        lg = hits[0]
        tx_hash, blk_hash = lg["transactionHash"].lower(), lg["blockHash"].lower()
        blk_no, log_index = _int(lg["blockNumber"]), _int(lg["logIndex"])
        index = _int(lg["topics"][1]) if len(lg["topics"]) > 1 else None
        obs.update(tx_hash=tx_hash, block_hash=blk_hash, block_number=blk_no, log_index=log_index, chain_index=index)
        if lg.get("removed"):
            return "INDETERMINATE", "REORGANIZED_OR_CONTRADICTORY", obs
        if index != 0:
            return "INVALID", "WRONG_VERSION", obs
        state = (call("eth_call", [{"to": address, "data": "0x" + CHECKSUM_SEL + "0" * 64}, hex(head)]) or "")[2:]
        if state.lower() != commitment:
            return "INDETERMINATE", "REORGANIZED_OR_CONTRADICTORY", dict(obs, state_checksum=state)
        obs["stage"] = "receipt"
        rcpt = call("eth_getTransactionReceipt", [tx_hash])
        if rcpt is None:
            return "INDETERMINATE", "RECEIPT_UNAVAILABLE", obs
        obs["receipt_status"] = rcpt.get("status")
        if _int(rcpt.get("status")) != 1:
            return "INVALID", "TRANSACTION_REVERTED", obs
        if (rcpt.get("transactionHash") or "").lower() != tx_hash or \
                (rcpt.get("contractAddress") or "").lower() != address:
            return "INVALID", "WRONG_TRANSACTION", obs
        if (rcpt.get("blockHash") or "").lower() != blk_hash or _int(rcpt.get("blockNumber")) != blk_no:
            return "INDETERMINATE", "REORGANIZED_OR_CONTRADICTORY", obs
        if not any(_int(x.get("logIndex")) == log_index and x.get("data") == lg.get("data") and
                   [t.lower() for t in x.get("topics", [])] == [t.lower() for t in lg["topics"]]
                   for x in rcpt.get("logs") or []):
            return "INVALID", "WRONG_EVENT", obs
        tx = call("eth_getTransactionByHash", [tx_hash])
        if tx is None:
            return "INDETERMINATE", "RECEIPT_UNAVAILABLE", obs
        owner = "0x" + (call("eth_call", [{"to": address, "data": "0x" + OWNER_SEL}, hex(head)]) or "")[-40:].lower()
        if (tx.get("hash") or "").lower() != tx_hash or tx.get("to") not in (None, "") or \
                (tx.get("from") or "").lower() != owner:
            return "INVALID", "WRONG_TRANSACTION", dict(obs, owner=owner, sender=tx.get("from"))
        n = int(net["creation_code_length"])
        inp = bytes.fromhex((tx.get("input") or "0x")[2:])
        if len(inp) < n + 96 or hashlib.sha256(inp[:n]).hexdigest() != net["expected_creation_code_sha256"].lower():
            return "INVALID", "WRONG_CREATION_CODE", obs
        if inp[n + 32:n + 64].hex() != commitment:
            return "INVALID", "WRONG_TRANSACTION", dict(obs, reason="constructor checksum differs")
        obs["stage"] = "confirmation"
        block = call("eth_getBlockByNumber", [hex(blk_no), False]) or {}
        members = [(t if isinstance(t, str) else t.get("hash", "")).lower() for t in block.get("transactions", [])]
        if (block.get("hash") or "").lower() != blk_hash or tx_hash not in members:
            return "INDETERMINATE", "REORGANIZED_OR_CONTRADICTORY", obs
        confirmations = _int(call("eth_blockNumber", [])) - blk_no + 1
        obs["confirmations"] = confirmations
        outcome, reason = confirmation_rule(net, confirmations)
        if reason == "INSUFFICIENT_CONFIRMATIONS":
            return outcome, reason, dict(obs, required=int(net.get("min_confirmations", 1)))
        return outcome, reason, obs
    except ChainUnavailable as e:
        return "UNAVAILABLE", "BLOCKCHAIN_UNAVAILABLE", dict(obs, error=str(e)[:200])
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        return "INDETERMINATE", "MALFORMED_CHAIN_RESPONSE", dict(obs, error=str(e)[:200])


def confirmation_rule(net: dict, confirmations: int) -> tuple[str, str]:
    """Apply the trust configuration's confirmation policy (``veritrace_verify.networks``) to a depth."""
    required = int(net.get("min_confirmations", 1))
    if networks.policy_problem(net.get("confirmation_policy"), net.get("chain_id"), required):
        return "INDETERMINATE", "CONFIRMATION_POLICY_NOT_APPROVED"
    if confirmations < max(1, required):
        return "INDETERMINATE", "INSUFFICIENT_CONFIRMATIONS"
    return "VALID", "MATCH"

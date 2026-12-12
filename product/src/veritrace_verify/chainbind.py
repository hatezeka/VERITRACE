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


# Public nodes cap eth_getLogs by block range: the Etherlink nodes answer -32062 "Block range is too large" above
# 500 blocks (AUTH-04, Etherlink Shadownet, 12 December 2026, head 7,800,786). A query from block 0 can never succeed
# there, so the Updated logs of one TAR contract are read backwards from the head in windows of at most LOG_SPAN
# blocks, down to the window that holds the contract's creation event (Updated index 0): a contract has no logs
# before it exists. LOG_MAX_QUERIES bounds the scan; reaching it is INDETERMINATE, never an absence.
LOG_SPAN = 500
LOG_MAX_QUERIES = 2000


class LogScanBound(RuntimeError):
    pass


def _updated_logs(call: Callable, address: str, head: int, span: int = LOG_SPAN,
                  max_queries: int = LOG_MAX_QUERIES) -> list:
    logs, seen, hi, queries = [], set(), head, 0
    while hi >= 0:
        if queries == max_queries:
            raise LogScanBound(f"no creation event within {queries} windows of {span} blocks below {head}")
        lo, queries = max(0, hi - span + 1), queries + 1
        batch = call("eth_getLogs", [{"address": address, "topics": [UPDATED], "fromBlock": hex(lo),
                                      "toBlock": hex(hi)}]) or []
        created = False
        for lg in batch:
            key = ((lg.get("transactionHash") or "").lower(), (lg.get("blockHash") or "").lower(), lg.get("logIndex"))
            if key not in seen:
                seen.add(key)
                logs.append(lg)
            topics = lg.get("topics") or []
            if (lg.get("address") or "").lower() == address and len(topics) > 1 and _int(topics[1]) == 0:
                created = True
        if created:
            break
        hi = lo - 1
    return sorted(logs, key=lambda lg: (_int(lg.get("blockNumber")) or 0, _int(lg.get("logIndex")) or 0))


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
        try:
            logs = _updated_logs(call, address, head)
        except LogScanBound as e:
            return "INDETERMINATE", "LOG_SCAN_BOUND_REACHED", dict(obs, error=str(e)[:200])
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

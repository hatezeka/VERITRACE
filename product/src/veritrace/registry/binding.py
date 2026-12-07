"""MEC04 chain binding for a Registry CREATE (gateway side).

Qualified upstream contract (pinned compellio/DCAP.Web@341ddd7a, Contracts/TARContract.cs embedded source
TAR.sol / ITAR.sol / DCAPv2.sol, corroborated by genuine P04.01 RPC evidence):

* ``event Updated(uint256 indexed version, string checksum)``; topic0 = keccak256("Updated(uint256,string)")
  = 0x869eaec8...125f. ``checksum`` is ``toHexString(uint256(checksum_), 32)``: "0x" + 64 lower-case hex.
* The DCAPv2 constructor ``(string uriPrefix_, bytes32 checksum_, string predecessorId_)`` calls ``push``,
  so a CREATE's contract-creation transaction emits ``Updated(0, checksum)`` from the new contract.
* ``owner()`` is the deployer. ``_checksumToVersion`` is overwritten on a repeated checksum.
* The Registry REST model exposes no transaction hash (observed), so the transaction is located via the
  ``Updated`` log of the TAR contract and then verified through its receipt and transaction.

Every read is independent of the Registry and is read-only. The result is a classification plus the
binding evidence; it never treats an HTTP status as a commitment.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .transport import Rpc, RpcUnavailable

UPDATED_TOPIC = "0x869eaec8fce459b49878f56773b8620ee220e51e2b9ca34d203a6cb3c73e125f"

# Classifications (product-local; mapped to canonical outcomes in MEC04_VERIFICATION_CONTRACT.md)
BOUND = "BOUND"
CONFIRMATION_PENDING = "CONFIRMATION_PENDING"
RECEIPT_UNAVAILABLE = "RECEIPT_UNAVAILABLE"
REORGANIZED_OR_CONTRADICTORY = "REORGANIZED_OR_CONTRADICTORY"
TRANSACTION_REVERTED = "TRANSACTION_REVERTED"
MISSING_COMMITMENT_EVENT = "MISSING_COMMITMENT_EVENT"
REPEATED_CHECKSUM = "REPEATED_CHECKSUM"
WRONG_TRANSACTION = "WRONG_TRANSACTION"
WRONG_EVENT = "WRONG_EVENT"
WRONG_VERSION = "WRONG_VERSION"
WRONG_CHAIN = "WRONG_CHAIN"
WRONG_GENESIS = "WRONG_GENESIS"
WRONG_CONTRACT = "WRONG_CONTRACT"
UNPINNED = "UNPINNED_TRUST_REFERENCE"
CHAIN_UNAVAILABLE = "BLOCKCHAIN_UNAVAILABLE"

RETRYABLE = {CONFIRMATION_PENDING, RECEIPT_UNAVAILABLE, REORGANIZED_OR_CONTRADICTORY, CHAIN_UNAVAILABLE}
INVALID = {TRANSACTION_REVERTED, MISSING_COMMITMENT_EVENT, WRONG_TRANSACTION, WRONG_EVENT, WRONG_VERSION, WRONG_CHAIN,
           WRONG_GENESIS, WRONG_CONTRACT}


@dataclass
class Trust:
    chain_id: int
    genesis_hash: str | None
    runtime_code_sha256: str | None
    creation_code_sha256: str | None
    creation_code_length: int | None
    min_confirmations: int = 1


@dataclass
class Binding:
    classification: str = CHAIN_UNAVAILABLE
    checks: list = field(default_factory=list)
    evidence: dict = field(default_factory=dict)

    def check(self, name: str, ok: bool | None, detail=None) -> bool | None:
        self.checks.append({"check": name, "result": ok, "detail": detail})
        return ok

    def done(self, classification: str) -> "Binding":
        self.classification = classification
        return self


def decode_string(data_hex: str) -> str | None:
    """ABI-decode a single dynamic ``string`` from log data; None if malformed."""
    try:
        raw = bytes.fromhex(data_hex.removeprefix("0x"))
        if len(raw) < 64 or int.from_bytes(raw[:32], "big") != 32:
            return None
        n = int.from_bytes(raw[32:64], "big")
        if n > len(raw) - 64:
            return None
        return raw[64:64 + n].decode("ascii")
    except (ValueError, UnicodeDecodeError):
        return None


def _hx(v) -> int | None:
    try:
        return int(v, 16)
    except (TypeError, ValueError):
        return None


def bind_create(rpc: Rpc, *, address: str, commitment: str, trust: Trust) -> Binding:
    """Bind a CREATE commitment (64 lower-case hex, no 0x) to its genuine creation transaction."""
    b = Binding()
    address = address.lower()
    expected_data = "0x" + commitment.lower()
    try:
        chain_id = rpc.chain_id()
        if not b.check("chain_id", chain_id == trust.chain_id, {"expected": trust.chain_id, "observed": chain_id}):
            return b.done(WRONG_CHAIN)
        genesis = (rpc.block_at(0) or {}).get("hash", "").lower()
        b.evidence["genesis_hash"] = genesis
        if trust.genesis_hash is None:
            b.check("genesis_identity", None, {"observed": genesis, "reason": "no trusted genesis pinned"})
            return b.done(UNPINNED)
        if not b.check("genesis_identity", genesis == trust.genesis_hash, {"expected": trust.genesis_hash,
                                                                            "observed": genesis}):
            return b.done(WRONG_GENESIS)
        head = rpc.head()
        b.evidence["head"] = head
        code = rpc.code(address, head)
        code_sha = hashlib.sha256(code).hexdigest()
        b.evidence.update(code_sha256=code_sha, code_size=len(code))
        if not b.check("contract_code_present", bool(code), {"code_size": len(code)}):
            return b.done(WRONG_CONTRACT)
        if trust.runtime_code_sha256 is None:
            b.check("contract_code_identity", None, {"observed": code_sha, "reason": "no trusted code pinned"})
            return b.done(UNPINNED)
        if not b.check("contract_code_identity", code_sha == trust.runtime_code_sha256,
                       {"expected": trust.runtime_code_sha256, "observed": code_sha}):
            return b.done(WRONG_CONTRACT)
        # Event: locate every Updated log of this contract; exactly one must carry the commitment.
        logs = rpc.logs(address, UPDATED_TOPIC, head) or []
        matching, foreign = [], 0
        for lg in logs:
            if (lg.get("address") or "").lower() != address or not lg.get("topics") or \
                    lg["topics"][0].lower() != UPDATED_TOPIC:
                foreign += 1
                continue
            if decode_string(lg.get("data", "")) == expected_data:
                matching.append(lg)
        b.evidence["updated_logs"] = len(logs)
        if not b.check("event_identity", foreign == 0, {"foreign_or_malformed_logs": foreign}):
            return b.done(WRONG_EVENT)
        if not b.check("commitment_event_present", bool(matching), {"updated_logs": len(logs)}):
            return b.done(MISSING_COMMITMENT_EVENT)
        if not b.check("commitment_event_unique", len(matching) == 1, {"matches": len(matching)}):
            return b.done(REPEATED_CHECKSUM)
        lg = matching[0]
        if not b.check("event_not_removed", not lg.get("removed")):
            return b.done(REORGANIZED_OR_CONTRADICTORY)
        index = _hx(lg["topics"][1]) if len(lg["topics"]) > 1 else None
        tx_hash, blk_hash, blk_no, log_index = (lg.get("transactionHash", "").lower(), lg.get("blockHash", "").lower(),
                                                _hx(lg.get("blockNumber")), _hx(lg.get("logIndex")))
        b.evidence.update(chain_index=index, tx_hash=tx_hash, block_hash=blk_hash, block_number=blk_no,
                          log_index=log_index)
        if not b.check("event_version_index_create", index == 0, {"index": index}):
            return b.done(WRONG_VERSION)
        state = rpc.checksum(address, 0, head)
        if not b.check("state_readback_getChecksum_0", state == commitment.lower(), {"observed": state}):
            return b.done(REORGANIZED_OR_CONTRADICTORY)
        # Receipt.
        rcpt = rpc.receipt(tx_hash)
        if not b.check("receipt_available", rcpt is not None):
            b.evidence["receipt_status"] = "UNAVAILABLE"
            return b.done(RECEIPT_UNAVAILABLE)
        status = _hx(rcpt.get("status"))
        b.evidence["receipt_status"] = "SUCCESS" if status == 1 else "REVERTED"
        if not b.check("receipt_success", status == 1, {"status": rcpt.get("status")}):
            return b.done(TRANSACTION_REVERTED)
        if not b.check("receipt_transaction_identity", (rcpt.get("transactionHash") or "").lower() == tx_hash):
            return b.done(WRONG_TRANSACTION)
        if not b.check("receipt_contract_identity", (rcpt.get("contractAddress") or "").lower() == address,
                       {"contractAddress": rcpt.get("contractAddress")}):
            return b.done(WRONG_TRANSACTION)
        same_block = (rcpt.get("blockHash") or "").lower() == blk_hash and _hx(rcpt.get("blockNumber")) == blk_no
        if not b.check("receipt_block_consistency", same_block):
            return b.done(REORGANIZED_OR_CONTRADICTORY)
        in_receipt = [x for x in rcpt.get("logs") or [] if _hx(x.get("logIndex")) == log_index and
                      (x.get("address") or "").lower() == address and
                      [t.lower() for t in x.get("topics", [])] == [t.lower() for t in lg["topics"]] and
                      x.get("data") == lg.get("data")]
        if not b.check("receipt_contains_event", len(in_receipt) == 1):
            return b.done(WRONG_EVENT)
        # Transaction: contract creation by the TAR owner carrying the pinned creation code and this checksum.
        tx = rpc.transaction(tx_hash)
        if not b.check("transaction_available", tx is not None):
            return b.done(RECEIPT_UNAVAILABLE)
        if not b.check("transaction_identity", (tx.get("hash") or "").lower() == tx_hash and tx.get("to") in (None, "")
                       and (tx.get("blockHash") or "").lower() == blk_hash, {"to": tx.get("to")}):
            return b.done(WRONG_TRANSACTION)
        owner = rpc.owner(address, head)
        b.evidence.update(sender=(tx.get("from") or "").lower(), owner=owner)
        if not b.check("deployer_is_owner", (tx.get("from") or "").lower() == owner):
            return b.done(WRONG_TRANSACTION)
        if trust.creation_code_sha256 is None:
            b.check("creation_code_identity", None, {"reason": "no trusted creation code pinned"})
            return b.done(UNPINNED)
        inp = bytes.fromhex((tx.get("input") or "0x")[2:])
        n = trust.creation_code_length
        creation_ok = len(inp) >= n + 96 and hashlib.sha256(inp[:n]).hexdigest() == trust.creation_code_sha256
        if not b.check("creation_code_identity", creation_ok):
            return b.done(WRONG_CONTRACT)
        if not b.check("constructor_checksum", inp[n + 32:n + 64].hex() == commitment.lower()):
            return b.done(WRONG_TRANSACTION)
        # Canonical membership and confirmation policy.
        block = rpc.block_at(blk_no)
        canonical = bool(block) and (block.get("hash") or "").lower() == blk_hash and \
            tx_hash in [t.lower() if isinstance(t, str) else (t.get("hash") or "").lower()
                        for t in block.get("transactions", [])]
        if not b.check("canonical_block_membership", canonical):
            return b.done(REORGANIZED_OR_CONTRADICTORY)
        confirmations = rpc.head() - blk_no + 1
        b.evidence["confirmations"] = confirmations
        recheck = (rpc.block_at(blk_no) or {}).get("hash", "").lower()
        if not b.check("block_hash_stable", recheck == blk_hash):
            return b.done(REORGANIZED_OR_CONTRADICTORY)
        if not b.check("confirmation_policy", confirmations >= trust.min_confirmations,
                       {"confirmations": confirmations, "required": trust.min_confirmations}):
            return b.done(CONFIRMATION_PENDING)
        return b.done(BOUND)
    except (RpcUnavailable, KeyError, TypeError, ValueError, AttributeError) as e:
        b.check("rpc_available", False, str(e)[:200])
        return b.done(CHAIN_UNAVAILABLE)

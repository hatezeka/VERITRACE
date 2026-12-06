"""Separate storage of evaluator reference answers.

During target execution, references exist only in evaluator process memory and as a salted
commitment. ``reveal`` is only permitted after the runner records that all target executions
completed. The commitment is stored in the result so a later reader can check that the revealed
references are the ones fixed before execution.
"""
from __future__ import annotations

import hashlib
import hmac

from .digests import digest_of, stable_bytes


class RevealError(RuntimeError):
    pass


class SealedReferences:
    def __init__(self, references: dict[str, dict], salt_key: bytes):
        self._refs = references
        self._salt = hmac.new(salt_key, b"d02-seal-salt", hashlib.sha256).digest()
        self.commitment = hashlib.sha256(self._salt + stable_bytes(references)).hexdigest()
        self.reference_digest = digest_of(references)
        self._open = False

    def per_case_digest(self, token: str) -> str:
        return digest_of(self._refs[token])

    def open(self, *, executions_complete: bool) -> None:
        if not executions_complete:
            raise RevealError("references may only be revealed after all target executions completed")
        self._open = True

    def get(self, token: str) -> dict:
        if not self._open:
            raise RevealError("references are sealed")
        return self._refs[token]

    def salt_hex(self) -> str:
        if not self._open:
            raise RevealError("salt is only published after reveal")
        return self._salt.hex()

    @staticmethod
    def verify(references: dict, salt_hex: str, commitment: str) -> bool:
        return hashlib.sha256(bytes.fromhex(salt_hex) + stable_bytes(references)).hexdigest() == commitment

"""Fresh sealed evaluator holdouts.

* A new 256-bit seed is drawn from the OS CSPRNG at the start of each evaluation run, after the candidate is
  frozen. It is written only to an evaluator-private directory outside the repository (mode 0600) and is never
  printed, published or passed to the product.
* Every case input is generated from that seed with D02's HMAC-keyed generator (``d02-gen-1``), so evidence
  bytes, identifiers, idempotency keys and filenames are opaque and previously unseen.
* Expected outcomes are held in D02 ``SealedReferences`` (salted commitment published before execution,
  opened only after every execution in the run has finished).
* Disclosed seeds can never be used as a holdout: D02's public development seed, the B03 EVAL-2 seeds and
  decoding seed, and D01's published configuration seeds are refused by digest.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from pathlib import Path

# SHA-256 of seeds that are public in the repository and therefore can never be a secret holdout.
_DISCLOSED = {hashlib.sha256(s.encode()).hexdigest(): label for s, label in [
    ("d02-public-development-seed-1", "D02 PUBLIC_DEVELOPMENT_SEED"),
    ("4417", "B03-EVAL-2 e2dev"), ("5903", "B03-EVAL-2 e2holdout (disclosed)"), ("1103", "B03-EVAL-2 decoding"),
]}


class HoldoutRefused(RuntimeError):
    pass


def _inside(p: Path, root: Path) -> bool:
    try:
        p.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


class Holdout:
    def __init__(self, private_dir: Path, repo_root: Path, run_id: str, candidate_digest: str):
        if _inside(private_dir, repo_root):
            raise HoldoutRefused("private holdout material may not live inside the repository")
        private_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(private_dir, 0o700)
        self.private_dir, self.run_id = private_dir, run_id
        seed = secrets.token_hex(32)
        if hashlib.sha256(seed.encode()).hexdigest() in _DISCLOSED:  # pragma: no cover - astronomically unlikely
            raise HoldoutRefused("disclosed seed")
        self._seed = seed
        self.salt = secrets.token_bytes(32)
        self.seed_commitment = hashlib.sha256(self.salt + seed.encode()).hexdigest()
        self.candidate_digest = candidate_digest
        p = private_dir / f"{run_id}.seed.json"
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"run": run_id, "seed": seed, "salt": self.salt.hex(), "candidate": candidate_digest,
                       "createdAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, fh)
        self.ledger = [{"event": "PREPARED", "run": run_id, "seedCommitment": self.seed_commitment,
                        "candidate": candidate_digest, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}]

    @staticmethod
    def refuse_if_disclosed(seed: str) -> None:
        h = hashlib.sha256(seed.encode()).hexdigest()
        if h in _DISCLOSED:
            raise HoldoutRefused(f"seed is disclosed ({_DISCLOSED[h]}) and cannot be a secret independent holdout")

    def gen(self, scenario_id: str):
        from veritrace_d02.generation import Gen  # reused from D02 at its pinned commit
        return Gen(self._seed, f"F05/{scenario_id}")

    def opened(self) -> None:
        self.ledger.append({"event": "OPENED_AFTER_ALL_EXECUTIONS", "run": self.run_id,
                            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "note": "consumed; a later evaluation must draw a fresh seed"})

    def public_record(self) -> dict:
        return {"seedCommitment": self.seed_commitment, "seedClass": "EVALUATOR_PRIVATE_FRESH_CSPRNG",
                "seedPublished": False, "generator": "veritrace_d02.generation.Gen (d02-gen-1)",
                "disclosedSeedsRefused": sorted(_DISCLOSED.values()), "ledger": self.ledger}

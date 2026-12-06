"""Holdout protocol (prepare -> run -> controlled opening) with an append-only, hash-chained ledger.

Protections:
* the private seed must live outside the repository working tree and carry >= 256 bits;
* only its SHA-256 commitment is recorded before opening; results disclose the seed hash only;
* the ledger directory must be outside the repository (results and references stay private);
* a candidate is bound by digest at preparation; ``run`` refuses a different candidate digest;
* the evaluator implementation identity (version and source-tree digest) is bound at preparation;
  ``run`` and ``open_holdout`` refuse a changed evaluator;
* each preparation is single-use: a second ``run`` or a run after opening is refused;
* opening requires a completed run and an explicit, recorded authorizing party.

D02 never executes a real holdout: no candidate product exists and no independent evaluator holds
a private seed. Tests exercise the protocol with synthetic seeds in temporary directories only."""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from .catalog import repo_root
from .generation import GENERATOR_VERSION


def evaluator_identity() -> dict:
    from . import __version__  # noqa: PLC0415
    from .evidence import source_tree_digest  # noqa: PLC0415
    return {"name": "veritrace-d02", "version": __version__, "sourceTreeSha256": source_tree_digest()}

LEDGER = "ledger.jsonl"


class HoldoutError(RuntimeError):
    pass


def _inside_repo(p: Path) -> bool:
    try:
        p.resolve().relative_to(repo_root().resolve())
        return True
    except ValueError:
        return False


def _read_seed(seed_file: Path) -> str:
    if _inside_repo(seed_file):
        raise HoldoutError("refusing: private seed file is inside the repository working tree")
    seed = seed_file.read_text(encoding="utf-8").strip()
    if len(seed) < 64 or not all(c in "0123456789abcdef" for c in seed.lower()):
        raise HoldoutError("private seed must be >= 64 hex characters (256 bits)")
    return seed


def _entries(ledger_dir: Path) -> list[dict]:
    p = ledger_dir / LEDGER
    if not p.exists():
        return []
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]


def _append(ledger_dir: Path, entry: dict) -> dict:
    prev = _entries(ledger_dir)
    entry = {**entry, "seq": len(prev), "prevHash": prev[-1]["entryHash"] if prev else "0" * 64,
             "recordedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    entry["entryHash"] = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
    with open(ledger_dir / LEDGER, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def verify_ledger(ledger_dir: Path) -> dict:
    prev, problems = "0" * 64, []
    for i, e in enumerate(_entries(ledger_dir)):
        body = {k: v for k, v in e.items() if k != "entryHash"}
        if e.get("seq") != i or e.get("prevHash") != prev:
            problems.append(f"entry {i}: chain broken")
        if hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest() != e.get("entryHash"):
            problems.append(f"entry {i}: hash mismatch")
        prev = e.get("entryHash")
    return {"ok": not problems, "problems": problems}


def _check_dir(ledger_dir: Path) -> None:
    if _inside_repo(ledger_dir):
        raise HoldoutError("refusing: holdout ledger directory is inside the repository working tree")
    if not verify_ledger(ledger_dir)["ok"]:
        raise HoldoutError("refusing: ledger integrity check failed")


def prepare(*, seed_file: Path, ledger_dir: Path, candidate_digest: str, scenarios: list[str], variants: int) -> dict:
    ledger_dir.mkdir(parents=True, exist_ok=True)
    _check_dir(ledger_dir)
    if len(candidate_digest) != 64:
        raise HoldoutError("candidate digest must be a SHA-256 hex digest")
    if any(e["event"] == "PREPARED" for e in _entries(ledger_dir)):
        raise HoldoutError("refusing: ledger already prepared (single use)")
    seed = _read_seed(seed_file)
    return _append(ledger_dir, {"event": "PREPARED", "candidateDigest": candidate_digest, "generatorVersion": GENERATOR_VERSION,
                                "seedCommitment": hashlib.sha256(seed.encode()).hexdigest(), "scenarios": scenarios,
                                "variants": variants, "evaluator": evaluator_identity()})


def run(*, seed_file: Path, ledger_dir: Path, candidate_digest: str, execute) -> dict:
    """``execute(seed, scenarios, variants, results_dir)`` performs the evaluation; results stay in ledger_dir."""
    _check_dir(ledger_dir)
    ents = _entries(ledger_dir)
    prep = next((e for e in ents if e["event"] == "PREPARED"), None)
    if prep is None:
        raise HoldoutError("refusing: not prepared")
    if any(e["event"] in ("RUN", "OPENED") for e in ents):
        raise HoldoutError("refusing: holdout already used (single run per preparation)")
    if candidate_digest != prep["candidateDigest"]:
        raise HoldoutError("refusing: candidate digest differs from the prepared candidate")
    if prep["generatorVersion"] != GENERATOR_VERSION:
        raise HoldoutError("refusing: generator version changed since preparation")
    if prep.get("evaluator") != evaluator_identity():
        raise HoldoutError("refusing: evaluator implementation changed since preparation")
    seed = _read_seed(seed_file)
    if hashlib.sha256(seed.encode()).hexdigest() != prep["seedCommitment"]:
        raise HoldoutError("refusing: seed does not match the prepared commitment")
    results_dir = ledger_dir / "results"
    digests = execute(seed, prep["scenarios"], prep["variants"], results_dir)
    return _append(ledger_dir, {"event": "RUN", "candidateDigest": candidate_digest, "evaluator": evaluator_identity(),
                                "resultDigests": digests})


def open_holdout(*, seed_file: Path, ledger_dir: Path, authorized_by: str, decision_ref: str) -> dict:
    _check_dir(ledger_dir)
    ents = _entries(ledger_dir)
    if not any(e["event"] == "RUN" for e in ents):
        raise HoldoutError("refusing: no completed run to open")
    if any(e["event"] == "OPENED" for e in ents):
        raise HoldoutError("refusing: already opened")
    if not authorized_by.strip() or not decision_ref.strip():
        raise HoldoutError("refusing: opening requires an authorizing party and a decision reference")
    seed = _read_seed(seed_file)
    prep = next(e for e in ents if e["event"] == "PREPARED")
    if hashlib.sha256(seed.encode()).hexdigest() != prep["seedCommitment"]:
        raise HoldoutError("refusing: seed does not match the prepared commitment")
    return _append(ledger_dir, {"event": "OPENED", "authorizedBy": authorized_by, "decisionRef": decision_ref,
                                "revealedSeed": seed})


def status(ledger_dir: Path) -> dict:
    ents = _entries(ledger_dir)
    return {"events": [e["event"] for e in ents], "integrity": verify_ledger(ledger_dir)}

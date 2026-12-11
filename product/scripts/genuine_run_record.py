#!/usr/bin/env python3
"""Build the sanitized, publishable record of one genuine Compellio product run (dependency D-05).

Input is the output of a finished run, never a live service:

* ``--e2e DIR``          the directory written by ``scripts/e2e_workflow.py --require-genuine``;
* ``--verify FILE``      the JSON report of ``veritrace_verify verify-commitment`` (optional but expected);
* ``--verify-exit N``    that command's exit code.

Output (``--out DIR``): ``RECORD.json``, ``README.md`` and ``SHA256SUMS``. Only an allow-listed set of public
identifiers is copied (TAR ID and version, chain ID, contract, transaction, block, digests, dispositions). No
credentials, tokens, keys, payload bodies, private paths or host names are copied.

The tool refuses to label anything genuine unless every input says so:

* readiness reported ``genuine_compellio: true`` and registry ``UP``;
* the run had zero failed expectations;
* the intent is ``VERIFIED`` with ``upstream_kind == GENUINE_LAB`` and ``genuine_anchor == true``;
* every binding is ``VERIFIED`` and ``GENUINE_LAB``;
* the independent verifier (if given) returned ``VERIFIED`` with exit 0.

``--rehearsal`` lets the same code run on TEST DOUBLE output so the procedure can be rehearsed. A rehearsal
record is labelled ``TEST_DOUBLE_REHEARSAL`` on every line and cannot be written to the genuine evidence path.

Exit codes: 0 record written; 1 inputs do not support the requested label; 64 usage.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

GENUINE_EVIDENCE_DIRNAME = "COMPETITION_GENUINE"

INTENT_FIELDS = ("intent_id", "subject_type", "profile", "state", "reason", "tar_id", "registry_version",
                 "upstream_kind", "evidence_profile", "genuine_anchor", "payload_sha256", "created_at", "updated_at")
BINDING_FIELDS = ("tar_id", "registry_version", "chain_id", "contract_address", "chain_index", "block_number",
                  "block_hash", "code_sha256", "status", "upstream_kind", "evidence_profile", "tx_hash",
                  "receipt_status", "log_index", "genesis_hash", "confirmations", "confirmation_status",
                  "observed_at")
ATTEMPT_FIELDS = ("attempt_no", "kind", "state", "http_status", "response_sha256", "started_at", "completed_at")
VERIFY_FIELDS = ("disposition", "exit_code", "genuine_anchoring", "profile")

# Defence in depth: whatever the allow-lists copy, these must never appear in the published record.
FORBIDDEN = re.compile(r"(password|passwd|secret|bearer|private[_ ]?key|BEGIN [A-Z ]*PRIVATE|token\"\s*:)", re.I)


def _genuine_path(out: Path) -> bool:
    """Every genuine record directory: COMPETITION_GENUINE*, COMPETITION_TESTNET* and any *GENUINE* name."""
    name = out.name.upper()
    return name.startswith(GENUINE_EVIDENCE_DIRNAME) or name.startswith("COMPETITION_TESTNET") or "GENUINE" in name


def _load(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def _pick(d: dict, fields) -> dict:
    return {k: d[k] for k in fields if k in d}


def _git(*args: str) -> str | None:
    try:
        return subprocess.run(["git", *args], check=True, capture_output=True, text=True,
                              cwd=Path(__file__).resolve().parent).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def build(e2e: Path, verify: Path | None, verify_exit: int | None, rehearsal: bool) -> tuple[dict, list[str]]:
    problems: list[str] = []
    summary = _load(e2e / "summary.json")
    ready = _load(e2e / "readiness.json")
    intent = _load(e2e / "intent.json")
    steps = [json.loads(line) for line in (e2e / "steps.jsonl").read_text("utf-8").splitlines() if line.strip()]

    reg = ready.get("dependencies", {}).get("registry", {})
    trust = ready.get("dependencies", {}).get("chain_trust", {})
    genuine_ready = reg.get("genuine_compellio") is True and reg.get("status") == "UP"
    if not genuine_ready:
        problems.append(f"readiness is not the declared genuine laboratory ({reg.get('status')}, "
                        f"genuine_compellio={reg.get('genuine_compellio')})")
    if reg.get("batch_anchoring") is not False:
        problems.append("batch anchoring was not disabled (fixed-TAR-count authorization requires false)")
    if trust.get("status") != "PINNED" or trust.get("genesis_observed") != "MATCHES_PIN":
        problems.append(f"chain trust not pinned or genesis mismatch ({trust.get('status')}, "
                        f"{trust.get('genesis_observed')})")
    if summary.get("failures") != 0:
        problems.append(f"the run recorded {summary.get('failures')} failed expectation(s)")
    if summary.get("genuine_compellio") is not True:
        problems.append("the run summary does not report genuine Compellio")
    if intent.get("state") != "VERIFIED" or intent.get("upstream_kind") != "GENUINE_LAB" \
            or intent.get("genuine_anchor") is not True:
        problems.append(f"intent is {intent.get('state')}/{intent.get('upstream_kind')}/"
                        f"genuine_anchor={intent.get('genuine_anchor')}")
    bindings = intent.get("bindings") or []
    if not bindings:
        problems.append("the intent has no chain binding")
    ready_chain = (ready.get("dependencies", {}).get("chain_rpc") or {}).get("chain_id")
    for b in bindings:
        if b.get("status") != "VERIFIED" or b.get("upstream_kind") != "GENUINE_LAB":
            problems.append(f"binding {b.get('tx_hash')} is {b.get('status')}/{b.get('upstream_kind')}")
        if ready_chain is not None and b.get("chain_id") != ready_chain:
            problems.append(f"binding {b.get('tx_hash')} is on chain {b.get('chain_id')}, readiness reported "
                            f"chain {ready_chain}")

    profile = None
    if (e2e / "profile_intent.json").exists():
        pi = _load(e2e / "profile_intent.json")
        profile = {**_pick(pi, INTENT_FIELDS),
                   "bindings": [_pick(b, BINDING_FIELDS) for b in pi.get("bindings") or []]}
        if pi.get("state") != "VERIFIED" or pi.get("upstream_kind") != "GENUINE_LAB" \
                or pi.get("genuine_anchor") is not True:
            problems.append(f"profile intent is {pi.get('state')}/{pi.get('upstream_kind')}/"
                            f"genuine_anchor={pi.get('genuine_anchor')}")

    verifier = None
    if verify is not None:
        rep = _load(verify)
        verifier = {**_pick(rep, VERIFY_FIELDS), "reported_exit": verify_exit,
                    "report_sha256": hashlib.sha256(verify.read_bytes()).hexdigest()}
        if rep.get("disposition") != "VERIFIED" or verify_exit != 0:
            problems.append(f"independent verify-commitment returned {rep.get('disposition')} (exit {verify_exit})")
    else:
        problems.append("no independent verify-commitment report supplied")

    # The chain is described as readiness reported it: the laboratory Anvil chain, or the approved public testnet
    # (PUBLIC_TESTNET_DEPTH, veritrace_verify.networks). Never "local Anvil" for a public network.
    testnet = trust.get("confirmation_policy") == "PUBLIC_TESTNET_DEPTH"
    if rehearsal:
        label = "TEST_DOUBLE_REHEARSAL"
        statement = "Rehearsal on the labelled TEST DOUBLE. Not genuine Compellio evidence."
    elif testnet:
        label = "GENUINE_COMPELLIO_REGISTRY_PUBLIC_TESTNET"
        statement = (f"Product workflow against the genuine pinned Compellio Registry and the public testnet "
                     f"{trust.get('network')} (minimum {trust.get('min_confirmations')} confirmations; "
                     f"not finality, not mainnet).")
    else:
        label = "GENUINE_COMPELLIO_REGISTRY_LOCAL_LAB_CHAIN"
        statement = "Product workflow against the genuine pinned Compellio Registry and a local Anvil chain."
    record = {
        "record": "VERITRACE competition genuine product run (D-05)",
        "label": label,
        "statement": statement,
        "product": {"commit": _git("rev-parse", "HEAD"), "product_tree": _git("rev-parse", "HEAD:product"),
                    "version": ready.get("version")},
        "readiness": {"registry": _pick(reg, ("status", "declared_upstream_kind", "genuine_compellio",
                                              "test_double_observed", "batch_anchoring")),
                      "chain_rpc": ready.get("dependencies", {}).get("chain_rpc"),
                      "chain_trust": _pick(trust, ("status", "pins", "confirmation_policy", "min_confirmations",
                                                   "network", "genesis_observed"))},
        "intent": {**_pick(intent, INTENT_FIELDS),
                   "attempts": [_pick(a, ATTEMPT_FIELDS) for a in intent.get("attempts") or []],
                   "bindings": [_pick(b, BINDING_FIELDS) for b in bindings],
                   "assurance": [_pick(a, ("dimension", "status")) for a in intent.get("assurance") or []],
                   "disposition": intent.get("disposition")},
        "tar_profile": profile,
        "independent_verifier": verifier,
        "workflow": {"steps": len(steps), "failures": summary.get("failures"),
                     "results": [{"step": s.get("step"), "result": s.get("result")} for s in steps]},
        "acceptance": {"genuine_label_supported": not problems, "problems": problems},
    }
    return record, problems


def write(out: Path, record: dict) -> None:
    out.mkdir(parents=True, exist_ok=True)
    body = json.dumps(record, indent=2, sort_keys=True, default=str) + "\n"
    if FORBIDDEN.search(body):
        raise SystemExit("refusing to write: the record contains a forbidden secret-like field")
    (out / "RECORD.json").write_text(body, encoding="utf-8")
    i, b = record["intent"], (record["intent"].get("bindings") or [{}])[0]
    v = record.get("independent_verifier") or {}
    readme = "\n".join([
        f"# Competition genuine product run — {record['label']}",
        "",
        record["statement"],
        "",
        "| Item | Value |",
        "|---|---|",
        f"| Product commit / tree | `{record['product']['commit']}` / `{record['product']['product_tree']}` |",
        f"| TAR ID, version | `{i.get('tar_id')}`, v{i.get('registry_version')} |",
        f"| Chain, block, transaction | {b.get('chain_id')}, {b.get('block_number')}, `{b.get('tx_hash')}` |",
        f"| Receipt, confirmation | {b.get('receipt_status')}, {b.get('confirmation_status')} |",
        f"| Product disposition | {i.get('state')} ({i.get('reason')}) |",
        *([f"| TAR profile | `{record['tar_profile'].get('tar_id')}` ({record['tar_profile'].get('state')}) |"]
          if record.get("tar_profile") else []),
        f"| Independent verifier | {v.get('disposition')} (exit {v.get('reported_exit')}) |",
        f"| Workflow | {record['workflow']['steps']} steps, {record['workflow']['failures']} failures |",
        f"| Genuine label supported | {record['acceptance']['genuine_label_supported']} |",
        "",
        "Generated by `product/scripts/genuine_run_record.py` from the run outputs. Check with `sha256sum -c SHA256SUMS`.",
        "",
    ])
    (out / "README.md").write_text(readme, encoding="utf-8")
    sums = [f"{hashlib.sha256((out / n).read_bytes()).hexdigest()}  {n}" for n in ("README.md", "RECORD.json")]
    (out / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--e2e", required=True, type=Path)
    ap.add_argument("--verify", type=Path)
    ap.add_argument("--verify-exit", type=int)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--rehearsal", action="store_true", help="label as TEST_DOUBLE_REHEARSAL (never genuine)")
    a = ap.parse_args(argv)
    if a.rehearsal and _genuine_path(a.out):
        print(f"refusing: a rehearsal cannot be written to a genuine evidence directory ({a.out.name})",
              file=sys.stderr)
        return 64
    if a.verify is not None and a.verify_exit is None:
        print("--verify requires --verify-exit", file=sys.stderr)
        return 64
    record, problems = build(a.e2e, a.verify, a.verify_exit, a.rehearsal)
    if problems and not a.rehearsal:
        print("NOT GENUINE — no record written:", *problems, sep="\n  - ", file=sys.stderr)
        return 1
    write(a.out, record)
    print(f"{record['label']}: record written to {a.out}")
    for p in problems:
        print(f"  note (rehearsal): {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

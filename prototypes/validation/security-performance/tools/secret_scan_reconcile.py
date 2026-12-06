"""Reproducible reconciliation of D03 secret-scan candidates. Values are never printed or stored.

Scopes: (a) the exact publication candidate (paths given on stdin or --candidates FILE);
(b) the broader repository (git ls-files at HEAD; read-only).
Each finding is classified from its source context by the explicit rules below:

  VERIFIED_NON_SECRET_DIGEST    hex value under a key/method context that by protocol carries a public hash,
                                Merkle/state root, transaction/block identifier or content checksum
  KNOWN_PUBLIC_SIGNATURE_PART   ECDSA r/s components of broadcast transactions (public by construction)
  SYNTHETIC_TEST_MARKER         D03 canaries and D03 synthetic fixture templates reviewed in REVIEWED below
  FALSE_POSITIVE                matched text is not a credential (placeholder, rule text, variable reference)
  CONFIRMED_SENSITIVE           none assigned automatically; only by manual review
  UNRESOLVED                    anything else -> listed by (path, line, rule, context key) for individual review
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from veritrace_d03 import catalog  # noqa: E402
from veritrace_d03.secrets_scan import Scanner  # noqa: E402

HEX = re.compile(r"\b0x[0-9a-fA-F]{64}\b")
DIGEST_KEYS = {"hash", "blockhash", "parenthash", "stateroot", "transactionsroot", "receiptsroot", "sha3uncles", "mixhash",
               "requestshash", "parentbeaconblockroot", "withdrawalsroot", "transactionhash", "txhash", "tophash", "topics",
               "transactions", "blobversionedhashes", "checksum", "digest", "sha256", "contenthash", "root", "leaf",
               "manifestdigest", "payloadhash", "evidencehash", "recordhash", "anchorhash", "merkleroot", "codehash", "storagehash"}
SIG_KEYS = {"r", "s"}
DIGEST_METHODS = {"eth_gettransactionbyhash", "eth_gettransactionreceipt", "eth_sendrawtransaction", "eth_getblockbyhash"}
# Methods whose scalar result is a public 32-byte word (block hash / tx hash / storage word / call return of a public read).
PUBLIC_RESULT_METHODS = {"eth_sendrawtransaction", "eth_getstorageat", "eth_call", "web3_sha3"}
DIGEST_SUFFIXES = ("hash", "root", "digest", "sha256", "genesis", "checksum", "commitment")

# Manually reviewed D03 synthetic fixture lines in the publication candidate: (path, rule) -> reason.
REVIEWED = {
    ("prototypes/validation/security-performance/src/veritrace_d03/controls/sc08.py", "CREDENTIAL_ASSIGNMENT"): "SC-08 planted synthetic canary/random values generated per run; templates only",
    ("prototypes/validation/security-performance/src/veritrace_d03/controls/sc08.py", "PRIVATE_KEY_PEM"): "SC-08 fake PEM wrapper around a non-key placeholder body",
    ("prototypes/validation/security-performance/src/veritrace_d03/controls/sc08.py", "UNSAFE_CONFIG_FIELD"): "SC-08 planted unsafe-config fixture line",
    ("prototypes/validation/security-performance/src/veritrace_d03/controls/sc14.py", "CREDENTIAL_ASSIGNMENT"): "SC-14 literal-value / file-reference fixtures for the container assessor",
    ("prototypes/validation/security-performance/src/veritrace_d03/targets/deployconf.py", "CREDENTIAL_ASSIGNMENT"): "SC-14 target: secret file references (/run/secrets), no values",
    ("prototypes/validation/security-performance/src/veritrace_d03/targets/emitter.py", "CREDENTIAL_ASSIGNMENT"): "SC-08 target redaction code (key names only)",
    ("prototypes/validation/security-performance/src/veritrace_d03/targets/tls_client.py", "UNSAFE_CONFIG_FIELD"): "SC-01 faulty-variant flag names (verify disabled variant), no credential",
    ("prototypes/validation/security-performance/src/veritrace_d03/container_static.py", "CREDENTIAL_ASSIGNMENT"): "assessor source text (pattern names)",
    ("prototypes/validation/security-performance/src/veritrace_d03/secrets_scan.py", "CREDENTIAL_ASSIGNMENT"): "scanner rule source text",
    ("prototypes/validation/security-performance/tests/test_static_assessors.py", "CREDENTIAL_ASSIGNMENT"): "unit-test synthetic literal and /run/secrets reference",
    ("prototypes/validation/security-performance/tests/test_scanner.py", "CREDENTIAL_ASSIGNMENT"): "unit-test placeholders (${...}, <redacted>, changeme)",
    ("prototypes/validation/security-performance/tests/test_scanner.py", "UNSAFE_CONFIG_FIELD"): "unit-test allow-list fixture line (TLS verification disabled flag)",
}


# Manually reviewed repository-scope contexts (outside the publication scope; read-only): (path, key) -> (class, reason).
REVIEWED_REPO = {
    ("docs/evidence/P04.01/RESULTS.json", "computed"): ("VERIFIED_NON_SECRET_DIGEST", "tamper case: digest computed over the shown synthetic bytesUtf8, next to its commitment"),
    ("docs/evidence/P04.01/RESULTS.json", "claimed"): ("SYNTHETIC_TEST_MARKER", "incorrect-checksum tamper case: deliberately wrong checksum next to the authentic one"),
    ("docs/evidence/P04.02.02/TAMPER_CONTROLS.json", "claimed"): ("SYNTHETIC_TEST_MARKER", "tamper control: deliberately wrong commitment/fingerprint next to the actual one"),
    ("docs/evidence/P04.02/CTI_TAMPER_CONTROLS.json", "expected"): ("SYNTHETIC_TEST_MARKER", "genesis-reference tamper case: wrong expected genesis hash next to the actual one"),
}


def context_key(text: str, start: int) -> tuple[str, str]:
    pre = text[max(0, start - 400):start]
    keys = re.findall(r'"([A-Za-z0-9_]+)"\s*:\s*[\[{]?\s*(?:"[^"]*"\s*,\s*)*"?$', pre)
    k = keys[-1] if keys else ""
    if not k:
        m = re.findall(r'"([A-Za-z0-9_]+)"\s*:', pre)
        k = m[-1] if m else ""
    ls, le = text.rfind("\n", 0, start) + 1, text.find("\n", start)
    meth = re.findall(r'"method"\s*:\s*"([A-Za-z0-9_]+)"', text[ls:le if le >= 0 else len(text)])
    return k.lower(), (meth[-1].lower() if meth else "")


def classify_hex(path: str, text: str, m: re.Match) -> tuple[str, str]:
    k, meth = context_key(text, m.start())
    if k in SIG_KEYS:
        return "KNOWN_PUBLIC_SIGNATURE_PART", f"key={k}"
    if k in DIGEST_KEYS or k.endswith(DIGEST_SUFFIXES):
        return "VERIFIED_NON_SECRET_DIGEST", f"key={k}"
    if k == "params" and meth in DIGEST_METHODS:
        return "VERIFIED_NON_SECRET_DIGEST", f"params of {meth}"
    if k == "result" and meth in PUBLIC_RESULT_METHODS:
        return "VERIFIED_NON_SECRET_DIGEST", f"public result of {meth}"
    return "UNRESOLVED", f"key={k or '-'} method={meth or '-'}"


def run(files: list[Path], root: Path, known_digests: set | None = None) -> dict:
    """known_digests: values already classified VERIFIED_NON_SECRET_DIGEST by key/method context in pass 1;
    an otherwise unresolved occurrence of the same value is classified by cross-reference."""
    known_digests = known_digests if known_digests is not None else set()
    found_digests: set = set()
    sc = Scanner()
    counts: dict = collections.Counter()
    unresolved: dict = collections.Counter()
    for f in files:
        rel = f.relative_to(root).as_posix()
        try:
            data = f.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:4096] or len(data) > 64 * 1024 * 1024:
            continue
        text = data.decode("utf-8", "replace")
        for m in HEX.finditer(text):
            cls, why = classify_hex(rel, text, m)
            v = m.group(0).lower()
            if cls == "VERIFIED_NON_SECRET_DIGEST":
                found_digests.add(v)
            elif cls == "UNRESOLVED" and v in known_digests:
                cls, why = "VERIFIED_NON_SECRET_DIGEST", "cross-reference: same value under a digest key elsewhere"
            elif cls == "UNRESOLVED" and (rel, why.split()[0].removeprefix("key=")) in REVIEWED_REPO:
                cls, why = REVIEWED_REPO[(rel, why.split()[0].removeprefix("key="))]
            counts[(cls, "HEX_256BIT_LITERAL")] += 1
            if cls == "UNRESOLVED":
                unresolved[(rel, "HEX_256BIT_LITERAL", why)] += 1
        for fd in sc.scan_text(text, rel):
            if fd.rule == "HEX_256BIT_LITERAL":
                continue
            if fd.rule == "SYNTHETIC_CANARY":
                cls = "SYNTHETIC_TEST_MARKER"
            elif (rel, fd.rule) in REVIEWED:
                cls = "SYNTHETIC_TEST_MARKER"
            else:
                cls = "UNRESOLVED"
                unresolved[(rel, fd.rule, f"line {fd.line}")] += 1
            counts[(cls, fd.rule)] += 1
        if re.search(r"(^\.env$|\.p12$|\.pfx$|\.jks$|\.key$|^id_(rsa|ecdsa|ed25519)$)", f.name):
            unresolved[(rel, "SENSITIVE_PATH", "name")] += 1
    by_class = collections.Counter()
    for (c, _), n in counts.items():
        by_class[c] += n
    return {"_digests": found_digests, "files": len(files), "byClass": dict(sorted(by_class.items())),
            "byClassAndRule": {f"{c}|{r}": n for (c, r), n in sorted(counts.items())},
            "unresolved": [{"path": p, "rule": r, "context": w, "count": n} for (p, r, w), n in sorted(unresolved.items())]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidates", required=True, help="file listing candidate paths relative to the repository root")
    ap.add_argument("--out")
    a = ap.parse_args()
    root = catalog.repo_root()
    cand = [root / p for p in Path(a.candidates).read_text().split() if (root / p).is_file()]
    tracked = [root / p for p in subprocess.run(["git", "-C", str(root), "ls-files"], capture_output=True, text=True).stdout.split()]
    tracked = [p for p in tracked if p.is_file()]
    pass1 = run(tracked, root)
    repo = run(tracked, root, pass1["_digests"])
    cand_res = run(cand, root, pass1["_digests"])
    for r in (repo, cand_res):
        r.pop("_digests")
    res = {"rules": __doc__.strip(), "publicationCandidate": cand_res, "repositoryTracked": repo,
           "valuePolicy": "No matched value is printed or stored."}
    txt = json.dumps(res, indent=1)
    if a.out:
        Path(a.out).write_text(txt)
    for s in ("publicationCandidate", "repositoryTracked"):
        r = res[s]
        print(s, r["files"], r["byClass"], "unresolved groups:", len(r["unresolved"]))
    return 0 if not res["publicationCandidate"]["unresolved"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

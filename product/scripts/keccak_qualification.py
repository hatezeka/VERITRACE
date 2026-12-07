#!/usr/bin/env python3
"""MEC04.01 focused Keccak-256 qualification of the product's two Keccak copies.

The gateway (veritrace.registry.keccak) and the verifier (veritrace_verify.keccak) carry the same code, so
agreement between them proves nothing. This script measures them against sources that do not share their
code. Each vector records which sources produced its expected value.

  PUBLISHED   Published Keccak-256 constants: the empty string, "abc" and the pangram are the Keccak
              team / Ethereum known answers; the ERC-20 transfer selector and Transfer topic are
              widely published.
  ANVIL_SHA3  Digests returned by the genuine Anvil node's web3_sha3 RPC (P04.01 laboratory evidence).
  ANVIL_ADDR  Contract addresses that genuine Anvil assigned: keccak256(rlp([sender, nonce]))[12:].
  ANVIL_TX    Hashes of genuine legacy (type 0) transactions: keccak256(rlp(signed tx)). The inputs are
              8.9 KB creation transactions, i.e. long multi-block binary inputs.
  GO_STDLIB   The Go standard library's Keccak-f[1600] sponge (crypto/sha3, rate 136), driven with the
              original Keccak padding (domain byte 0x01 rather than SHA-3's 0x06). Used for the boundary and
              binary vectors. It is optional: the frozen values were produced with the Go toolchain named in
              the vector file and can be regenerated with --regenerate.
  OPENSSL_SHA3  Separate differential: the product's own permutation and absorb loop, run with SHA-3
              padding, against hashlib.sha3_256 (OpenSSL) for lengths 0..300. This distinguishes
              Keccak-256 from SHA3-256 and qualifies the shared permutation independently.

No new cryptographic primitive is implemented here: RLP encoding and sponge padding are formatting steps,
and every permutation comes from the product code under test or from a standard library.

    PYTHONPATH=src python3 scripts/keccak_qualification.py --out REPORT.json [--regenerate]
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
VECTORS = ROOT / "tests" / "engines" / "vectors" / "keccak256_qualification.json"
GENUINE = ["P04.01", "P04.02", "P04.02.01", "P04.02.02"]
RATE = 136

GO_DRIVER = r'''package main

import (
	"bufio"
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

const rate = 136

func keccak256(msg []byte) []byte {
	h := sha3.New256() // SHA3-256 instance: same Keccak-f[1600] permutation and rate as Keccak-256
	h.Write(msg)
	st, err := h.MarshalBinary()
	if err != nil {
		panic(err)
	}
	off := len(st) - 200 - 2
	a := st[off : off+200]
	n := int(st[off+200])
	a[n] ^= 0x01      // original Keccak domain/padding start (SHA-3 would use 0x06)
	a[rate-1] ^= 0x80 // final padding bit
	g := sha3.New256()
	if err := g.UnmarshalBinary(st); err != nil {
		panic(err)
	}
	g.Write(make([]byte, rate-n)) // absorbing zeros leaves the state unchanged; reaching the rate permutes
	out, _ := g.MarshalBinary()
	if out[off+200] != 0 {
		panic("sponge position not reset")
	}
	return append([]byte(nil), out[off:off+32]...)
}

func main() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<26)
	for sc.Scan() {
		data, err := hex.DecodeString(strings.TrimSpace(sc.Text()))
		if err != nil {
			panic(err)
		}
		s := sha3.Sum256(data)
		fmt.Printf("%x %x\n", keccak256(data), s)
	}
}
'''


# ------------------------------------------------------------------ formatting helpers (not cryptography)
def rlp(item) -> bytes:
    if isinstance(item, list):
        body = b"".join(rlp(x) for x in item)
        return _len_prefix(len(body), 0xC0) + body
    if len(item) == 1 and item[0] < 0x80:
        return item
    return _len_prefix(len(item), 0x80) + item


def _len_prefix(n: int, base: int) -> bytes:
    if n < 56:
        return bytes([base + n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(b)]) + b


def _int(h: str) -> bytes:
    v = int(h, 16)
    return b"" if v == 0 else v.to_bytes((v.bit_length() + 7) // 8, "big")


def _hex(h: str | None) -> bytes:
    return b"" if h in (None, "0x") else bytes.fromhex(h[2:])


# ------------------------------------------------------------------ vector sources
def deterministic(n: int) -> bytes:
    return bytes((i * 151 + 7) & 0xFF for i in range(n))


def generated_inputs() -> list[tuple[str, bytes]]:
    out = [(f"boundary-len-{n}", deterministic(n)) for n in
           (0, 1, 31, 32, 33, 55, 56, 64, 134, 135, 136, 137, 200, 271, 272, 273, 407, 408, 409, 1000, 4096)]
    out += [("binary-ff-136", b"\xff" * 136), ("binary-00-137", b"\x00" * 137), ("binary-all-bytes", bytes(range(256))),
            ("binary-pad-like-0x01", b"\x01"), ("binary-pad-like-0x06", b"\x06"), ("binary-pad-like-0x80", b"\x80")]
    return out


PUBLISHED = [
    ("published-empty", b"", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
    ("published-abc", b"abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
    ("published-pangram", b"The quick brown fox jumps over the lazy dog",
     "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15"),
    ("published-erc20-transfer-topic", b"Transfer(address,address,uint256)",
     "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"),
]
PUBLISHED_SELECTORS = [("published-erc20-transfer-selector", "transfer(address,uint256)", "a9059cbb")]
SHA3_DISTINCT = {"": "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"}  # FIPS 202 SHA3-256("")


def genuine_vectors() -> list[dict]:
    """Vectors whose expected values were computed by the genuine Anvil node (independent Rust stack)."""
    out, seen = [], set()
    for d in GENUINE:
        f = REPO / "docs" / "evidence" / d / "RPC_EVIDENCE.jsonl"
        if not f.exists():
            continue
        recs = [json.loads(line) for line in f.read_text(encoding="utf-8").splitlines() if line.strip()]
        receipts = {}
        for r in recs:
            m, res = r["request"]["method"], (r.get("response") or {}).get("result")
            if m == "web3_sha3" and res:
                key = ("sha3", r["request"]["params"][0])
                if key not in seen:
                    seen.add(key)
                    out.append({"id": f"anvil-web3_sha3-{r['label']}", "source": "ANVIL_SHA3", "evidence": d,
                                "input_hex": r["request"]["params"][0][2:], "expected": res[2:]})
            if m == "eth_getTransactionReceipt" and res:
                receipts[res["transactionHash"]] = res
        for r in recs:
            t = (r.get("response") or {}).get("result")
            if r["request"]["method"] != "eth_getTransactionByHash" or not t or t.get("type") != "0x0":
                continue
            if ("tx", t["hash"]) in seen:
                continue
            seen.add(("tx", t["hash"]))
            raw = rlp([_int(t["nonce"]), _int(t["gasPrice"]), _int(t["gas"]), _hex(t["to"]), _int(t["value"]),
                       _hex(t["input"]), _int(t["v"]), _int(t["r"]), _int(t["s"])])
            out.append({"id": f"anvil-tx-{t['hash'][2:14]}", "source": "ANVIL_TX", "evidence": d,
                        "input_hex": raw.hex(), "expected": t["hash"][2:], "input_bytes": len(raw),
                        "input_sha256": hashlib.sha256(raw).hexdigest()})
            rc = receipts.get(t["hash"])
            if t["to"] is None and rc and rc.get("contractAddress"):
                pre = rlp([_hex(t["from"]), _int(t["nonce"])])
                out.append({"id": f"anvil-addr-{rc['contractAddress'][2:12]}", "source": "ANVIL_ADDR",
                            "evidence": d, "input_hex": pre.hex(), "expected_suffix20": rc["contractAddress"][2:].lower()})
    return out


def go_reference(inputs: list[bytes]) -> tuple[list[tuple[str, str]], str] | None:
    go = shutil.which("go")
    if go is None:
        return None
    with tempfile.TemporaryDirectory(prefix="keccak-go-") as d:
        Path(d, "main.go").write_text(GO_DRIVER)
        env = dict(os.environ, GOFLAGS="-mod=mod", GO111MODULE="off", CGO_ENABLED="0")
        exe = Path(d, "kref")
        subprocess.run([go, "build", "-o", str(exe), "main.go"], cwd=d, check=True, env=env, capture_output=True)
        proc = subprocess.run([str(exe)], input="".join(b.hex() + "\n" for b in inputs), capture_output=True,
                              text=True, check=True)
        version = subprocess.run([go, "version"], capture_output=True, text=True).stdout.strip()
    return [tuple(line.split()) for line in proc.stdout.splitlines()], version


# ------------------------------------------------------------------ product implementations under test
def product_impls() -> dict:
    sys.path.insert(0, str(ROOT / "src"))
    return {name: importlib.import_module(name) for name in ("veritrace.registry.keccak", "veritrace_verify.keccak")}


def sha3_with_product_permutation(mod, data: bytes) -> bytes:
    """The product's own permutation (_f) and absorb layout, padded for SHA3-256 (0x06) instead of Keccak."""
    msg = bytearray(data) + b"\x06"
    msg += b"\x00" * ((-len(msg)) % RATE)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), RATE):
        block = msg[off:off + RATE]
        for i in range(RATE // 8):
            a[i % 5][i // 5] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        a = mod._f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def resolve(frozen: dict) -> dict:
    """Attach the transaction inputs that the frozen file references instead of storing."""
    rebuilt = {g["id"]: g for g in genuine_vectors() if g["source"] == "ANVIL_TX"}
    for v in frozen["vectors"]:
        if "input_hex" not in v:
            g = rebuilt.get(v["id"])
            if g is None or g["input_sha256"] != v["input_sha256"]:
                raise SystemExit(f"cannot rebuild {v['id']} from the preserved evidence")
            v["input_hex"] = g["input_hex"]
    return frozen


def qualify(frozen: dict) -> dict:
    impls = product_impls()
    srcs = {n: Path(m.__file__).read_text() for n, m in impls.items()}
    strip = [s.split("\n", 1)[1] if s.startswith("# Provenance") else s for s in srcs.values()]
    results = {"implementations": list(impls), "copies_identical_below_provenance_line": strip[0] == strip[1],
               "vectors": [], "openssl_sha3_differential": {}, "keccak_vs_sha3": {}}
    for v in frozen["vectors"]:
        data = bytes.fromhex(v["input_hex"])
        row = {"id": v["id"], "sources": v["sources"], "bytes": len(data)}
        for name, mod in impls.items():
            got = mod.keccak256(data).hex()
            row[name] = got == v["expected"] if "expected" in v else got[24:] == v["expected_suffix20"]
        results["vectors"].append(row)
    for name, sig, sel in PUBLISHED_SELECTORS:
        results["vectors"].append({"id": name, "sources": ["PUBLISHED"], **{n: m.selector(sig) == sel
                                                                            for n, m in impls.items()}})
    mism = {}
    for name, mod in impls.items():
        mism[name] = [n for n in range(0, 301) if sha3_with_product_permutation(mod, deterministic(n)) !=
                      hashlib.sha3_256(deterministic(n)).digest()]
    results["openssl_sha3_differential"] = {"lengths": "0..300", "openssl": __import__("ssl").OPENSSL_VERSION,
                                            "mismatched_lengths": mism}
    for name, mod in impls.items():
        results["keccak_vs_sha3"][name] = {
            "keccak_empty_differs_from_sha3_empty": mod.keccak256(b"").hex() != SHA3_DISTINCT[""],
            "hashlib_sha3_empty_matches_fips202": hashlib.sha3_256(b"").hexdigest() == SHA3_DISTINCT[""]}
    ok = all(all(r[n] for n in impls) for r in results["vectors"]) and not any(mism.values()) and \
        all(all(x.values()) for x in results["keccak_vs_sha3"].values())
    results["summary"] = {"vectors": len(results["vectors"]), "by_source": _by_source(results["vectors"]),
                          "all_passed": ok}
    return results


def _by_source(rows):
    c: dict = {}
    for r in rows:
        for s in r["sources"]:
            c[s] = c.get(s, 0) + 1
    return c


def build_frozen() -> dict:
    """Assemble the frozen vector file; needs the Go toolchain for the GO_STDLIB vectors."""
    gen = generated_inputs()
    pub = [(i, b) for i, b, _ in PUBLISHED]
    go = go_reference([b for _, b in gen] + [b for _, b in pub])
    if go is None:
        raise SystemExit("--regenerate needs the Go toolchain (GO_STDLIB source)")
    rows, version = go
    vectors = []
    for (vid, data), (k, s) in zip(gen, rows[:len(gen)]):
        if s != hashlib.sha3_256(data).hexdigest():
            raise SystemExit(f"Go SHA3-256 disagrees with OpenSSL for {vid}")
        vectors.append({"id": f"go-{vid}", "sources": ["GO_STDLIB"], "input_hex": data.hex(), "expected": k})
    for (vid, data, expected), (k, _s) in zip(PUBLISHED, rows[len(gen):]):
        if k != expected:
            raise SystemExit(f"Go reference disagrees with the published value for {vid}")
        vectors.append({"id": vid, "sources": ["PUBLISHED", "GO_STDLIB"], "input_hex": data.hex(), "expected": k})
    for g in genuine_vectors():
        g = dict(g)
        g["sources"] = [g.pop("source")]
        if g["sources"] == ["ANVIL_TX"]:
            g.pop("input_hex")  # the signed transaction embeds upstream (GPL-3.0) creation bytecode: not duplicated;
            # it is rebuilt from the preserved RPC evidence and checked against input_sha256
        vectors.append(g)
    abi = [v for v in vectors if v["id"] == "anvil-web3_sha3-pinned-abi-Updated(uint256,string)"]
    return {"schema": "veritrace.keccak256-qualification-vectors/1", "go_version": version,
            "note": "Expected values come from sources independent of the product Keccak code; see the script.",
            "event_topic_check": bool(abi), "vectors": vectors}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path)
    ap.add_argument("--regenerate", action="store_true", help="rebuild the frozen vectors (requires Go)")
    a = ap.parse_args()
    if a.regenerate:
        VECTORS.write_text(json.dumps(build_frozen(), indent=1) + "\n")
    frozen = resolve(json.loads(VECTORS.read_text()))
    res = qualify(frozen)
    live_go = go_reference([bytes.fromhex(v["input_hex"]) for v in frozen["vectors"] if "GO_STDLIB" in v["sources"]])
    if live_go is not None:
        exp = [v["expected"] for v in frozen["vectors"] if "GO_STDLIB" in v["sources"]]
        res["go_live_recheck"] = {"go": live_go[1], "matches_frozen": [k for k, _ in live_go[0]] == exp}
    else:
        res["go_live_recheck"] = {"go": None, "matches_frozen": None}
    text = json.dumps(res, indent=1)
    if a.out:
        a.out.write_text(text + "\n")
    print(json.dumps(res["summary"]), json.dumps(res["go_live_recheck"]),
          json.dumps(res["openssl_sha3_differential"]["mismatched_lengths"]))
    return 0 if res["summary"]["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())

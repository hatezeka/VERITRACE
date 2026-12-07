"""MEC04.01: independent qualification of the product's Keccak-256 copies (gateway and verifier).

Expected values come from sources that share no code with the product implementation (see
scripts/keccak_qualification.py): published constants, digests and identifiers computed by the genuine Anvil
node (preserved P04 evidence), and the Go standard library's Keccak-f[1600] sponge. OpenSSL SHA3-256 qualifies
the shared permutation separately. Agreement between the two product copies is not counted as evidence.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
REPO = ROOT.parent
_spec = importlib.util.spec_from_file_location("keccak_qualification", ROOT / "scripts" / "keccak_qualification.py")
KQ = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(KQ)

from veritrace.registry import keccak as gateway_keccak  # noqa: E402
from veritrace_verify import keccak as verifier_keccak  # noqa: E402

IMPLS = {"gateway": gateway_keccak, "verifier": verifier_keccak}
UPDATED_TOPIC_FROM_ANVIL = "0x869eaec8fce459b49878f56773b8620ee220e51e2b9ca34d203a6cb3c73e125f"  # P04.01 web3_sha3


@pytest.fixture(scope="module")
def frozen():
    return KQ.resolve(json.loads(KQ.VECTORS.read_text()))


@pytest.mark.parametrize("impl", list(IMPLS))
def test_keccak256_matches_independent_known_answers(frozen, impl):
    mod = IMPLS[impl]
    sources = {}
    for v in frozen["vectors"]:
        got = mod.keccak256(bytes.fromhex(v["input_hex"])).hex()
        ok = got == v["expected"] if "expected" in v else got[24:] == v["expected_suffix20"]
        assert ok, (impl, v["id"])
        for s in v["sources"]:
            sources[s] = sources.get(s, 0) + 1
    # every independent source class is represented
    assert {"PUBLISHED", "ANVIL_SHA3", "ANVIL_TX", "ANVIL_ADDR", "GO_STDLIB"} <= set(sources)
    assert sources["ANVIL_TX"] >= 20 and sources["GO_STDLIB"] >= 25


def test_vector_set_covers_required_classes(frozen):
    ids = {v["id"] for v in frozen["vectors"]}
    assert {"published-empty", "published-abc", "published-pangram"} <= ids
    lengths = {len(bytes.fromhex(v["input_hex"])) for v in frozen["vectors"] if "GO_STDLIB" in v["sources"]}
    assert {0, 135, 136, 137, 271, 272, 273} <= lengths          # rate boundaries (rate = 136 bytes)
    assert max(len(v["input_hex"]) // 2 for v in frozen["vectors"]) > 8000  # long multi-block binary input
    assert "anvil-web3_sha3-pinned-abi-Updated(uint256,string)" in ids     # event-signature calculation


@pytest.mark.parametrize("impl", list(IMPLS))
def test_shared_permutation_matches_openssl_sha3_256(impl):
    """The permutation and absorb loop, run with SHA-3 padding, equal OpenSSL SHA3-256 for lengths 0..300."""
    mod = IMPLS[impl]
    for n in range(301):
        data = KQ.deterministic(n)
        assert KQ.sha3_with_product_permutation(mod, data) == hashlib.sha3_256(data).digest(), n


@pytest.mark.parametrize("impl", list(IMPLS))
def test_keccak256_is_not_sha3_256(impl):
    mod = IMPLS[impl]
    assert hashlib.sha3_256(b"").hexdigest() == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    assert mod.keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    for n in (0, 1, 136, 300):
        assert mod.keccak256(KQ.deterministic(n)) != hashlib.sha3_256(KQ.deterministic(n)).digest()


def test_product_abi_constants_equal_genuine_anvil_digests(frozen):
    """Event topic and selectors used by gateway, verifier and double equal the genuine node's web3_sha3."""
    from veritrace.registry import binding, transport
    from veritrace_verify import chainbind
    anvil = {v["id"].removeprefix("anvil-web3_sha3-pinned-abi-"): v["expected"] for v in frozen["vectors"]
             if v["id"].startswith("anvil-web3_sha3-")}
    assert binding.UPDATED_TOPIC == chainbind.UPDATED == "0x" + anvil["Updated(uint256,string)"]
    assert chainbind.CHECKSUM_SEL == anvil["getChecksum(uint256)"][:8]
    assert chainbind.OWNER_SEL == transport.SEL_OWNER.removeprefix("0x") == anvil["owner()"][:8]


def test_genuine_creation_inputs_match_the_pinned_creation_digest():
    """22 preserved genuine creation transactions carry the pinned creation code and the constructor checksum."""
    n, digest = 8690, "e3da2f68b7e874d4d86914c579d5f07d2d2d11f3177c95ee80be1eacba736a08"
    seen, checked = set(), 0
    for d in KQ.GENUINE:
        f = REPO / "docs" / "evidence" / d / "RPC_EVIDENCE.jsonl"
        if not f.exists():
            continue
        recs = [json.loads(line) for line in f.read_text(encoding="utf-8").splitlines() if line.strip()]
        logs = {}
        for r in recs:
            res = (r.get("response") or {}).get("result")
            if r["request"]["method"] == "eth_getTransactionReceipt" and res:
                for lg in res.get("logs", []):
                    if lg["topics"][0] == UPDATED_TOPIC_FROM_ANVIL and int(lg["topics"][1], 16) == 0:
                        logs[res["transactionHash"]] = KQ._hex(lg["data"])
        for r in recs:
            t = (r.get("response") or {}).get("result")
            if r["request"]["method"] != "eth_getTransactionByHash" or not t or t["to"] is not None:
                continue
            if t["hash"] in seen:
                continue
            seen.add(t["hash"])
            inp = bytes.fromhex(t["input"][2:])
            assert hashlib.sha256(inp[:n]).hexdigest() == digest, t["hash"]
            ctor = "0x" + inp[n + 32:n + 64].hex()
            if t["hash"] in logs:  # the creation event carries the same checksum string
                data = logs[t["hash"]]
                strlen = int.from_bytes(data[32:64], "big")
                assert data[64:64 + strlen].decode() == ctor, t["hash"]
            checked += 1
    assert checked >= 20


@pytest.mark.skipif(shutil.which("go") is None, reason="Go toolchain not available (frozen GO_STDLIB values used)")
def test_go_stdlib_reference_reproduces_frozen_values(frozen):
    vs = [v for v in frozen["vectors"] if "GO_STDLIB" in v["sources"]]
    rows, _version = KQ.go_reference([bytes.fromhex(v["input_hex"]) for v in vs])
    assert [k for k, _ in rows] == [v["expected"] for v in vs]
    assert [s for _, s in rows] == [hashlib.sha3_256(bytes.fromhex(v["input_hex"])).hexdigest() for v in vs]

"""Adopt the exact F04.02 lock pins after a successful clean Linux product regression."""

from hashlib import sha256
import json

from run_fixture import CHECKOUT, EVIDENCE, check_floor, resources


def main():
    check_floor(resources())
    proof_path = EVIDENCE / "LOCKED_PRODUCT_REGRESSION_RETRY.json"
    proof = json.loads(proof_path.read_text(encoding="utf-8"))
    assert proof["status"] == "PASS"
    assert any("cryptography 51.0.1 | wheel OpenSSL 4.1.1" in row for row in proof["versions"])
    initial = CHECKOUT / ".cache/deployment-reference"
    records = {}
    for source_suffix, product_name in (("runtime", "requirements.lock"), ("test", "requirements-test.lock")):
        source = f"security/f04_02/locks/product-{source_suffix}.candidate.lock"
        pinned = (initial / source).read_bytes()
        before_digest = sha256(pinned).hexdigest()
        assert proof["publicationTestInputDigests"]["support/" + source] == before_digest
        comment = ("# Qualified for CPython 3.12 on Linux x86-64 using an offline hash-checked install.\n"
                   f"# F04.02 ba1e9868 source SHA-256 {before_digest}.\n").encode()
        dest = CHECKOUT / "product" / product_name
        dest.write_bytes(comment + pinned[pinned.index(b"\n") + 1:])
        records[product_name] = {"source": source, "sourceSha256": before_digest,
                                 "productSha256": sha256(dest.read_bytes()).hexdigest()}
    (EVIDENCE / "PRODUCT_RUNTIME_LOCK_ADOPTION.json").write_text(
        json.dumps({"records": records, "proofSha256": sha256(proof_path.read_bytes()).hexdigest(),
                    "versions": proof["versions"]}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(records))


if __name__ == "__main__":
    main()

"""Stage the published SOC reference tests and retained, verifiable offline inputs."""

from hashlib import sha1, sha256
import json

from run_fixture import CHECKOUT, EVIDENCE, git


def main():
    commit = "0d890b0a173389d31169e8b8bbaf41de4b9b2c71"
    stage = CHECKOUT / ".cache/soc-reference-qualification"
    evidence = EVIDENCE / "SOC_REFERENCE_TEST_INTAKE.json"
    if stage.exists() or evidence.exists():
        raise SystemExit("The SOC reference inputs were staged already.")
    prefix = "product/tests/soc/"
    names = [prefix + name for name in ("conftest.py", "soc_fixtures.py", "test_p26_missing_evidence.py",
                                        "test_p28_bcbcti.py", "test_p27_cti.py")]
    records = {}
    for name in names:
        ref = f"{commit}:{name}"
        data = git("cat-file", "blob", ref)
        oid = git("rev-parse", ref).decode().strip()
        assert sha1(f"blob {len(data)}\0".encode() + data).hexdigest() == oid
        file = stage / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        records[name] = sha256(data).hexdigest()
    for name in ("HTTP_EVIDENCE.jsonl", "TAXII_READ_CONTRACT.json"):
        rel = f"docs/evidence/P04.02.02/{name}"
        data = (CHECKOUT / rel).read_bytes()
        file = stage / rel
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        records[rel] = sha256(data).hexdigest()
    evidence.write_text(json.dumps({"sourceCommit": commit, "files": records}, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
    print(json.dumps({"sourceCommit": commit, "files": len(records)}))


if __name__ == "__main__":
    main()

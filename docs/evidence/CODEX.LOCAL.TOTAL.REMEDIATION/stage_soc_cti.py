"""Adopt the published SOC domain modules and number their approved schema draft."""

from hashlib import sha1, sha256
import json

from run_fixture import CHECKOUT, EVIDENCE, check_floor, git, resources


def main():
    commit = "0d890b0a173389d31169e8b8bbaf41de4b9b2c71"
    output = EVIDENCE / "SOC_CTI_SOURCE_INTAKE.json"
    if output.exists():
        raise SystemExit("The SOC/CTI source intake already exists.")
    check_floor(resources(), 48 << 20)
    shared = "product/src/veritrace_c02/common.py"
    assert (CHECKOUT / shared).read_bytes() == git("cat-file", "blob", f"{commit}:{shared}")
    sql = "docs/cloud/soc-cti/SOC_CTI_SCHEMA_REQUIREMENTS.sql"
    target_sql = "product/src/veritrace/migrations/0009_soc_cti.sql"
    names = git("ls-tree", "-r", "--name-only", commit, "--", "product/src/veritrace_soc",
                "product/src/veritrace_b02", "product/src/veritrace_c02/gaps.py", sql).decode().splitlines()
    records = {}
    for name in names:
        spec = f"{commit}:{name}"
        blob = git("rev-parse", spec).decode().strip()
        data = git("cat-file", "blob", spec)
        assert sha1(f"blob {len(data)}\0".encode() + data).hexdigest() == blob, name
        digest = sha256(data).hexdigest()
        destination = target_sql if name == sql else name
        path = CHECKOUT / destination
        if path.exists():
            raise RuntimeError(f"Existing product file must be reconciled before import: {destination}")
        path.parent.mkdir(parents=True, exist_ok=True)
        if name == sql:
            data = f"-- VERITRACE migration 0009. SOC-CTI.01 schema source SHA-256 {digest}.\n".encode() + data
        path.write_bytes(data)
        records[destination] = {"source": name, "gitBlob": blob, "sourceSha256": digest,
                                "productSha256": sha256(data).hexdigest()}
    output.write_text(json.dumps({"commit": commit, "records": records}, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8")
    print(json.dumps({"commit": commit, "sourceFiles": len(records), "migration": target_sql}))


if __name__ == "__main__":
    main()

"""Adopt F04.01 for the existing owner, app, and definer and a separate worker role."""

from hashlib import sha1, sha256
import json

from run_fixture import CHECKOUT, EVIDENCE, check_floor, git, resources


def main():
    commit = "df2387894a964e7b5ed127e80a0d4174e91efb9a"
    schema = "docs/security/F04.01/F04.01_SCHEMA_REQUIREMENTS.sql"
    tree = "security/f04_01/src/vt_admission"
    output = EVIDENCE / "F04_01_SOURCE_INTAKE.json"
    if output.exists():
        raise SystemExit("The resource admission intake already exists.")
    check_floor(resources(), 32 << 20)
    roles = {"SCHEMA": "vt_adm", "OWNER": "veritrace_owner", "DEFINER": "veritrace_definer",
             "APP": "veritrace_app", "WORKER": "veritrace_admission_worker", "ADMIN": "veritrace_owner"}
    names = git("ls-tree", "-r", "--name-only", commit, "--", tree, schema).decode().splitlines()
    records = {}
    for name in names:
        ref = f"{commit}:{name}"
        data = git("cat-file", "blob", ref)
        oid = git("rev-parse", ref).decode().strip()
        assert sha1(f"blob {len(data)}\0".encode() + data).hexdigest() == oid
        digest = sha256(data).hexdigest()
        if name == schema:
            destination = "product/src/veritrace/migrations/0010_shared_resource_admission.sql"
            for key, value in roles.items():
                data = data.replace(("{{" + key + "}}").encode(), value.encode())
            assert b"{{" not in data and b"}}" not in data
            data = f"-- VERITRACE migration 0010. F04.01 source SHA-256 {digest}.\n".encode() + data
        else:
            destination = "product/src/" + name.removeprefix("security/f04_01/src/")
        file = CHECKOUT / destination
        if file.exists():
            raise RuntimeError(f"Existing product file needs reconciliation: {destination}")
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        records[destination] = {"source": name, "gitBlob": oid, "sourceSha256": digest,
                                "productSha256": sha256(data).hexdigest()}
    output.write_text(json.dumps({"commit": commit, "records": records, "roleBindings": roles,
                                 "defaultQuotaPolicy": "NO_DEFAULT_QUOTAS"}, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8")
    print(json.dumps({"commit": commit, "adoptedFiles": len(records)}))


if __name__ == "__main__":
    main()

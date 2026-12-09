"""Verify the MEC06 publication and adopt its component and forward SQL migration."""

import hashlib
import json
from pathlib import Path, PurePosixPath

from run_fixture import CHECKOUT, EVIDENCE, check_floor, git, resources


COMMIT = "e1e42e1402adfdff805c34c833885d06f4cfa235"
COMPONENT = "components/mec06"
COMPONENT_TREE = "73a681285200ac238a065f53625b5b5058bd0af5"
MIGRATION = "product/src/veritrace/migrations/0008_collectors_vault.sql"


def main():
    resources_before = resources()
    check_floor(resources_before, 48 << 20)
    assert git("rev-parse", f"{COMMIT}:{COMPONENT}").decode().strip() == COMPONENT_TREE
    tree = git("ls-tree", "-r", "-z", COMMIT, "--", COMPONENT).decode().split("\0")
    source, targets = {}, {}
    previous = CHECKOUT / ".cache/mec06-publication"
    output = EVIDENCE / "MEC06_SOURCE_INTAKE.json"
    if previous.exists() or output.exists() or (CHECKOUT / "product/src/vt_mec06").exists():
        raise SystemExit("Preserve the existing MEC06 staging for inspection.")
    for row in filter(None, tree):
        item, _, name = row.partition("\t")
        mode, kind, object_id = item.split()
        assert kind == "blob" and mode in ("100644", "100755"), name
        relative = PurePosixPath(name).relative_to(COMPONENT)
        assert all(part not in (".", "..") for part in relative.parts)
        data = git("cat-file", "blob", object_id)
        assert hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest() == object_id
        source[name] = {"gitBlob": object_id, "sha256": hashlib.sha256(data).hexdigest()}
        full = previous / name
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(data)
        if relative.parts[:2] == ("src", "vt_mec06"):
            target_name = "product/" + relative.as_posix()
            target = CHECKOUT / target_name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            targets[target_name] = source[name]
    sql = f"{COMPONENT}/sql/MEC06_C01_collectors_vault.sql"
    body = (previous / sql).read_bytes()
    digest = source[sql]["sha256"]
    header = ("-- VERITRACE migration 0008. MEC06 collector, asset and vault records.\n"
              f"-- Published SQL SHA-256 {digest}.\n").encode()
    (CHECKOUT / MIGRATION).write_bytes(header + body)
    targets[MIGRATION] = {"source": sql, "sourceSha256": digest,
                          "sha256": hashlib.sha256(header + body).hexdigest()}
    after = resources()
    check_floor(after)
    report = {"commit": COMMIT, "componentTree": COMPONENT_TREE, "canonicalComponentPath": COMPONENT,
              "source": source, "importedProductFiles": targets, "migration": MIGRATION,
              "resources": {"before": resources_before, "after": after}}
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"commit": COMMIT, "sourceFiles": len(source), "productFiles": len(targets),
                      "migration": MIGRATION}))


if __name__ == "__main__":
    main()

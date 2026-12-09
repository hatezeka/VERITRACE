"""Adopt F02.01 source and verify common B02 and F04 identities."""

from hashlib import sha1, sha256
import json

from run_fixture import CHECKOUT, EVIDENCE, check_floor, git, resources


def main():
    commit = "6254925d523ac42b9eed83afe9e76d49f0edd7d6"
    output = EVIDENCE / "F02_01_SOURCE_INTAKE.json"
    if output.exists():
        raise SystemExit("The F02.01 source intake is already recorded.")
    check_floor(resources(), 48 << 20)
    paths = ("veritrace_ai", "veritrace_b01", "veritrace_b02", "veritrace_b03", "vt_f04")
    names = git("ls-tree", "-r", "--name-only", commit, "--",
                *[f"product/src/{directory}" for directory in paths]).decode().splitlines()
    records = {}
    for name in names:
        ref = f"{commit}:{name}"
        data = git("cat-file", "blob", ref)
        oid = git("rev-parse", ref).decode().strip()
        assert sha1(f"blob {len(data)}\0".encode() + data).hexdigest() == oid, name
        file = CHECKOUT / name
        shared = file.exists()
        if shared:
            assert file.read_bytes() == data, name
        else:
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
        records[name] = {"gitBlob": oid, "sha256": sha256(data).hexdigest(), "alreadyShared": shared}
    assert records["product/src/vt_f04/ai_guard.py"]["sha256"] == (
        "e4df33a9b47616db69f492ee4acdac3465109b7d3368ec4bd8ddd28fad531bc1"
    )
    output.write_text(json.dumps({"commit": commit, "records": records, "jobRoutesActivated": False,
                                 "genuineModelsActivated": False}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"commit": commit, "adoptedAndMatchedFiles": len(records)}))


if __name__ == "__main__":
    main()

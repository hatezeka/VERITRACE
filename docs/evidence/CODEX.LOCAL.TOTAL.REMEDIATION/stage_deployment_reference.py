"""Keep the F04.02 qualification sources and lock isolated from the active product."""

import argparse
from hashlib import sha1, sha256
import json
from pathlib import PurePosixPath

from run_fixture import CHECKOUT, EVIDENCE, check_floor, git, resources


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--launcher", action="store_true")
    args = parser.parse_args()
    commit = "ba1e9868873c39bb41e331b5d38398b748926dfc"
    folder = CHECKOUT / ".cache/deployment-reference"
    output = EVIDENCE / "F04_02_SOURCE_INTAKE.json"
    if args.launcher:
        name = "security/f04_02/src/vt_deploy/launcher.py"
        data = git("cat-file", "blob", f"{commit}:{name}")
        path = folder.joinpath(*PurePosixPath(name).parts)
        if path.exists():
            assert path.read_bytes() == data
        else:
            path.write_bytes(data)
        print(json.dumps({"commit": commit, "launcherSha256": sha256(data).hexdigest()}))
        return
    if folder.exists() or output.exists():
        raise SystemExit("The deployment intake already exists.")
    check_floor(resources(), 128 << 20)
    names = (
        "security/f04_02/src/vt_deploy/__init__.py",
        "security/f04_02/src/vt_deploy/keyprovider.py",
        "security/f04_02/tests/conftest.py",
        "security/f04_02/tests/test_keyprovider.py",
        "security/f04_02/locks/product-runtime.candidate.lock",
        "security/f04_02/locks/product-test.candidate.lock",
    )
    sources = {}
    for name in names:
        ref = f"{commit}:{name}"
        data = git("cat-file", "blob", ref)
        object_id = git("rev-parse", ref).decode().strip()
        assert sha1(f"blob {len(data)}\0".encode() + data).hexdigest() == object_id
        filename = folder.joinpath(*PurePosixPath(name).parts)
        filename.parent.mkdir(parents=True, exist_ok=True)
        filename.write_bytes(data)
        sources[name] = {"gitBlob": object_id, "sha256": sha256(data).hexdigest()}
    output.write_text(json.dumps({"commit": commit, "sources": sources}, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8")
    print(json.dumps({"commit": commit, "sourceFiles": len(sources)}))


if __name__ == "__main__":
    main()

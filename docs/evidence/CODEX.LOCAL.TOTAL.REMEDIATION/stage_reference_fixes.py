"""Apply the F01 re-vendoring instructions for the product's Merkle and signature engines."""

from hashlib import sha1, sha256
import json

from run_fixture import CHECKOUT, EVIDENCE, check_floor, git, resources


def main():
    commit = "619639d2c917ad60a0a00ad931cb6da6cef1c8df"
    origin = "prototypes/mathematical-engines/src/veritrace_math"
    output = EVIDENCE / "F01_ENGINE_SOURCE_INTAKE.json"
    if output.exists():
        raise SystemExit("Preserve the existing F01 intake observation.")
    check_floor(resources())
    records = {}
    for module in ("merkle.py", "signature.py"):
        ref = f"{commit}:{origin}/{module}"
        data = git("cat-file", "blob", ref)
        blob = git("rev-parse", ref).decode().strip()
        assert sha1(f"blob {len(data)}\0".encode() + data).hexdigest() == blob
        path = f"product/src/veritrace_math/{module}"
        dest = CHECKOUT / path
        old = dest.read_bytes()
        assert git("cat-file", "blob", f"HEAD:{path}") == old, path
        dest.write_bytes(data)
        records[path] = {"sourcePath": f"{origin}/{module}", "sourceCommit": commit, "gitBlob": blob,
                         "beforeSha256": sha256(old).hexdigest(), "integratedSha256": sha256(data).hexdigest()}
    output.write_text(json.dumps({"records": records, "openDecisions": ["OD-JCS-1", "OD-ED-1", "OD-I-8"]},
                                 indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(records))


if __name__ == "__main__":
    main()

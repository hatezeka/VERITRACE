"""Stage the published F03.01 frontend and a private copy of its qualified Windows dependencies."""

from hashlib import sha1, sha256
import json
from pathlib import Path
import shutil

from run_fixture import CHECKOUT, EVIDENCE, check_floor, resources


def main():
    root = CHECKOUT.parents[1]
    previous = root / "docs/evidence/CODEX.LOCAL.PHASE.VALIDATION.01"
    qualification = json.loads((previous / "INCOMING_CHECK_SOURCE_FILES.json").read_text(encoding="utf-8"))
    source = root / ".cache/veritrace-phase-validation01/f0301-repository"
    old_dependencies = root / ".cache/veritrace-phase-validation01/f03-repository/product/frontend/node_modules"
    output = EVIDENCE / "F03_01_FRONTEND_SOURCE_INTAKE.json"
    target = CHECKOUT / "product/frontend"
    if target.exists() or output.exists():
        raise SystemExit("Frontend staging already started. Preserve it for inspection.")
    publication = qualification["F03.01"]
    imported = {name: info for name, info in publication["files"].items() if name.startswith("product/frontend/")}
    for name, info in imported.items():
        data = (source / name).read_bytes()
        assert sha256(data).hexdigest() == info["sha256"], name
        assert sha1(f"blob {len(data)}\0".encode() + data).hexdigest() == info["gitBlob"], name
    old_lock = old_dependencies.parent / "package-lock.json"
    assert sha256(old_lock.read_bytes()).hexdigest() == imported["product/frontend/package-lock.json"]["sha256"]
    dependency_bytes = sum(path.stat().st_size for path in old_dependencies.rglob("*") if path.is_file())
    before = resources()
    check_floor(before, 2 * dependency_bytes + (256 << 20))
    for name in imported:
        path = CHECKOUT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, path)
    shutil.copytree(old_dependencies, target / "node_modules", ignore=shutil.ignore_patterns(".vite", ".vite-temp"))
    for name, info in imported.items():
        assert sha256((CHECKOUT / name).read_bytes()).hexdigest() == info["sha256"], name
    after = resources()
    check_floor(after)
    stage = {
        "schema": "veritrace.total-remediation.frontend-source/v1",
        "commit": publication["commit"],
        "frontendTree": publication["frontendTree"],
        "frontendFiles": imported,
        "resources": {"before": before, "after": after},
        "dependencyCopySource": "previously qualified Windows installation using the identical published lock",
        "dependencyCopyPeakEstimateBytes": 2 * dependency_bytes + (256 << 20),
        "status": "PUBLISHED_FRONTEND_BYTES_MATCH",
    }
    output.write_text(json.dumps(stage, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"commit": stage["commit"], "frontendTree": stage["frontendTree"],
                      "bytesMatched": len(imported), "resources": stage["resources"]}))


if __name__ == "__main__":
    main()

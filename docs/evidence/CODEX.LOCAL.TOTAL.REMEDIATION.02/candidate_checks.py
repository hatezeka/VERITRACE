"""Qualify the exact staged or committed tree against the retained observations."""

import argparse
from collections import Counter
from hashlib import sha256
import io
import json
from pathlib import PurePosixPath
import re
import subprocess

from frontend_qa import HERE, PRIOR, ROOT, check_floor, git, resources


BASE = "fa040d5ebe278a94089d17f595445e420e762c93"
EXPECTED_TREE = "850edf412e52a0a38f47f38a1a350ab4bb01fc48"
BRANCH = "integration/veritrace-total-remediation"
F02 = "6254925d523ac42b9eed83afe9e76d49f0edd7d6"
NOTICE = "docs/cloud/package-f/f02/THIRD_PARTY_NOTICES.md"
SENSITIVE = re.compile(rb"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|github_pat_[A-Za-z0-9_]{20,}|"
                       rb"gh[pousr]_[A-Za-z0-9]{30,}|AKIA[A-Z0-9]{16}|"
                       rb"postgres(?:ql)?://[\w.-]+:[^\s@]{8,}@|(?i:Bearer\s+vts_[A-Za-z0-9_-]{20,})")


def read(name, directory=HERE):
    return json.loads((directory / name).read_text(encoding="utf-8"))


def paths(*args):
    return set(git(*args).decode().split("\0")) - {""}


def digest(data):
    return sha256(data).hexdigest()


def blobs(index, names):
    names = sorted(names)
    assert all("\n" not in name for name in names)
    request = "".join(index + name + "\n" for name in names).encode()
    result = subprocess.run(
        ["git", "-c", f"safe.directory={ROOT.as_posix()}", "-C", str(ROOT), "cat-file", "--batch"],
        input=request, capture_output=True, check=True,
    )
    stream = io.BytesIO(result.stdout)
    found = {}
    for name in names:
        _oid, kind, length = stream.readline().split()
        assert kind == b"blob", name
        found[name] = stream.read(int(length))
        assert stream.read(1) == b"\n", name
    assert not stream.read()
    return found


def verify_seal(directory):
    raw = (directory / "SHA256SUMS").read_bytes()
    for line in raw.decode("utf-8").splitlines():
        expected, name = line.split(maxsplit=1)
        candidate = directory / name
        if not candidate.resolve().is_relative_to(directory.resolve()):
            raise ValueError("Evidence seal refers outside its directory")
        assert digest(candidate.read_bytes()) == expected, name
    return {"entries": len(raw.splitlines()), "sha256": digest(raw)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--committed", action="store_true")
    parser.add_argument("--backend", default="PG_FINAL_OBSERVATION.json")
    args = parser.parse_args()
    destination = HERE / ("CANDIDATE_COMMITTED_QUALIFICATION.json" if args.committed else
                          "CANDIDATE_PRECOMMIT_QUALIFICATION.json")
    assert not destination.exists()
    memory = resources()
    check_floor(memory)
    assert git("branch", "--show-current").decode().strip() == BRANCH
    head = git("rev-parse", "HEAD").decode().strip()
    assert git("rev-parse", BASE + ":product").decode().strip() == EXPECTED_TREE
    if args.committed:
        assert git("rev-parse", "HEAD^").decode().strip() == BASE
    else:
        assert head == BASE
    backend, frontend = read(args.backend), read("FRONTEND_PUBLICATION_OBSERVATION.json")
    original = read("F05_AUDIT_ADMISSION_AFTER.json", PRIOR)["results"]["cases"]
    now = backend["results"]["cases"]
    assert backend["status"] == "PASS" and backend["exitCode"] == 0 and not (original.keys() - now.keys())
    assert len(original) == 536 and set(now.values()) == {"PASS"}
    assert frontend["lint"]["errors"] == frontend["lint"]["warnings"] == 0
    assert all(gate["exitCode"] == 0 for gate in frontend["gates"].values())
    assert any(re.search(r"Tests\s+657 passed \(657\)", line) for line in frontend["gates"]["vitest"]["stdoutTail"])
    expected = backend["productFileDigests"] | frontend["frontendFileDigests"]
    if args.committed:
        index = "HEAD:"
        changed = paths("diff", "-z", "--name-only", BASE, "HEAD")
        selected = paths("ls-tree", "-r", "-z", "--name-only", "HEAD", "--", "product")
        git("diff", "--check", BASE, "HEAD")
    else:
        index = ":"
        changed = paths("diff", "--cached", "-z", "--name-only", BASE)
        selected = paths("ls-files", "-z", "--", "product")
        git("diff", "--cached", "--check", BASE)
    assert selected == expected.keys() and changed <= selected
    stored = blobs(index, selected | {NOTICE})
    for name, sha in expected.items():
        assert digest(stored[name]) == sha, name
        assert digest((ROOT / name).read_bytes()) == sha, name
    legacy = sorted(name for name in paths("ls-tree", "-r", "-z", "--name-only", BASE, "--",
                                          "product/src/veritrace/migrations") if name.endswith(".sql"))
    assert [re.search(r"/(\d{4})_", name).group(1) for name in legacy] == [f"{i:04}" for i in range(1, 11)]
    for name in changed:
        path = PurePosixPath(name)
        assert not {".cache", "node_modules", "dist", "holdout"} & set(path.parts), name
        assert path.suffix not in {".pem", ".pfx", ".p12", ".key", ".whl", ".zip", ".dump", ".log", ".sqlite", ".jsonl"}
        assert not SENSITIVE.search(stored[name]), name
    vendor = sorted(name for name in selected if "/third_party/" in name and name.endswith("/LICENSE"))
    assert len(vendor) == 6
    source_pins = [name for name in selected if name.startswith(("product/src/veritrace_soc/",
                   "product/src/veritrace_ai/", "product/src/vt_admission/", "product/src/vt_mec06/"))]
    for name, original_data in blobs(BASE + ":", legacy + source_pins + vendor).items():
        assert original_data == stored[name], name
    assert stored[NOTICE] == git("cat-file", "blob", F02 + ":" + NOTICE)
    contract = "product/frontend/src/live/api/__contract__/mec05/MANIFEST.json"
    backend_contract = expected["product/src/veritrace/api_forensics.py"]
    assert json.loads(stored[contract])["integrated_api_forensics_sha256"] == backend_contract
    audit = read("FRONTEND_DEPENDENCY_ADVISORIES.json", PRIOR)
    assert audit["status"] == "COMPLETE" and audit["lockSha256"] == frontend["lockSha256"]
    assert audit["metadata"]["vulnerabilities"]["total"] == 0
    observations = []
    for artifact in sorted(HERE.glob("GENUINE_READ_ONLY_OBSERVATION_*.json")):
        data = json.loads(artifact.read_text(encoding="utf-8"))
        for name, sha in data["sourceDigests"].items():
            assert expected[name] == sha, name
        observations.append({"file": artifact.name, "sha256": digest(artifact.read_bytes()), "result": data["status"]})
    previous = verify_seal(PRIOR)
    assert previous == {"entries": 102, "sha256": "784c5f1823227dca3bea72fa5354f8ea242b87542e873bdecca1dd03852cc335"}
    result = {"result": "PASS", "baseline": BASE, "candidate": head if args.committed else None,
              "productTree": git("rev-parse", "HEAD:product").decode().strip() if args.committed else None,
              "branch": BRANCH, "backendObservation": args.backend, "backendCases": dict(Counter(now.values())),
              "backendHistoricalCaseIdentitiesPreserved": len(original), "exactTestedProductFiles": len(selected),
              "changedProductPaths": sorted(changed), "publishedMigrationHashesUnchanged": len(legacy),
              "referenceFileHashesUnchanged": len(source_pins), "licensesUnchanged": vendor, "sourceNotice": NOTICE,
              "activeFrontendContractSha256": backend_contract, "sensitivePatternHitsInChangedBlobs": 0,
              "previousEvidenceSeal": previous, "frontendLockSha256": frontend["lockSha256"],
              "priorVersionMatchedFrontendAuditUtc": audit["completedUtc"], "genuineReadOnlyObservations": observations,
              "resources": memory}
    destination.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({key: value for key, value in result.items() if key != "changedProductPaths"}, sort_keys=True))


if __name__ == "__main__":
    main()

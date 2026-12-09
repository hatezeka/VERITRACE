"""Check the staged product against its executed tests before creating a checkpoint."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import PurePosixPath
import re

from run_fixture import CHECKOUT, EVIDENCE, git


BASE = "ce489385145c542d5632a876d0c9be9d9988379d"
F02 = "6254925d523ac42b9eed83afe9e76d49f0edd7d6"
NOTICE = "docs/cloud/package-f/f02/THIRD_PARTY_NOTICES.md"
SENSITIVE = re.compile(rb"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|"
                       rb"github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|"
                       rb"AKIA[A-Z0-9]{16}|postgres(?:ql)?://[\w.-]+:[^\s@]{8,}@", re.I)


def read(name):
    return json.loads((EVIDENCE / name).read_text(encoding="utf-8"))


def paths(*args):
    return set(git(*args).decode().split("\0")) - {""}


def restore_notice():
    data = git("cat-file", "blob", f"{F02}:{NOTICE}")
    path = CHECKOUT / NOTICE
    if path.exists():
        assert path.read_bytes() == data, path
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    print(json.dumps({"upstream": F02, "notice": NOTICE, "sha256": sha256(data).hexdigest()}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--restore-notice", action="store_true")
    parser.add_argument("--backend", default="LOCKED_FINAL_REGRESSION_RETRY.json")
    parser.add_argument("--frontend", default="FRONTEND_BACKEND_CONTRACT_QUALIFICATION.json")
    parser.add_argument("--committed", action="store_true")
    parser.add_argument("--output", default="CHECKPOINT_QUALIFICATION.json")
    args = parser.parse_args()
    if args.restore_notice:
        restore_notice()
        return

    backend, frontend = read(args.backend), read(args.frontend)
    assert backend["status"] == "PASS" and backend["exitCode"] == 0
    cases = Counter(backend["results"]["cases"].values())
    assert cases and set(cases) == {"PASS"}
    assert all(gate["exitCode"] == 0 for gate in frontend["gates"].values())
    expected = backend["productFileDigests"] | frontend["frontendFileDigests"]
    if args.committed:
        selected = paths("ls-tree", "-r", "-z", "--name-only", "HEAD", "--", "product")
        changed = paths("diff", "-z", "--name-only", BASE, "HEAD")
        index = "HEAD:"
        git("diff", "--check", BASE, "HEAD")
    else:
        selected = paths("ls-files", "-z", "--", "product")
        changed = paths("diff", "--cached", "-z", "--name-only", BASE)
        index = ":"
        git("diff", "--cached", "--check", BASE)
    assert selected == expected.keys(), sorted(selected ^ expected.keys())[:20]
    assert changed <= selected | {NOTICE}, sorted(changed - selected - {NOTICE})
    for name, digest in expected.items():
        data = git("cat-file", "blob", index + name)
        assert sha256(data).hexdigest() == digest, name
    api_contract = "product/frontend/src/live/api/__contract__/mec05/MANIFEST.json"
    active_api = "product/src/veritrace/api_forensics.py"
    contract = json.loads(git("cat-file", "blob", index + api_contract))
    assert contract["integrated_api_forensics_sha256"] == expected[active_api], active_api

    forbidden = {".pem", ".pfx", ".p12", ".key", ".whl", ".zip", ".dump", ".log", ".sqlite", ".jsonl"}
    secret_hits = []
    for name in sorted(changed):
        path = PurePosixPath(name)
        assert path.suffix.lower() not in forbidden and not {"node_modules", "holdout", ".cache", "dist"} & set(path.parts), name
        data = git("cat-file", "blob", index + name)
        if any(SENSITIVE.search(line) for line in data.splitlines()):
            secret_hits.append(name)
    assert not secret_hits, secret_hits

    legacy_sql = paths("ls-tree", "-r", "-z", "--name-only", BASE, "--", "product/src/veritrace/migrations")
    legacy_sql = {name for name in legacy_sql if re.search(r"/000[1-6]_.*\.sql$", name)}
    assert len(legacy_sql) == 6
    for name in sorted(legacy_sql):
        assert git("rev-parse", BASE + ":" + name) == git("rev-parse", index + name), name
    assert git("cat-file", "blob", index + NOTICE) == git("cat-file", "blob", f"{F02}:{NOTICE}")
    vendor_notices = sorted(name for name in selected if "/third_party/" in name and name.endswith("/LICENSE"))
    assert len(vendor_notices) == 6
    assert (CHECKOUT / "docs/integrations/THIRD_PARTY_NOTICES.md").is_file()
    audit = read("FRONTEND_DEPENDENCY_ADVISORIES.json")
    assert audit["status"] == "COMPLETE" and audit["lockSha256"] == frontend["lockSha256"]
    assert audit["metadata"]["vulnerabilities"]["total"] == 0
    observation = {
        "status": "PASS", "productIdentity": git("rev-parse", "HEAD:product").decode().strip() if args.committed else None,
        "commit": git("rev-parse", "HEAD").decode().strip(), "backend": args.backend, "frontend": args.frontend,
        "backendCases": cases, "exactTestedProductFiles": len(selected),
        "changedPathsReviewed": len(changed), "legacyMigrationsByteIdentical": sorted(legacy_sql),
        "activeFrontendContractSha256": expected[active_api],
        "vendoredTestVectorLicenseFiles": vendor_notices, "f02Notice": NOTICE, "f02NoticePublication": F02,
        "sensitivePatternHits": len(secret_hits), "frontendAdvisoryMatches": audit["metadata"]["vulnerabilities"]["total"],
        "scope": "Reviewed source, lockfiles and required notices. Third-party distributions, private data, secrets and local evidence excluded.",
    }
    (EVIDENCE / args.output).write_text(json.dumps(observation, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8", newline="\n")
    print(json.dumps(observation))


if __name__ == "__main__":
    main()

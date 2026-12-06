"""C02 must leave every C01 artifact unchanged and call C01 behaviour as published (baseline ad03e4b)."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import tomllib

import pytest
from helpers import C01_ROOT, C02_ROOT, REPO_ROOT

import veritrace_math
from veritrace_math import hashchain, jcs, raw

C01_BASELINE = "ad03e4bc3a21b31c25f17c7a37f9e277b575bc22"
C01_DOC_FILES = ("CLAUDE.C01_ENGINEERING_REPORT.md", "C01_PUBLICATION_RECORD.md")


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(REPO_ROOT), *args], capture_output=True, text=True, check=False)


needs_git = pytest.mark.skipif(shutil.which("git") is None or not (REPO_ROOT / ".git").exists(),
                               reason="git checkout not available")


@needs_git
def test_baseline_commit_is_an_ancestor_of_head():
    assert git("merge-base", "--is-ancestor", C01_BASELINE, "HEAD").returncode == 0


@needs_git
def test_no_c01_tracked_file_differs_from_baseline():
    c01 = str(C01_ROOT.relative_to(REPO_ROOT))
    r = git("diff", "--name-only", C01_BASELINE, "--", c01, f":(exclude){c01}/c02", f":(exclude){c01}/c03")
    assert r.returncode == 0 and r.stdout.strip() == ""
    docs = [f"docs/cloud/package-c/{f}" for f in C01_DOC_FILES]
    r = git("diff", "--name-only", C01_BASELINE, "--", *docs)
    assert r.returncode == 0 and r.stdout.strip() == ""


@needs_git
def test_no_untracked_or_modified_file_outside_c02_paths():
    r = git("status", "--porcelain", "--untracked-files=all")
    assert r.returncode == 0
    c02 = str(C02_ROOT.relative_to(REPO_ROOT)) + "/"
    allowed_docs = "docs/cloud/package-c/"
    for line in r.stdout.splitlines():
        status, path = line[:2], line[3:]
        # A new file is either untracked ("??") or staged as an addition ("A "); anything else
        # (modified, deleted, renamed) means an existing tracked file was touched.
        assert status in ("??", "A "), f"tracked file changed: {line}"
        assert path.startswith(c02) or (path.startswith(allowed_docs) and "C02" in path), line


def test_c01_package_is_the_one_in_the_repository():
    from pathlib import Path
    assert Path(veritrace_math.__file__).resolve().is_relative_to((C01_ROOT / "src").resolve())


def test_c01_known_answers_unchanged():
    abc = bytes.fromhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")  # FIPS 180-4
    assert raw.sha256_bytes(b"abc") == abc
    assert jcs.canonicalize('{"b":2,"a":1}') == b'{"a":1,"b":2}'
    d = hashlib.sha256(b"m").digest()
    assert hashchain.chain_head([d]) == hashlib.sha256(bytes(32) + d).digest()


def test_c01_functions_are_not_patched_by_c02():
    import veritrace_c02.consistency as c  # noqa: F401  (import side effects would show here)
    assert raw.verify_bytes.__module__ == "veritrace_math.raw"
    assert jcs.verify_jcs_digest.__module__ == "veritrace_math.jcs"
    assert hashchain.verify_digest_sequence.__module__ == "veritrace_math.hashchain"


def test_c01_test_collection_excludes_c02():
    cfg = tomllib.loads((C01_ROOT / "pyproject.toml").read_text())
    assert cfg["tool"]["pytest"]["ini_options"]["testpaths"] == ["tests"]
    assert not (C01_ROOT / "tests" / "c02").exists()


def test_c02_adds_no_third_party_dependency():
    cfg = tomllib.loads((C02_ROOT / "pyproject.toml").read_text())
    assert cfg["project"]["dependencies"] == []
    lines = [x.strip() for x in (C02_ROOT / "requirements.txt").read_text().splitlines()]
    assert [x for x in lines if x and not x.startswith("#")] == ["-r ../requirements.txt",
                                                                 "-r ../requirements-dev.txt"]

"""C03 leaves C01 and C02 unchanged (baseline f33b4de) except two authorized corrections.

1. C02 README: mutation count "22 semantic mutants" -> "24 semantic mutants" (one line).
2. C02 isolation guard: its C01 comparison also excludes the sibling C03 package (one line), so that adding
   C03 is not reported as a C01 modification. Only that exact line change is accepted.
"""

from __future__ import annotations

import shutil
import subprocess
import tomllib

import pytest
from helpers import C01_ROOT, C02_ROOT, C03_ROOT, REPO_ROOT

import veritrace_c02
import veritrace_math
from veritrace_math import hashchain, jcs, merkle, raw

C02_BASELINE = "f33b4de287b259dfe0cd3af461bb7ed2df11c556"
README = "prototypes/mathematical-engines/c02/README.md"
C02_GUARD = "prototypes/mathematical-engines/c02/tests/test_c01_isolation.py"
C02_GUARD_DIFF = [
    '-    r = git("diff", "--name-only", C01_BASELINE, "--", c01, f":(exclude){c01}/c02")',
    '+    r = git("diff", "--name-only", C01_BASELINE, "--", c01, f":(exclude){c01}/c02", f":(exclude){c01}/c03")',
]


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(REPO_ROOT), *args], capture_output=True, text=True, check=False)


needs_git = pytest.mark.skipif(shutil.which("git") is None or not (REPO_ROOT / ".git").exists(),
                               reason="git checkout not available")


@needs_git
def test_baseline_is_an_ancestor_of_head():
    assert git("merge-base", "--is-ancestor", C02_BASELINE, "HEAD").returncode == 0


@needs_git
def test_only_the_authorized_readme_line_differs_in_c01_and_c02():
    rel = str(C01_ROOT.relative_to(REPO_ROOT))
    r = git("diff", "--name-only", C02_BASELINE, "--", rel, f":(exclude){rel}/c03")
    assert r.returncode == 0 and set(r.stdout.split()) <= {README, C02_GUARD}
    r = git("diff", "-U0", C02_BASELINE, "--", README)
    changed = [x for x in r.stdout.splitlines() if x[:1] in "+-" and not x.startswith(("+++", "---"))]
    assert changed in ([], [x for x in changed if "semantic mutants" in x])
    if changed:
        assert any(x.startswith("-") and "22 semantic mutants" in x for x in changed)
        assert any(x.startswith("+") and "24 semantic mutants" in x for x in changed) and len(changed) == 2
    # The C02 guard may differ from the baseline only by the exact authorized line (indentation included).
    r = git("diff", "-U0", C02_BASELINE, "--", C02_GUARD)
    assert r.returncode == 0
    guard = [x for x in r.stdout.splitlines() if x[:1] in "+-" and not x.startswith(("+++", "---"))]
    assert guard in ([], C02_GUARD_DIFF), guard


@needs_git
def test_no_file_outside_the_authorized_paths_changed():
    r = git("status", "--porcelain", "--untracked-files=all")
    assert r.returncode == 0
    c03 = str(C03_ROOT.relative_to(REPO_ROOT)) + "/"
    for line in r.stdout.splitlines():
        status, path = line[:2], line[3:]
        if path in (README, C02_GUARD):
            assert status.strip() in ("M",), line
            continue
        assert status in ("??", "A "), f"tracked file changed: {line}"
        assert path.startswith(c03) or (path.startswith("docs/cloud/package-c/") and
                                        ("C03" in path or "PACKAGE_C" in path)), line


def test_c01_and_c02_packages_are_the_repository_copies():
    from pathlib import Path
    assert Path(veritrace_math.__file__).resolve().is_relative_to((C01_ROOT / "src").resolve())
    assert Path(veritrace_c02.__file__).resolve().is_relative_to((C02_ROOT / "src").resolve())


def test_c01_known_answers_unchanged_after_importing_c03():
    import veritrace_c03.workflow  # noqa: F401
    assert raw.sha256_bytes(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert jcs.canonicalize('{"b":2,"a":1}') == b'{"a":1,"b":2}'
    assert merkle.verify_manifest_inclusion.__module__ == "veritrace_math.merkle"
    assert hashchain.verify_chain.__module__ == "veritrace_math.hashchain"


def test_c03_adds_no_third_party_dependency_and_is_not_collected_by_c01_or_c02():
    cfg = tomllib.loads((C03_ROOT / "pyproject.toml").read_text())
    assert cfg["project"]["dependencies"] == []
    lines = [x.strip() for x in (C03_ROOT / "requirements.txt").read_text().splitlines()]
    assert [x for x in lines if x and not x.startswith("#")] == ["-r ../requirements.txt",
                                                                 "-r ../requirements-dev.txt"]
    for root in (C01_ROOT, C02_ROOT):
        assert tomllib.loads((root / "pyproject.toml").read_text())["tool"]["pytest"]["ini_options"][
            "testpaths"] == ["tests"]

"""Repository discovery and pinned git-object access (read-only).

Published packages are read with ``git cat-file``/``git show`` at an immutable commit.
Nothing is checked out, merged or written into those branches.
"""
from __future__ import annotations

import os
import subprocess
from functools import lru_cache
from pathlib import Path

BASELINE_COMMIT = "28968c9e35f5a7b7231825e94e3bf8bea0950558"


class GitObjectUnavailable(RuntimeError):
    """A pinned commit or path is not present in the local object store."""


@lru_cache(maxsize=1)
def repo_root() -> Path:
    env = os.environ.get("VERITRACE_REPO_ROOT")
    if env:
        return Path(env).resolve()
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "AGENTS.md").is_file() and (parent / "docs").is_dir():
            return parent
    raise RuntimeError("VERITRACE repository root not found; set VERITRACE_REPO_ROOT")


def _git(*args: str, binary: bool = False, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo_root()), *args], capture_output=True, text=not binary,
                          check=check, timeout=60)


def commit_exists(commit: str) -> bool:
    proc = _git("cat-file", "-e", f"{commit}^{{commit}}", check=False)
    return proc.returncode == 0


def show_bytes(commit: str, path: str) -> bytes:
    if not commit_exists(commit):
        raise GitObjectUnavailable(f"commit {commit} not in local object store; fetch its published branch read-only")
    proc = _git("show", f"{commit}:{path}", binary=True, check=False)
    if proc.returncode != 0:
        raise GitObjectUnavailable(f"{commit}:{path} not found")
    return proc.stdout


def list_tree(commit: str, path: str) -> list[str]:
    if not commit_exists(commit):
        raise GitObjectUnavailable(f"commit {commit} not in local object store")
    proc = _git("ls-tree", "-r", "--name-only", commit, path)
    return [line for line in proc.stdout.splitlines() if line]


def head_commit() -> str | None:
    proc = _git("rev-parse", "HEAD", check=False)
    return proc.stdout.strip() if proc.returncode == 0 else None


def current_branch() -> str | None:
    proc = _git("rev-parse", "--abbrev-ref", "HEAD", check=False)
    return proc.stdout.strip() if proc.returncode == 0 else None


def worktree_dirty_paths() -> list[str]:
    proc = _git("status", "--porcelain", "--untracked-files=all", check=False)
    return [line[3:] for line in proc.stdout.splitlines() if line]


def remote_ref(ref: str) -> str | None:
    proc = _git("rev-parse", "--verify", "--quiet", ref, check=False)
    return proc.stdout.strip() or None

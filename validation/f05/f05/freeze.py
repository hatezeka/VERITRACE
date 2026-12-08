"""Candidate freeze manifest.

A candidate is frozen by its commit and product tree. The manifest also records the migration chain,
dependency identities actually importable in the evaluation environment, the PostgreSQL server version,
the redacted runtime configuration and the host environment. It classifies the candidate as the final
integrated candidate only when every required integration component is present in that one tree; otherwise
it is a pre-freeze component candidate and the final execution gate stays PENDING.
"""
from __future__ import annotations

import hashlib
import importlib.metadata as md
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

from .vocab import FINAL_INTEGRATED, PRE_FREEZE_COMPONENT

# Integration components named by the published MEC05 master handoff (§2) and F04/F02/F03 handoffs.
# Each marker is a path that exists in a tree only if that component is integrated.
COMPONENTS = [
    {"id": "MEC04.02", "marker": "product/src/veritrace/migrations/0005_registry_requalification.sql",
     "published": "claude/hopeful-ramanujan-wxxgeb@b70c1af"},
    {"id": "MEC04.03", "marker": None, "published": None,
     "note": "negative-verifier correction; named as unpublished by the MEC05 master handoff"},
    {"id": "MEC05", "marker": "product/src/veritrace/migrations/0006_forensics_provenance_custody.sql",
     "published": "feature/veritrace-mec05-forensics-provenance-custody@ce48938 (qualified 8b6b5c1)"},
    {"id": "F04-INT-01", "marker": "product/src/veritrace/strictjson.py",
     "published": "feature/veritrace-security-hardening@8dd8114 (patch ec9b6225…)"},
    {"id": "F01/Engine G", "marker": "product/src/veritrace_c02/graph.py",
     "published": "research/veritrace-mathematics@abc5b7a (vendored by MEC05)"},
    {"id": "F02", "marker": "product/src/veritrace_ai/__init__.py",
     "published": "feature/veritrace-f02-ai-integration@fa9b4ca"},
    {"id": "F03", "marker": "product/frontend/package.json",
     "published": "feature/veritrace-f03-product-frontend@69f62c7"},
    {"id": "SOC-CTI.01", "marker": None, "published": None, "note": "named as unpublished by the MEC05 handoff"},
    {"id": "MEC06", "marker": None, "published": None, "note": "must not start before MEC05+F04 integration"},
]

SECRET_KEYS = re.compile(r"(PASSWORD|SECRET|TOKEN|KEY(?!_KIND)|SEED)", re.I)


def _run(*args, cwd=None) -> str:
    try:
        return subprocess.run(args, cwd=cwd, check=True, capture_output=True, text=True, timeout=60).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired) as e:
        return f"UNAVAILABLE: {type(e).__name__}"


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def tree_identity(repo: Path, commit: str) -> dict:
    full = _run("git", "-C", str(repo), "rev-parse", f"{commit}^{{commit}}")
    return {
        "commit": full,
        "commitSubject": _run("git", "-C", str(repo), "log", "-1", "--format=%s", full),
        "commitDate": _run("git", "-C", str(repo), "log", "-1", "--format=%cI", full),
        "rootTree": _run("git", "-C", str(repo), "rev-parse", f"{full}^{{tree}}"),
        "productTree": _run("git", "-C", str(repo), "rev-parse", f"{full}:product"),
        "containedInBranches": sorted(b.strip().replace("origin/", "") for b in _run(
            "git", "-C", str(repo), "branch", "-r", "--contains", full).splitlines() if "HEAD" not in b),
    }


def components(tree_root: Path) -> list[dict]:
    out = []
    for c in COMPONENTS:
        present = bool(c["marker"]) and (tree_root / c["marker"]).exists()
        state = "INTEGRATED" if present else ("NOT_PUBLISHED" if c["published"] is None else "NOT_INTEGRATED")
        out.append({**c, "state": state})
    return out


def migrations(tree_root: Path) -> list[dict]:
    d = tree_root / "product/src/veritrace/migrations"
    return [{"file": p.name, "sha256": _sha(p)} for p in sorted(d.glob("[0-9][0-9][0-9][0-9]_*.sql"))]


_STDLIB = set(sys.stdlib_module_names)


def third_party_imports(src: Path) -> list[str]:
    local = {p.name for p in src.iterdir() if p.is_dir() or p.suffix == ".py"}
    local |= {p.stem for p in src.iterdir() if p.suffix == ".py"}
    mods = set()
    rx = re.compile(r"^\s*(?:from|import)\s+([A-Za-z_][\w]*)", re.M)
    for f in src.rglob("*.py"):
        for m in rx.findall(f.read_text(errors="replace")):
            if m not in _STDLIB and m not in local and m != "__future__":
                mods.add(m)
    return sorted(mods)


_DIST = {"jwt": "PyJWT", "multipart": "python-multipart", "sklearn": "scikit-learn", "yaml": "PyYAML"}


def dependency_identities(src: Path, lockfile: Path | None) -> dict:
    deps = []
    for mod in third_party_imports(src):
        dist = _DIST.get(mod, mod)
        try:
            dobj = md.distribution(dist)
            rec = dobj.read_text("RECORD") or ""
            deps.append({"module": mod, "distribution": dobj.metadata["Name"], "version": dobj.version,
                         "recordSha256": hashlib.sha256(rec.encode()).hexdigest()})
        except md.PackageNotFoundError:
            deps.append({"module": mod, "distribution": dist, "version": None, "state": "NOT_INSTALLED"})
    lock = None
    if lockfile and lockfile.exists():
        lock = {"file": str(lockfile.name), "sha256": _sha(lockfile),
                "pins": [ln.strip() for ln in lockfile.read_text().splitlines() if "==" in ln and not ln.startswith("#")]}
    mismatches = []
    if lock:
        installed = {d["distribution"].lower(): d["version"] for d in deps if d.get("version")}
        for pin in lock["pins"]:
            name, ver = pin.split("==", 1)
            got = installed.get(name.lower()) or _installed(name)
            if got != ver:
                mismatches.append({"pin": pin, "installed": got})
    return {"thirdPartyImports": deps, "lock": lock, "lockMismatches": mismatches,
            "note": "No hash-pinned lock exists for the product; identities are the installed distributions."}


def _installed(name: str):
    try:
        return md.version(name)
    except md.PackageNotFoundError:
        return None


def redacted_env(env_file: Path) -> dict:
    out = {}
    if env_file.exists():
        for ln in env_file.read_text().splitlines():
            if "=" not in ln or ln.startswith("#"):
                continue
            k, v = ln.split("=", 1)
            out[k] = ("REDACTED sha256:" + hashlib.sha256(v.encode()).hexdigest()[:12]) if SECRET_KEYS.search(k) else v
    return out


def database_version(lab_dir: Path, port: int = 55432) -> dict:
    binv = _run("/usr/lib/postgresql/16/bin/postgres", "--version")
    srv = _run("su", "-s", "/bin/bash", "postgres", "-c",
               f"/usr/lib/postgresql/16/bin/psql -h {lab_dir}/pgsock -p {port} -U postgres -At -c 'SHOW server_version'")
    return {"binary": binv, "server_version": srv}


def environment() -> dict:
    mem = Path("/proc/meminfo").read_text().split("\n")[0] if Path("/proc/meminfo").exists() else None
    osr = Path("/etc/os-release").read_text() if Path("/etc/os-release").exists() else ""
    pretty = next((ln.split("=", 1)[1].strip('"') for ln in osr.splitlines() if ln.startswith("PRETTY_NAME=")), None)
    return {"os": pretty, "kernel": platform.release(), "machine": platform.machine(), "python": sys.version.split()[0],
            "cpuCount": os.cpu_count(), "memTotal": mem, "node": _run("node", "--version"),
            "hostClass": "ephemeral cloud workspace (Anthropic sandbox); not the developer's Windows laboratory"}


def build(repo: Path, commit: str, tree_root: Path, *, lab_dir: Path | None, label: str,
          expected_product_tree: str | None = None, patch: dict | None = None) -> dict:
    ident = tree_identity(repo, commit)
    if patch:
        ident["appliedPatch"] = patch
    observed_tree = patch["resultProductTree"] if patch else ident["productTree"]
    comps = components(tree_root)
    missing = [c["id"] for c in comps if c["state"] != "INTEGRATED"]
    klass = FINAL_INTEGRATED if not missing else PRE_FREEZE_COMPONENT
    src = tree_root / "product/src"
    return {
        "schema": "veritrace.f05.candidate-freeze/v1",
        "label": label,
        "candidateClass": klass,
        "finalExecutionGate": "OPEN_FOR_EXECUTION" if klass == FINAL_INTEGRATED else "PENDING",
        "gateReason": None if klass == FINAL_INTEGRATED else
        f"not the integrated candidate; components absent from this tree: {', '.join(missing)}",
        "identity": ident,
        "productTreeCheck": {"expected": expected_product_tree, "observed": observed_tree,
                             "match": None if expected_product_tree is None else expected_product_tree == observed_tree},
        "components": comps,
        "migrations": migrations(tree_root),
        "dependencies": dependency_identities(src, tree_root / "product/requirements.lock"),
        "database": database_version(lab_dir) if lab_dir else None,
        "configuration": redacted_env(lab_dir / "app.env") if lab_dir else None,
        "environment": environment(),
    }


def tree_hash_of_dir(repo: Path, directory: Path) -> str:
    """Git tree id of an arbitrary directory (used to confirm a patched export equals the published tree)."""
    env = {**os.environ, "GIT_INDEX_FILE": str(directory.parent / ".f05-tmp-index")}
    g = ["git", f"--git-dir={repo}/.git", f"--work-tree={directory}"]
    try:
        subprocess.run([*g, "add", "-A", "--force", "."], cwd=directory, env=env, check=True, capture_output=True)
        return subprocess.run([*g, "write-tree"], cwd=directory, env=env, check=True, capture_output=True,
                              text=True).stdout.strip()
    finally:
        Path(env["GIT_INDEX_FILE"]).unlink(missing_ok=True)


if __name__ == "__main__":  # pragma: no cover
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--tree-root", type=Path, required=True)
    ap.add_argument("--lab-dir", type=Path)
    ap.add_argument("--label", required=True)
    ap.add_argument("--expected-product-tree")
    a = ap.parse_args()
    print(json.dumps(build(a.repo, a.commit, a.tree_root, lab_dir=a.lab_dir, label=a.label,
                           expected_product_tree=a.expected_product_tree), indent=2))

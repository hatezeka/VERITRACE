"""F04 dependency inventory and CycloneDX 1.5 SBOM generator (offline, reproducible).

Sources, in order of authority:
1. Installed distribution metadata actually resolved by the interpreter (``importlib.metadata``
   follows ``sys.path`` order, so the first match is the copy that ``import`` loads).
2. Lock files read from published commits with ``git show`` (read-only; other branches untouched).
3. Declared native and external runtimes recorded in the repository (versions as documented, not observed).

The generator never contacts the network. ``--timestamp`` fixes the SBOM time so output is byte-reproducible.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata as md
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

from packaging.markers import default_environment
from packaging.requirements import Requirement


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def purl_pypi(name: str, version: str) -> str:
    return f"pkg:pypi/{norm(name)}@{version}"


def _record_sha256(dist: md.Distribution) -> str | None:
    """SHA-256 over the dist's RECORD file (identifies the exact installed file set)."""
    try:
        rec = dist.read_text("RECORD")
    except Exception:  # noqa: BLE001
        rec = None
    return hashlib.sha256(rec.encode()).hexdigest() if rec else None


def all_installed() -> dict[str, list[md.Distribution]]:
    out: dict[str, list[md.Distribution]] = {}
    seen_paths = set()
    for path in sys.path:
        for d in md.distributions(path=[path]):
            key = (norm(d.metadata["Name"]), str(getattr(d, "_path", "")))
            if key in seen_paths:
                continue
            seen_paths.add(key)
            out.setdefault(norm(d.metadata["Name"]), []).append(d)
    return out


def resolve_closure(direct: list[tuple[str, str]], env: dict | None = None) -> list[dict]:
    env = env or default_environment()
    installed = all_installed()
    rows: dict[str, dict] = {}

    def visit(name: str, pinned: str | None, depth: int, parent: str | None, spec: str | None):
        key = norm(name)
        if key in rows:
            if parent and parent not in rows[key]["required_by"]:
                rows[key]["required_by"].append(parent)
            return
        cands = installed.get(key, [])
        row = {"name": key, "scope": "direct" if depth == 0 else "transitive", "depth": depth,
               "required_by": [parent] if parent else [], "declared_spec": spec, "locked_version": pinned}
        if not cands:
            row.update(installed_version=None, status="NOT_INSTALLED")
            rows[key] = row
            return
        d = cands[0]
        row.update(installed_version=d.version, location=str(getattr(d, "_path", "")),
                   license=d.metadata.get("License-Expression") or d.metadata.get("License") or None,
                   record_sha256=_record_sha256(d), purl=purl_pypi(key, d.version),
                   shadowed_copies=[{"version": c.version, "location": str(getattr(c, "_path", ""))} for c in cands[1:]],
                   status="MATCHES_LOCK" if pinned is None or pinned == d.version else "DIFFERS_FROM_LOCK")
        rows[key] = row
        for r in d.requires or []:
            req = Requirement(r)
            if req.marker and not req.marker.evaluate(dict(env, extra="")):
                continue
            visit(req.name, None, depth + 1, key, str(req.specifier) or None)

    for n, v in direct:
        visit(n, v, 0, None, f"=={v}")
    for n, v in direct:  # a locked name is direct even when first reached through another package
        r = rows[norm(n)]
        r["scope"], r["locked_version"], r["depth"] = "direct", v, 0
        if r.get("installed_version") is not None:
            r["status"] = "MATCHES_LOCK" if r["installed_version"] == v else "DIFFERS_FROM_LOCK"
    return sorted(rows.values(), key=lambda r: (r["depth"], r["name"]))


def parse_requirements_lock(text: str) -> list[dict]:
    """Parse a pip requirements/lock text: name==version, hash pins and '# via' annotations."""
    out, cur = [], None
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?==([^\s;\\]+)", line)
        if m:
            cur = {"name": norm(m.group(1)), "version": m.group(3), "hashes": 0, "via": []}
            out.append(cur)
            cur["hashes"] += len(re.findall(r"--hash=sha256:[0-9a-f]{64}", line))
            continue
        if cur is not None and "--hash=sha256:" in line:
            cur["hashes"] += len(re.findall(r"--hash=sha256:[0-9a-f]{64}", line))
        elif cur is not None and line.startswith("#") and "via" in line:
            v = line.split("via", 1)[1].strip()
            if v:
                cur["via"].append(v)
        elif cur is not None and line.startswith("#   "):
            cur["via"].append(line[1:].strip())
    for e in out:
        e["scope"] = "transitive" if e["via"] and not any(v.startswith("-r ") for v in e["via"]) else "direct_or_unannotated"
    return out


def parse_package_lock(text: str) -> list[dict]:
    doc = json.loads(text)
    out = []
    for path, meta in (doc.get("packages") or {}).items():
        if not path:
            continue
        name = meta.get("name") or path.split("node_modules/")[-1]
        out.append({"name": name, "version": meta.get("version"), "integrity": bool(meta.get("integrity")),
                    "dev": bool(meta.get("dev")), "scope": "transitive" if path.count("node_modules/") > 1 else "top"})
    return out


def git_show(repo: Path, ref: str, path: str) -> str | None:
    p = subprocess.run(["git", "-C", str(repo), "show", f"{ref}:{path}"], capture_output=True, text=True)
    return p.stdout if p.returncode == 0 else None


def cyclonedx(components: list[dict], *, name: str, version: str, timestamp: str, serial_seed: str) -> dict:
    serial = uuid.uuid5(uuid.NAMESPACE_URL, "veritrace-f04-sbom:" + serial_seed)
    comps = []
    for c in components:
        item = {"type": c.get("cdx_type", "library"), "bom-ref": c["bom_ref"], "name": c["name"],
                "version": c.get("version") or "UNKNOWN"}
        if c.get("purl"):
            item["purl"] = c["purl"]
        if c.get("license"):
            item["licenses"] = [{"license": {"name": c["license"][:200]}}]
        if c.get("record_sha256"):
            item["hashes"] = [{"alg": "SHA-256", "content": c["record_sha256"]}]
        props = [{"name": f"veritrace:f04:{k}", "value": str(v)} for k, v in sorted(c.get("properties", {}).items())]
        if props:
            item["properties"] = props
        comps.append(item)
    deps = {}
    for c in components:
        for p in c.get("required_by", []):
            deps.setdefault(p, set()).add(c["bom_ref"])
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{serial}", "version": 1,
        "metadata": {"timestamp": timestamp,
                     "tools": {"components": [{"type": "application", "name": "vt_f04.inventory", "version": "1.0"}]},
                     "component": {"type": "application", "bom-ref": "veritrace-product", "name": name,
                                   "version": version}},
        "components": comps,
        "dependencies": [{"ref": "veritrace-product", "dependsOn": sorted(c["bom_ref"] for c in components
                                                                         if c.get("scope") == "direct")}]
        + [{"ref": k, "dependsOn": sorted(v)} for k, v in sorted(deps.items())],
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--lock", type=Path, required=True, help="product requirements.lock")
    ap.add_argument("--timestamp", required=True)
    ap.add_argument("--product-version", required=True)
    ap.add_argument("--out-closure", type=Path, required=True)
    ap.add_argument("--out-sbom", type=Path, required=True)
    a = ap.parse_args(argv)
    direct = [(l.split("==")[0].strip(), l.split("==")[1].strip()) for l in a.lock.read_text().splitlines()
              if "==" in l and not l.lstrip().startswith("#")]
    closure = resolve_closure(direct)
    a.out_closure.write_text(json.dumps(closure, indent=2, sort_keys=True) + "\n")
    comps = []
    for r in closure:
        if r["status"] == "NOT_INSTALLED":
            continue
        comps.append({"bom_ref": r["purl"], "name": r["name"], "version": r["installed_version"], "purl": r["purl"],
                      "license": r.get("license"), "record_sha256": r.get("record_sha256"), "scope": r["scope"],
                      "required_by": [purl_pypi(p, next(x["installed_version"] for x in closure if x["name"] == p))
                                      for p in r["required_by"]],
                      "properties": {"scope": r["scope"], "lock_status": r["status"],
                                     "shadowed_copies": len(r["shadowed_copies"])}})
    sbom = cyclonedx(comps, name="veritrace-product", version=a.product_version, timestamp=a.timestamp,
                     serial_seed=a.product_version)
    a.out_sbom.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

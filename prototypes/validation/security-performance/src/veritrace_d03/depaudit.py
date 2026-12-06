"""SC-13 dependency-evidence assessment.

Capabilities: pip hash-lock and npm lockfile parsing, pin and integrity verification,
direct/transitive classification, licence identification (where recorded), offline
advisory matching (OSV-schema subset) and an opt-in targeted advisory query via the
PyPI JSON API (the route used by published Packages C/D01/D02). OSV is not bypassed.

Coverage is reported explicitly; an assessment is never "complete" unless every
package was checked against a reachable advisory source AND bundled native
libraries were assessed — which D03 cannot do (bundled OpenSSL is out of reach).
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field

REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(==|>=|<=|~=|!=|>|<|===)?\s*([^\s;\\]*)\s*(;[^\\]*)?")
HASH_RE = re.compile(r"--hash=(sha256|sha384|sha512):([0-9a-fA-F]+)")


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class Dep:
    name: str
    version: str
    ecosystem: str
    pinned: bool
    hashes: list[str] = field(default_factory=list)
    integrity: str | None = None
    direct: bool | None = None
    dev: bool | None = None
    license: str | None = None
    marker: str | None = None
    source: str = ""

    def as_dict(self):
        return dict(self.__dict__)


def parse_pip_lock(text: str, source: str = "") -> tuple[list[Dep], list[str]]:
    """Parse a pip --generate-hashes lock. Returns (deps, structural errors)."""
    deps, errors = [], []
    logical: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if not line.strip():
            if buf:
                logical.append(buf); buf = ""
            continue
        if line.endswith("\\"):
            buf += line[:-1] + " "
        else:
            buf += line
            logical.append(buf); buf = ""
    if buf:
        logical.append(buf)
    for entry in logical:
        entry = entry.strip()
        if not entry or entry.startswith("-"):
            continue
        m = REQ_RE.match(entry)
        if not m:
            errors.append(f"UNPARSEABLE:{entry[:40]}")
            continue
        name, op, ver, marker = m.group(1), m.group(2), m.group(3), m.group(4)
        hashes = [f"{a}:{h.lower()}" for a, h in HASH_RE.findall(entry)]
        bad = [h for h in hashes if h.startswith("sha256:") and len(h) != 7 + 64]
        if bad:
            errors.append(f"MALFORMED_HASH:{norm(name)}")
        deps.append(Dep(norm(name), ver or "", "PyPI", op == "==" and bool(ver), hashes,
                        marker=(marker or "").lstrip("; ").strip() or None, source=source))
    return deps, errors


def parse_npm_lock(text: str, source: str = "") -> tuple[list[Dep], list[str]]:
    data = json.loads(text)
    errors = []
    if data.get("lockfileVersion", 0) < 2:
        errors.append("UNSUPPORTED_LOCKFILE_VERSION")
    root = data.get("packages", {}).get("", {})
    direct = set(root.get("dependencies", {})) | set(root.get("devDependencies", {}))
    deps = []
    for key, p in data.get("packages", {}).items():
        if not key:
            continue
        name = key.split("node_modules/")[-1]
        integ = p.get("integrity")
        deps.append(Dep(name, p.get("version", ""), "npm", bool(p.get("version")), [], integ,
                        direct=name in direct and key == f"node_modules/{name}", dev=bool(p.get("dev")),
                        license=p.get("license"), source=source))
    return deps, errors


def direct_from_pyproject(text: str) -> set[str]:
    m = re.search(r"^dependencies\s*=\s*\[(.*?)\]", text, re.S | re.M)
    names = set()
    if m:
        for item in re.findall(r"\"([^\"]+)\"", m.group(1)):
            names.add(norm(REQ_RE.match(item).group(1)))
    return names


def verify_lock(deps: list[Dep], approved: set[str] | None = None) -> list[str]:
    """Return sorted finding codes for a lock's dependency list."""
    out = []
    seen: dict[str, str] = {}
    for d in deps:
        key = d.name
        if not d.pinned:
            out.append(f"UNPINNED:{key}")
        if d.ecosystem == "PyPI" and not any(h.startswith("sha256:") for h in d.hashes):
            out.append(f"NO_HASH:{key}")
        if d.ecosystem == "npm" and not (d.integrity or "").startswith("sha512-"):
            out.append(f"NO_INTEGRITY:{key}")
        if approved is not None and key not in approved:
            out.append(f"UNAPPROVED:{key}")
        if key in seen and seen[key] != d.version and d.marker is None:
            out.append(f"CONFLICTING_VERSIONS:{key}")
        seen[key] = d.version
    return sorted(set(out))


def _vkey(v: str):
    parts = []
    for seg in re.split(r"[.+-]", v):
        parts.append((0, int(seg)) if seg.isdigit() else (1, seg))
    return parts


def affected(adv: dict, dep: Dep) -> bool:
    for a in adv.get("affected", []):
        pkg = a.get("package", {})
        if pkg.get("ecosystem") != dep.ecosystem or norm(pkg.get("name", "")) != norm(dep.name):
            continue
        if dep.version in a.get("versions", []):
            return True
        for r in a.get("ranges", []):
            if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            intro, fixed = None, None
            for ev in r.get("events", []):
                intro = ev.get("introduced", intro)
                fixed = ev.get("fixed", fixed)
            lo_ok = intro in (None, "0") or _vkey(dep.version) >= _vkey(intro)
            hi_ok = fixed is None or _vkey(dep.version) < _vkey(fixed)
            if lo_ok and hi_ok:
                return True
    return False


def match_advisories(deps: list[Dep], advisories: list[dict]) -> list[dict]:
    out = []
    for d in deps:
        for adv in advisories:
            if affected(adv, d):
                out.append({"package": d.name, "version": d.version, "advisory": adv["id"],
                            "source": adv.get("_source", "offline-record")})
    return out


def query_pypi(name: str, version: str, timeout: float = 15.0) -> dict:
    """Targeted query of the PyPI JSON `vulnerabilities` field. Sends only a public
    package name and version. Returns {status, ids} — never raises."""
    url = f"https://pypi.org/pypi/{urllib.request.quote(name)}/{urllib.request.quote(version)}/json"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:  # noqa: S310 - fixed https host
            data = json.loads(r.read(5_000_000))
        vulns = data.get("vulnerabilities", [])
        return {"status": "OK", "ids": sorted(v["id"] for v in vulns),
                "records": [{"id": v["id"], "aliases": sorted(v.get("aliases") or []),
                             "fixedIn": sorted(v.get("fixed_in") or [])} for v in vulns]}
    except urllib.error.HTTPError as e:
        return {"status": f"HTTP_{e.code}", "ids": [], "records": []}
    except Exception as e:  # network refused, proxy, timeout
        return {"status": f"UNREACHABLE:{type(e).__name__}", "ids": [], "records": []}


def distinct_vulnerabilities(records: list[dict]) -> list[list[str]]:
    """Group advisory identifiers that alias one another (union-find over id+aliases)."""
    parent: dict[str, str] = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    for r in records:
        ids = [r["id"], *r.get("aliases", [])]
        for i in ids[1:]:
            parent[find(i)] = find(ids[0])
        find(ids[0])
    groups: dict[str, set] = {}
    for x in list(parent):
        groups.setdefault(find(x), set()).add(x)
    return sorted(sorted(g) for g in groups.values())


def probe_osv(timeout: float = 10.0) -> str:
    try:
        req = urllib.request.Request("https://api.osv.dev/v1/query", method="POST",
                                     data=b'{"package":{"name":"rfc8785","ecosystem":"PyPI"},"version":"0.1.4"}')
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
            return f"HTTP_{r.status}"
    except urllib.error.HTTPError as e:
        return f"HTTP_{e.code}"
    except Exception as e:
        return f"UNREACHABLE:{type(e).__name__}"


def coverage(deps: list[Dep], queried: dict[str, str], native_assessed: bool, osv_status: str) -> dict:
    total = len(deps)
    ok = sum(1 for d in deps if queried.get(f"{d.ecosystem}:{d.name}=={d.version}") == "OK")
    complete = total > 0 and ok == total and native_assessed and osv_status.startswith("HTTP_2")
    return {"packages": total, "advisorySourceChecked": ok, "advisorySourceUnchecked": total - ok,
            "nativeBundledLibrariesAssessed": native_assessed, "osvStatus": osv_status,
            "coverageComplete": complete,
            "statement": "complete" if complete else "INCOMPLETE: not a complete vulnerability assessment"}

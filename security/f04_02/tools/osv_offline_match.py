#!/usr/bin/env python3
"""Offline OSV matcher for the VERITRACE dependency inventory (SC-13 tooling; no network access).

Inputs
  --inventory   docs/security/F04/F04_DEPENDENCY_INVENTORY.json (or any file of the same schema)
  --osv-dir     a directory holding OSV records, one JSON file per advisory, as found in the official per-
                ecosystem exports (https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip,
                extracted). Sub-directories named PyPI, npm and NuGet are searched; any may be absent.
  --dataset-note  free text recorded in the output (source URL, download time, SHA-256 of all.zip)

Output (stdout, JSON): one entry per affected identity, plus per-ecosystem coverage. An ecosystem whose
dataset directory is missing or empty is reported NOT_VERIFIED, never "clean".

Matching follows the OSV schema: ``affected[].package.{ecosystem,name}``, explicit ``versions`` lists, and
``ranges`` of type ECOSYSTEM or SEMVER with ``introduced``/``fixed``/``last_affected``/``limit`` events.
Withdrawn records are skipped. GIT ranges are ignored (they need commit graphs). Version ordering:
PyPI uses PEP 440 (packaging), npm uses SemVer 2.0 precedence, NuGet uses NuGet's normalised 4-part order.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from functools import cmp_to_key
from pathlib import Path

ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm", "nuget": "NuGet"}


def _norm_name(eco: str, name: str) -> str:
    if eco == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if eco == "NuGet":
        return name.lower()
    return name


# ---------------------------------------------------------------- version ordering
def _semver_key(v: str):
    v = v.split("+", 1)[0]
    core, _, pre = v.partition("-")
    nums = [int(x) if x.isdigit() else 0 for x in (core.split(".") + ["0", "0", "0"])[:3]]
    if not pre:
        return (nums, 1, [])
    ids = [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")]
    return (nums, 0, ids)


def _nuget_key(v: str):
    v = v.split("+", 1)[0].lower()
    core, _, pre = v.partition("-")
    nums = [int(x) if x.isdigit() else 0 for x in (core.split(".") + ["0"] * 4)[:4]]
    if not pre:
        return (nums, 1, [])
    return (nums, 0, [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")])


def version_key(eco: str):
    if eco == "PyPI":
        from packaging.version import InvalidVersion, Version

        def k(v: str):
            try:
                return (1, Version(v))
            except InvalidVersion:
                return (0, v)
        return k
    return _nuget_key if eco == "NuGet" else _semver_key


def _cmp(key, a: str, b: str) -> int:
    ka, kb = key(a), key(b)
    return (ka > kb) - (ka < kb)


def affected(eco: str, version: str, aff: dict) -> bool:
    if version in (aff.get("versions") or []):
        return True
    key = version_key(eco)
    for rng in aff.get("ranges") or []:
        if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        events = rng.get("events") or []
        limits = [ev["limit"] for ev in events if "limit" in ev and ev["limit"] != "*"]
        if any(_cmp(key, version, lim) >= 0 for lim in limits):
            continue

        def order(x: dict, y: dict) -> int:
            vx, vy = _ev_ver(x), _ev_ver(y)
            if vx == vy:
                return 0
            if vx == "0":
                return -1
            if vy == "0":
                return 1
            return _cmp(key, vx, vy)

        # OSV schema evaluation: walk events in version order; introduced opens, fixed/last_affected close.
        inside = False
        for ev in sorted((e for e in events if "limit" not in e), key=cmp_to_key(order)):
            if "introduced" in ev:
                if ev["introduced"] == "0" or _cmp(key, version, ev["introduced"]) >= 0:
                    inside = True
            elif "fixed" in ev:
                if _cmp(key, version, ev["fixed"]) >= 0:
                    inside = False
            elif "last_affected" in ev:
                if _cmp(key, version, ev["last_affected"]) > 0:
                    inside = False
        if inside:
            return True
    return False


def _ev_ver(ev: dict) -> str:
    for k in ("introduced", "fixed", "last_affected", "limit"):
        if k in ev:
            return ev[k]
    return "0"


# ---------------------------------------------------------------- inputs
def identities(inv: dict) -> list[dict]:
    out, seen = [], set()
    for src in inv.get("lock_sources", []):
        eco = ECOSYSTEMS.get(src.get("ecosystem"))
        for p in src.get("packages") or []:
            k = (eco, _norm_name(eco, p["name"]), p["version"])
            if eco and k not in seen:
                seen.add(k)
                out.append({"ecosystem": eco, "name": p["name"], "version": p["version"],
                            "sources": [src.get("path")]})
            elif eco:
                next(i for i in out if (i["ecosystem"], _norm_name(eco, i["name"]), i["version"]) == k)[
                    "sources"].append(src.get("path"))
    for p in (inv.get("product_runtime_closure") or {}).get("packages", []):
        v = p.get("installed_version") or p.get("locked_version")
        k = ("PyPI", _norm_name("PyPI", p["name"]), v)
        if k not in seen:
            seen.add(k)
            out.append({"ecosystem": "PyPI", "name": p["name"], "version": v,
                        "sources": ["product_runtime_closure"]})
    return out


def load_osv(osv_dir: Path) -> dict[str, dict[str, list[dict]]]:
    index: dict[str, dict[str, list[dict]]] = {e: {} for e in ECOSYSTEMS.values()}
    for eco in ECOSYSTEMS.values():
        d = osv_dir / eco
        if not d.is_dir():
            continue
        for f in d.rglob("*.json"):
            try:
                rec = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if rec.get("withdrawn"):
                continue
            for aff in rec.get("affected") or []:
                pk = aff.get("package") or {}
                if pk.get("ecosystem") != eco:
                    continue
                index[eco].setdefault(_norm_name(eco, pk.get("name", "")), []).append({"rec": rec, "aff": aff})
    return index


def match(ids: list[dict], index: dict) -> dict:
    findings, coverage = [], {}
    for eco in ECOSYSTEMS.values():
        n_ids = sum(1 for i in ids if i["ecosystem"] == eco)
        n_records = len({e["rec"]["id"] for v in index[eco].values() for e in v})
        coverage[eco] = {"identities": n_ids, "advisory_records_loaded": n_records,
                         "status": "CHECKED" if n_records else "NOT_VERIFIED (no dataset)"}
    for i in ids:
        eco = i["ecosystem"]
        if coverage[eco]["status"] != "CHECKED":
            continue
        for e in index[eco].get(_norm_name(eco, i["name"]), []):
            if affected(eco, i["version"], e["aff"]):
                r = e["rec"]
                findings.append({"ecosystem": eco, "name": i["name"], "version": i["version"],
                                 "sources": i["sources"], "id": r["id"], "aliases": r.get("aliases", []),
                                 "summary": (r.get("summary") or "")[:200], "modified": r.get("modified"),
                                 "severity": r.get("severity", []),
                                 "fixed": sorted({ev["fixed"] for rg in e["aff"].get("ranges") or []
                                                  for ev in rg.get("events", []) if "fixed" in ev})})
    return {"coverage": coverage, "findings": sorted(findings, key=lambda f: (f["ecosystem"], f["name"], f["id"])),
            "affected_identities": len({(f["ecosystem"], f["name"], f["version"]) for f in findings}),
            "advisory_matches": len(findings)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--inventory", required=True)
    ap.add_argument("--osv-dir", required=True)
    ap.add_argument("--dataset-note", default="")
    a = ap.parse_args(argv)
    ids = identities(json.loads(Path(a.inventory).read_text()))
    res = match(ids, load_osv(Path(a.osv_dir)))
    res = {"schema": "veritrace.f0402.osv-offline-match/v1", "dataset_note": a.dataset_note,
           "identities_total": len(ids), **res}
    json.dump(res, sys.stdout, indent=1, sort_keys=True)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())

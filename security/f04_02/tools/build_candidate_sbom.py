#!/usr/bin/env python3
"""CycloneDX 1.5 SBOM for the F04.02 product runtime lock CANDIDATE (byte-reproducible, offline).

Components come only from security/f04_02/locks/product-runtime.candidate.lock. Each component records its
exact version, purl, the number of sha256 file pins and the SHA-256 of the sorted pin list (so a consumer can
check that its lock carries the same pin set). No vulnerability data is embedded: advisory status lives in
docs/security/F04.02/F04.02_DEPENDENCY_ASSESSMENT.json, with its own coverage limits.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import uuid
from pathlib import Path

HEAD = re.compile(r"^([a-z0-9][a-z0-9._-]*)==(\S+)")


def parse(lock: Path) -> list[dict]:
    out, cur = [], None
    for line in lock.read_text().splitlines():
        m = HEAD.match(line)
        if m:
            cur = {"name": m.group(1), "version": m.group(2), "pins": [], "source": None}
            out.append(cur)
        elif cur is not None:
            s = line.strip()
            if s.startswith("--hash=sha256:"):
                cur["pins"].append(s.split(":", 1)[1].rstrip(" \\"))
            elif s.startswith("# source:"):
                cur["source"] = s[len("# source:"):].strip()
    return out


def build(lock: Path, timestamp: str) -> dict:
    comps = []
    for e in sorted(parse(lock), key=lambda x: x["name"]):
        purl = f"pkg:pypi/{e['name']}@{e['version']}"
        comps.append({
            "type": "library", "bom-ref": purl, "name": e["name"], "version": e["version"], "purl": purl,
            "properties": [
                {"name": "veritrace:lock:sha256-file-pins", "value": str(len(e["pins"]))},
                {"name": "veritrace:lock:pin-set-sha256",
                 "value": hashlib.sha256("\n".join(sorted(e["pins"])).encode()).hexdigest()},
                {"name": "veritrace:lock:source", "value": e["source"] or ""},
            ]})
    lock_sha = hashlib.sha256(lock.read_bytes()).hexdigest()
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'veritrace:f0402:runtime-candidate:' + lock_sha)}",
        "metadata": {
            "timestamp": timestamp,
            "component": {"type": "application", "bom-ref": "veritrace-product-runtime-candidate",
                          "name": "VERITRACE product runtime (F04.02 lock candidate)", "version": "candidate"},
            "properties": [{"name": "veritrace:lock:path", "value": "security/f04_02/locks/product-runtime.candidate.lock"},
                           {"name": "veritrace:lock:sha256", "value": lock_sha},
                           {"name": "veritrace:status", "value": "CANDIDATE - not installed, not adopted"}]},
        "components": comps,
        "dependencies": [{"ref": "veritrace-product-runtime-candidate", "dependsOn": [c["bom-ref"] for c in comps]}],
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", required=True)
    ap.add_argument("--timestamp", default="2026-12-08T00:00:00Z")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    Path(a.out).write_text(json.dumps(build(Path(a.lock), a.timestamp), indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

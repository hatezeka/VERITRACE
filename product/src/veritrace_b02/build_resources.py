"""Build derived lookup resources from pinned, digest-verified sources.

* ``resources/icann_tlds.json`` (tracked): top-level labels of the ICANN section of the Public Suffix List
  snapshot shipped in the pinned ``publicsuffixlist`` 1.1.2.20261205 wheel (PSL is MPL-2.0). Only label
  strings are kept. The wheel is read as a zip archive; none of its code is imported or executed.
* ``<data>/derived/attack_gazetteer.json`` (NOT tracked): names, aliases and lifecycle status of ATT&CK
  Enterprise 20.1 groups, software, campaigns, techniques and tactics. ATT&CK licence: the MITRE notice in
  ``data/raw/attack/LICENSE.txt`` must accompany copies.

Usage: python -m veritrace_b02.build_resources --data-dir data
"""
from __future__ import annotations

import argparse
import json
import zipfile
from pathlib import Path

from .acquire import sha256_file
from .sources import ARTIFACTS

RES = Path(__file__).parent / "resources"
PSL = "psl/publicsuffixlist-1.1.2.20261205-py3-none-any.whl"
ATTACK = "attack/enterprise-attack-20.1.json"


def _verified(data_dir: Path, name: str) -> Path:
    p = data_dir / "raw" / name
    d = sha256_file(p)
    if d != ARTIFACTS[name].sha256:
        raise RuntimeError(f"{name}: digest mismatch {d}")
    return p


def build_tlds(data_dir: Path) -> dict:
    p = _verified(data_dir, PSL)
    with zipfile.ZipFile(p) as z:
        info = z.getinfo("publicsuffixlist/public_suffix_list.dat")
        if info.file_size > 2 * 1024**2:
            raise RuntimeError("unexpected PSL size")
        text = z.read(info).decode("utf-8")
    section, tlds = None, set()
    for line in text.splitlines():
        if "===BEGIN ICANN DOMAINS===" in line:
            section = "icann"
        elif "===END ICANN DOMAINS===" in line:
            section = None
        elif section == "icann" and line and not line.startswith("//"):
            label = line.strip().lstrip("!*.").split(".")[-1]
            tlds.add(label.encode("idna").decode("ascii") if not label.isascii() else label.lower())
    out = {"source": ARTIFACTS[PSL].url, "sourceSha256": ARTIFACTS[PSL].sha256,
           "section": "ICANN", "licence": "MPL-2.0 (Public Suffix List)", "count": len(tlds),
           "tlds": sorted(tlds)}
    RES.mkdir(exist_ok=True)
    (RES / "icann_tlds.json").write_text(json.dumps(out, indent=0, sort_keys=True) + "\n")
    return {"tlds": len(tlds)}


TYPE_MAP = {"intrusion-set": "THREAT_ACTOR", "malware": "MALWARE", "tool": "TOOL",
            "campaign": "CAMPAIGN", "attack-pattern": "ATTACK_TECHNIQUE", "x-mitre-tactic": "ATTACK_TACTIC"}


def attack_external_id(o: dict) -> str | None:
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id")
    return None


def build_gazetteer(data_dir: Path) -> dict:
    p = _verified(data_dir, ATTACK)
    bundle = json.loads(p.read_text(encoding="utf-8"))
    entries = []
    for o in bundle["objects"]:
        t = TYPE_MAP.get(o.get("type"))
        if not t:
            continue
        ext = attack_external_id(o)
        if not ext:
            continue
        status = "REVOKED" if o.get("revoked") else "DEPRECATED" if o.get("x_mitre_deprecated") else "ACTIVE"
        names = [o.get("name", "")]
        names += o.get("aliases", []) + o.get("x_mitre_aliases", [])
        seen, uniq = set(), []
        for n in names:
            n = (n or "").strip()
            if n and n not in seen:
                seen.add(n)
                uniq.append(n)
        entries.append({"id": ext, "stixId": o["id"], "type": t, "name": o.get("name"), "names": uniq,
                        "status": status})
    out = {"source": ARTIFACTS[ATTACK].url, "sourceSha256": ARTIFACTS[ATTACK].sha256,
           "release": "ATT&CK Enterprise 20.1", "licenceNotice": "(c) The MITRE Corporation. This work is "
           "reproduced and distributed with the permission of The MITRE Corporation.",
           "entries": sorted(entries, key=lambda e: e["id"])}
    dst = data_dir / "derived" / "attack_gazetteer.json"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(json.dumps(out, sort_keys=True))
    return {"entries": len(entries), "path": str(dst), "sha256": sha256_file(dst)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", type=Path, default=Path("data"))
    a = ap.parse_args(argv)
    print(json.dumps({"tld": build_tlds(a.data_dir), "gazetteer": build_gazetteer(a.data_dir)}))


if __name__ == "__main__":
    main()

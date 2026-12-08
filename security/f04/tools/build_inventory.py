"""Build F04_DEPENDENCY_INVENTORY.json and two CycloneDX 1.5 SBOMs, offline and reproducibly.

Every lock file is read with ``git show <commit>:<path>`` from its published commit (read-only; no other branch or
working tree is modified). Runtime facts are observed in this workspace. Nothing is fetched from the network.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from vt_f04 import inventory as inv  # noqa: E402

PY_LOCKS = [
    # (component, owner, commit, path, role)
    ("C mathematical engines", "F01", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/requirements.txt", "runtime"),
    ("C mathematical engines", "F01", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/requirements-dev.txt", "dev"),
    ("C02 engine", "F01", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/c02/requirements.txt", "runtime"),
    ("C03 engine", "F01", "abc5b7a4b4e5594502e04742524b4d075ae79ffb", "prototypes/mathematical-engines/c03/requirements.txt", "runtime"),
    ("B01 ML", "F02/B01", "800250447c86967e711d4b4567a7fdda19d49846", "prototypes/artificial-intelligence/b01-ml/requirements.lock", "runtime"),
    ("B01 ML", "F02/B01", "800250447c86967e711d4b4567a7fdda19d49846", "prototypes/artificial-intelligence/b01-ml/requirements-dev.lock", "dev"),
    ("B02 NLP", "F02/B02", "0326e45d7c8f8890481ac0e22102191027b1074c", "prototypes/artificial-intelligence/b02-nlp/requirements-dev.lock", "dev"),
    ("B03 LLM/RAG", "F02/B03", "8f69be1a5da6fe73ef46114d6f62912f1ac5cae9", "prototypes/artificial-intelligence/b03-llm-rag/requirements-dev.lock", "dev"),
    ("B03 LLM/RAG runtime", "F02/B03", "8f69be1a5da6fe73ef46114d6f62912f1ac5cae9", "prototypes/artificial-intelligence/b03-llm-rag/runtime-llm.lock", "runtime"),
    ("D01 scientific validation", "D01", "d9cf9f6be93987403505fb8195ddc8d611214b82", "prototypes/validation/scientific/requirements.lock", "runtime"),
    ("D01 scientific validation", "D01", "d9cf9f6be93987403505fb8195ddc8d611214b82", "prototypes/validation/scientific/requirements-dev.lock", "dev"),
    ("D02 black-box validation", "D02", "a5db5bdf5f2714149a639dceedc87f16fea3ce04", "prototypes/validation/black-box/requirements.lock", "runtime"),
    ("D02 black-box validation", "D02", "a5db5bdf5f2714149a639dceedc87f16fea3ce04", "prototypes/validation/black-box/requirements-dev.lock", "dev"),
    ("D03 security/performance validation", "D03", "3339d8b9a01c52b6d999aaa2bf4568354d331b83", "prototypes/validation/security-performance/requirements.lock", "runtime"),
    ("D03 security/performance validation", "D03", "3339d8b9a01c52b6d999aaa2bf4568354d331b83", "prototypes/validation/security-performance/requirements-dev.lock", "dev"),
]
NPM_LOCKS = [
    ("A frontend (React)", "Frontend/A", "25e2f4cb1f4e4f5a7f584fdad79c97e4aef4a8e4", "prototypes/frontend/package-lock.json"),
    ("Compellio Asset Explorer (audited local build)", "Codex Local / infrastructure", "b70c1af0ba56bfada13df6faade7bfa9e3a850ef",
     "infrastructure/compellio/native-lab/explorer-packages.lock.json"),
]
NUGET_LOCKS = [
    ("Compellio Registry DCAP.Web 341ddd7a", "Codex Local / upstream", "b70c1af0ba56bfada13df6faade7bfa9e3a850ef",
     "infrastructure/compellio/native-lab/registry-packages.lock.json"),
    ("BCBCTI 0670c345", "Codex Local / upstream", "b70c1af0ba56bfada13df6faade7bfa9e3a850ef",
     "infrastructure/compellio/native-lab/bcbcti-packages.lock.json"),
]


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def npm_entries(text: str) -> list[dict]:
    doc = json.loads(text)
    pk = doc.get("packages") or {}
    root = pk.get("", {})
    direct = set(root.get("dependencies", {})) | set(root.get("devDependencies", {}))
    out = []
    for path, meta in pk.items():
        if not path:
            continue
        name = path.split("node_modules/")[-1]
        nested = path.count("node_modules/") > 1
        out.append({"name": name, "version": meta.get("version"), "integrity_sha512": bool(meta.get("integrity")),
                    "dev": bool(meta.get("dev")), "optional": bool(meta.get("optional")),
                    "scope": "direct" if (name in direct and not nested) else "transitive",
                    "resolved_host": (re.match(r"https?://([^/]+)", meta.get("resolved", "")) or [None, None])[1]})
    return out


def nuget_entries(text: str) -> list[dict]:
    doc = json.loads(text)
    out = {}
    for _fw, pkgs in (doc.get("dependencies") or {}).items():
        for name, meta in pkgs.items():
            out[name] = {"name": name, "version": meta.get("resolved"), "scope": meta.get("type", "").lower() or None,
                         "content_hash_sha512": bool(meta.get("contentHash"))}
    return sorted(out.values(), key=lambda e: e["name"].lower())


def _models(repo: Path) -> dict:
    commit = "8f69be1a5da6fe73ef46114d6f62912f1ac5cae9"
    path = "docs/cloud/package-b/b03/B03_01_RESULTS.json"
    doc = json.loads(inv.git_show(repo, commit, path))
    found = []

    def walk(o):
        if isinstance(o, dict):
            if {"repository", "revision", "sha256"} <= set(o):
                found.append({k: o.get(k) for k in ("repository", "revision", "file", "bytes", "sha256", "licence", "role")})
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(doc)
    return {"status": "DECLARED_AND_PINNED_BY_B03_WEIGHTS_NOT_IN_REPOSITORY",
            "source": f"{commit}:{path}", "models": found,
            "tokenizers": "Embedded in each GGUF file (no separate tokenizer artifact); covered by the file SHA-256.",
            "runtime": "llama-cpp-python 0.3.38 (B03 runtime-llm.lock, vendors llama.cpp) via `python -m llama_cpp.server`",
            "f04_verification": "NOT_RE_HASHED: weights are not in the repository or this workspace; digests are B03's "
                                "recorded values (B03 states sha256sum -c re-verification at acquisition and before each run).",
            "superseded_note": "B03_DATASET_AND_MODEL_QUALIFICATION.json (earlier B03 phase) recorded models UNAVAILABLE; "
                               "B03.01 later acquired the two pinned models above."}


def observe_runtime() -> dict:
    from cryptography.hazmat.backends.openssl.backend import backend
    import ssl
    pg = subprocess.run(["/usr/lib/postgresql/16/bin/postgres", "--version"], capture_output=True, text=True).stdout.strip()
    node = subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip()
    return {"python": platform.python_version(), "postgresql_server_binaries": pg,
            "openssl_in_cryptography_wheel": backend.openssl_version_text(), "openssl_python_ssl_module": ssl.OPENSSL_VERSION,
            "node": node, "os": platform.platform()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--baseline", required=True)
    ap.add_argument("--timestamp", required=True)
    ap.add_argument("--out-dir", type=Path, required=True)
    a = ap.parse_args()
    repo, out = a.repo, a.out_dir
    lock_text = inv.git_show(repo, a.baseline, "product/requirements.lock")
    direct = [(l.split("==")[0].strip(), l.split("==")[1].strip()) for l in lock_text.splitlines()
              if "==" in l and not l.lstrip().startswith("#")]
    closure = inv.resolve_closure(direct)

    sources, ecosystems = [], {"pypi": {}, "npm": {}, "nuget": {}}
    sources.append({"component": "VERITRACE product (MEC04.02)", "owner": "Master Engineering", "ecosystem": "pypi",
                    "commit": a.baseline, "path": "product/requirements.lock", "role": "runtime+test",
                    "lock_sha256": sha256(lock_text), "entries": len(direct),
                    "hash_pinned_entries": 0, "provenance_limitations": [
                        "Exact versions but no --hash pins: installation is not integrity-pinned.",
                        "Lock records the MEC03 workspace environment, not a resolved install from an index.",
                        "Declared target stack (fastapi, sqlalchemy, alembic, psycopg, rfc8785, cryptography 51.0.1) is not "
                        "installed (DEV-MEC03-1..6)."]})
    for comp, owner, commit, path, role in PY_LOCKS:
        text = inv.git_show(repo, commit, path)
        if text is None:
            sources.append({"component": comp, "owner": owner, "ecosystem": "pypi", "commit": commit, "path": path,
                            "status": "NOT_READABLE"})
            continue
        ents = inv.parse_requirements_lock(text)
        sources.append({"component": comp, "owner": owner, "ecosystem": "pypi", "commit": commit, "path": path, "role": role,
                        "lock_sha256": sha256(text), "entries": len(ents),
                        "hash_pinned_entries": sum(1 for e in ents if e["hashes"]),
                        "packages": [{"name": e["name"], "version": e["version"], "hash_pins": e["hashes"],
                                      "annotated_via": e["via"][:3], "scope": e["scope"]} for e in ents]})
        for e in ents:
            ecosystems["pypi"].setdefault((e["name"], e["version"]), set()).add(comp)
    for comp, owner, commit, path in NPM_LOCKS:
        text = inv.git_show(repo, commit, path)
        ents = npm_entries(text)
        sources.append({"component": comp, "owner": owner, "ecosystem": "npm", "commit": commit, "path": path,
                        "lock_sha256": sha256(text), "entries": len(ents),
                        "direct_entries": sum(1 for e in ents if e["scope"] == "direct"),
                        "entries_without_integrity": sorted(f"{e['name']}@{e['version']}" for e in ents if not e["integrity_sha512"]),
                        "packages": ents})
        for e in ents:
            ecosystems["npm"].setdefault((e["name"], e["version"]), set()).add(comp)
    for comp, owner, commit, path in NUGET_LOCKS:
        text = inv.git_show(repo, commit, path)
        ents = nuget_entries(text)
        sources.append({"component": comp, "owner": owner, "ecosystem": "nuget", "commit": commit, "path": path,
                        "lock_sha256": sha256(text), "entries": len(ents),
                        "direct_entries": sum(1 for e in ents if e["scope"] == "direct"),
                        "entries_without_content_hash": [e["name"] for e in ents if not e["content_hash_sha512"]],
                        "packages": ents})
        for e in ents:
            ecosystems["nuget"].setdefault((e["name"], e["version"]), set()).add(comp)

    image_lock = json.loads(inv.git_show(repo, a.baseline, "infrastructure/compellio/config/image-lock.json"))
    images = [{"name": i.get("name"), "registry": i.get("registry"), "digest": i.get("digest"),
               "source_revision": i.get("revision"), "classification": i.get("classification"),
               "deployment_approved": i.get("deploymentApproved"), "layers": len(i.get("layers") or [])}
              for i in image_lock.get("images", [])]
    toolchains = {}
    for p in ("infrastructure/compellio/native-lab/toolchain.json", "infrastructure/compellio/native-lab/integrated-toolchain.json",
              "infrastructure/compellio/linux-lab/linux-toolchain.json"):
        toolchains[p] = json.loads(inv.git_show(repo, a.baseline, p))
    native = {
        "observed_in_f04_workspace": observe_runtime(),
        "declared_compellio_runtime": {
            "registry": {"repo": "https://github.com/compellio/DCAP.Web", "commit": "341ddd7a9b171c89b0411ce63199cb0b41623379",
                         "framework": "net8.0", "sdk_pinned": "8.0.428 (runtime 8.0.34)"},
            "bcbcti": {"repo": "https://github.com/compellio/bcbcti", "commit": "0670c345a2ebb01cdeb5ce041bb587f8a0d63871",
                       "framework": "net10.0", "sdk_pinned": "10.0.404 (runtime 10.0.15)"},
            "asset_explorer": {"repo": "https://github.com/compellio/dcap-asset-explorer",
                               "commit": "02bebaa65129338f59dc2b3f29464188606c0636", "node": "v24.23.0"},
            "anvil": {"repo": "https://github.com/foundry-rs/foundry", "tag": "v1.5.1",
                      "commit": "b0a9dd9ceda36f63e2326ce530c10e6916f4b8a2",
                      "windows_zip_sha256": toolchains["infrastructure/compellio/native-lab/toolchain.json"]["tools"]["foundry"]["digest"]},
            "dotnet_8_support_note": "Existing P03.08 obligation: .NET 8 is approved for the isolated lab only; supported-runtime "
                                     "migration remains a security obligation (not re-assessed by F04)."},
        "container_images": images,
        "models_and_tokenizers": _models(repo),
    }

    product_rows = [{k: r.get(k) for k in ("name", "scope", "depth", "required_by", "declared_spec", "locked_version",
                                           "installed_version", "status", "license", "record_sha256", "purl")}
                    | {"shadowed_copies": r.get("shadowed_copies", [])} for r in closure]
    inventory = {
        "schema": "veritrace.f04.dependency-inventory/v1",
        "generated_at": a.timestamp,
        "baseline_commit": a.baseline,
        "generator": "security/f04/tools/build_inventory.py (offline; git show; importlib.metadata)",
        "product_runtime_closure": {"source": "installed distributions resolved in import order", "packages": product_rows,
                                    "direct": sum(1 for r in closure if r["scope"] == "direct"),
                                    "transitive": sum(1 for r in closure if r["scope"] == "transitive")},
        "lock_sources": sources,
        "unique_identities": {k: len(v) for k, v in ecosystems.items()},
        "native_and_external": native,
        "provenance_limitations": [
            "Product lock has no hash pins; research and D-package locks are hash-pinned (see per-source counts).",
            "Shadowed duplicate distributions exist in this workspace (e.g. system cryptography 41.0.7, PyJWT 2.7.0, "
            "click 8.1.6, packaging 24.0, idna 3.19 under /usr/lib/python3/dist-packages); import order selects the "
            "locked versions, but a changed sys.path would load the older copies.",
            "Container images are digest-pinned but classified OCI_LABEL_ONLY or attestation-unverified; none is "
            "deployment-approved.",
            "npm and NuGet identities come from lock files only; F04 could not query their advisory databases.",
            "OpenSSL inside the cryptography wheel is statically linked; its version is observed, not lock-declared."],
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "F04_DEPENDENCY_INVENTORY.json").write_text(json.dumps(inventory, indent=2, sort_keys=True, default=list) + "\n")

    # CycloneDX: product runtime closure (installed, with RECORD hashes)
    comps = []
    purl_of = {r["name"]: r["purl"] for r in closure if r.get("purl")}
    for r in closure:
        if not r.get("purl"):
            continue
        comps.append({"bom_ref": r["purl"], "name": r["name"], "version": r["installed_version"], "purl": r["purl"],
                      "license": r.get("license"), "record_sha256": r.get("record_sha256"), "scope": r["scope"],
                      "required_by": [purl_of[p] for p in r["required_by"] if p in purl_of],
                      "properties": {"scope": r["scope"], "lock_status": r["status"],
                                     "shadowed_copies": len(r.get("shadowed_copies", []))}})
    comps.append({"bom_ref": "pkg:generic/openssl@" + native["observed_in_f04_workspace"]["openssl_in_cryptography_wheel"].split()[1],
                  "name": "openssl (statically linked in cryptography wheel)",
                  "version": native["observed_in_f04_workspace"]["openssl_in_cryptography_wheel"].split()[1],
                  "purl": "pkg:generic/openssl@" + native["observed_in_f04_workspace"]["openssl_in_cryptography_wheel"].split()[1],
                  "scope": "transitive", "required_by": [purl_of["cryptography"]], "properties": {"observed": "runtime"}})
    pgv = native["observed_in_f04_workspace"]["postgresql_server_binaries"].split()[2]
    comps.append({"bom_ref": f"pkg:generic/postgresql@{pgv}", "name": "postgresql server (laboratory)", "version": pgv,
                  "purl": f"pkg:generic/postgresql@{pgv}", "scope": "direct", "cdx_type": "application",
                  "properties": {"observed": "workspace binaries", "note": "environment-provided, not locked"}})
    sbom = inv.cyclonedx(comps, name="veritrace-product", version=a.baseline, timestamp=a.timestamp, serial_seed=a.baseline)
    (out / "F04_SBOM_PRODUCT_RUNTIME.cdx.json").write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n")

    # CycloneDX: repository aggregate from locks (identities only)
    agg = []
    for eco, ids in ecosystems.items():
        for (name, ver), comps_using in sorted(ids.items(), key=lambda kv: (kv[0][0].lower(), str(kv[0][1]))):
            purl = f"pkg:{eco}/{name}@{ver}" if eco != "npm" or not name.startswith("@") else \
                f"pkg:npm/{name.replace('@', '%40', 1)}@{ver}"
            agg.append({"bom_ref": purl, "name": name, "version": ver, "purl": purl,
                        "properties": {"used_by": "; ".join(sorted(comps_using))}})
    for img in images:
        if not img["digest"]:
            img["digest_status"] = "NO_DIGEST_RECORDED"
            agg.append({"bom_ref": f"oci-unpinned:{img['name']}", "name": img["name"] or "unnamed", "version": "UNPINNED",
                        "cdx_type": "container", "properties": {"classification": img["classification"],
                                                                "digest": "NOT_RECORDED"}})
            continue
        agg.append({"bom_ref": f"pkg:oci/{img['name'].split('/')[-1].split(':')[0]}@{img['digest']}", "name": img["name"],
                    "version": img["digest"], "cdx_type": "container",
                    "purl": f"pkg:oci/{img['name'].split('/')[-1].split(':')[0]}@{img['digest'].replace(':', '%3A')}",
                    "properties": {"classification": img["classification"], "deployment_approved": img["deployment_approved"]}})
    sbom2 = inv.cyclonedx(agg, name="veritrace-repository-locks", version=a.baseline, timestamp=a.timestamp,
                          serial_seed="aggregate:" + a.baseline)
    sbom2["dependencies"] = []
    (out / "F04_SBOM_REPOSITORY_AGGREGATE.cdx.json").write_text(json.dumps(sbom2, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"product_closure": len(closure), "sources": len(sources), "unique": inventory["unique_identities"],
                      "images": len(images), "aggregate_components": len(agg)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

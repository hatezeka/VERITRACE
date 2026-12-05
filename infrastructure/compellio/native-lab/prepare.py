"""Acquire and verify pinned inputs for the VERITRACE Windows-native lab."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[3]
MANIFEST = json.loads(Path(__file__).with_name("toolchain.json").read_text(encoding="utf-8"))
WORK = ROOT / MANIFEST["workspace"]
CHUNK_SIZE = 1024 * 1024
DISK_FLOOR = MANIFEST["thresholds"]["diskGiB"] * 1024**3


def lab_path(path):
    """Keep working paths inside the workspace and reject Windows junctions."""
    path = Path(os.path.abspath(path))
    for part in reversed([path, *path.parents[:len(path.parts) - len(ROOT.parts)]]):
        part.relative_to(ROOT)
        if part.exists() or part.is_symlink():
            if part.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError(f"Reparse point in lab path: {part}")
    return path


def save_json(path, value):
    path = lab_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def digest(path, algorithm):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def evidence_bytes(path):
    """Use the preserved capture when replaying sanitized evidence on its originating host."""
    path = lab_path(path)
    data = path.read_bytes()
    relative = path.relative_to(ROOT)
    if relative.parts[:2] == ("docs", "evidence") and b"REDACTED_PROFILE" in data:
        original = ROOT / "docs/evidence/private/GIT.01-originals" / relative
        if original.is_file():
            return lab_path(original).read_bytes()
    return data


def disk_reserve(required_bytes):
    free = shutil.disk_usage(ROOT).free
    if free - required_bytes < DISK_FLOOR:
        raise RuntimeError(f"Disk floor would be crossed: free={free}, pending={required_bytes}")
    return free


def download(tool, download_directory=WORK / "downloads"):
    folder = lab_path(download_directory)
    folder.mkdir(parents=True, exist_ok=True)
    archive = lab_path(folder / tool["name"])
    started = time.perf_counter()
    if not archive.is_file():
        disk_reserve(tool["bytes"])
        partial = archive.with_name(archive.name + "." + uuid.uuid4().hex + ".partial")
        request = urllib.request.Request(tool["url"], headers={
            "User-Agent": "VERITRACE-native-toolchain/1",
            "Accept-Encoding": "identity",
        })
        total = 0
        hasher = hashlib.new(tool["algorithm"])
        with urllib.request.urlopen(request, timeout=35) as response, partial.open("xb") as output:
            if not response.geturl().startswith("https://"):
                raise RuntimeError("Artifact download did not stay on HTTPS")
            for chunk in iter(lambda: response.read(CHUNK_SIZE), b""):
                total += len(chunk)
                if total > tool["bytes"]:
                    raise RuntimeError(f"Size mismatch for {archive.name}: larger than {tool['bytes']}")
                hasher.update(chunk)
                output.write(chunk)
        if total != tool["bytes"] or hasher.hexdigest() != tool["digest"]:
            raise RuntimeError(f"Official size or {tool['algorithm']} mismatch for {archive.name}")
        partial.replace(archive)
    size = archive.stat().st_size
    actual = digest(archive, tool["algorithm"])
    if size != tool["bytes"] or actual != tool["digest"]:
        raise RuntimeError(f"Official size or {tool['algorithm']} mismatch for {archive.name}")
    return archive, {
        "archive": archive.name, "url": tool["url"], "bytes": size,
        "algorithm": tool["algorithm"], "digest": actual, "verified": True,
        "elapsedSeconds": round(time.perf_counter() - started, 3),
    }


def extract_checked(archive, destination, selected=None):
    """Extract a verified archive without accepting traversal, device or link entries."""
    destination = lab_path(destination)
    marker = destination / ".verified-archive.json"
    if marker.is_file() and json.loads(marker.read_text(encoding="utf-8"))["sha256"] == digest(archive, "sha256"):
        return json.loads(marker.read_text(encoding="utf-8"))
    if destination.exists():
        raise RuntimeError(f"Existing extraction without matching integrity record: {destination}")
    with ZipFile(archive) as contents:
        entries = {}
        for info in contents.infolist():
            name = info.filename.replace("\\", "/").rstrip("/")
            parts = name.split("/")
            if not name or any(part in ("", ".", "..") or ":" in part or
                               Path(part).is_reserved() or part.endswith((".", " "))
                               for part in parts):
                raise RuntimeError(f"Unsafe archive member in {archive.name}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise RuntimeError(f"Link entry in {archive.name}")
            key = name.casefold()
            if key in entries:
                raise RuntimeError(f"Duplicate Windows archive path in {archive.name}")
            entries[key] = info
        if selected:
            chosen = [info for key, info in entries.items() if key in selected and not info.is_dir()]
            if len(chosen) != len(selected):
                raise RuntimeError(f"Expected executable missing from {archive.name}")
        else:
            chosen = list(entries.values())
        unpacked = sum(info.file_size for info in chosen)
        disk_reserve(unpacked)
        destination.mkdir(parents=True)
        for info in chosen:
            target = lab_path(destination / info.filename)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with contents.open(info) as source, target.open("xb") as output:
                    shutil.copyfileobj(source, output, CHUNK_SIZE)
    record = {"sha256": digest(archive, "sha256"), "membersChecked": len(entries),
              "membersExtracted": len(chosen), "extractedBytes": unpacked}
    save_json(marker, record)
    return record


def acquire():
    for name, tool in MANIFEST["tools"].items():
        print(f"Acquiring {tool['name']} from its official release", flush=True)
        _, result = download(tool)
        save_json(WORK / "evidence" / f"{name}-archive.json", result)
        print(json.dumps(result), flush=True)


def attest():
    """Verify the release's signed Windows executable subjects against the ZIP."""
    import base64

    tool = MANIFEST["tools"]["foundry"]
    archive = lab_path(WORK / "downloads" / tool["name"])
    if archive.stat().st_size != tool["bytes"] or digest(archive, tool["algorithm"]) != tool["digest"]:
        raise RuntimeError("Foundry ZIP does not match the published size and checksum")
    pointer_request = urllib.request.Request(tool["releaseAttestation"], headers={"User-Agent": "VERITRACE-intake"})
    with urllib.request.urlopen(pointer_request, timeout=20) as response:
        pointer_data = response.read(2048)
    if hashlib.sha256(pointer_data).hexdigest() != tool["attestationPointerSha256"]:
        raise RuntimeError("Foundry release attestation pointer mismatch")
    pointer = pointer_data.decode("utf-8").strip()
    if pointer != tool["attestationPage"]:
        raise RuntimeError("Unexpected Foundry release attestation URL")
    bundle_request = urllib.request.Request(pointer + "/download", headers={"User-Agent": "VERITRACE-intake"})
    with urllib.request.urlopen(bundle_request, timeout=20) as response:
        bundle = json.loads(response.read(256 * 1024))
    statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"], validate=True))
    subjects = {Path(item["name"]).name: item["digest"]["sha256"] for item in statement["subject"]}
    expected_members = {"anvil.exe", "cast.exe", "chisel.exe", "forge.exe"}
    if set(subjects) != expected_members or len(statement["subject"]) != len(expected_members):
        raise RuntimeError("Unexpected signed Foundry subject list")
    evidence = lab_path(WORK / "evidence")
    evidence.mkdir(parents=True, exist_ok=True)
    bundle_path = evidence / "foundry-bundle.jsonl"
    bundle_path.write_text(json.dumps(bundle) + "\n", encoding="utf-8")
    gh = shutil.which("gh.exe")
    if not gh:
        raise RuntimeError("GitHub CLI is required to verify the release's published bundle")
    record = {"pointer": pointer, "bundleSha256": digest(bundle_path, "sha256"),
              "archiveSha256": tool["digest"], "memberSha256": subjects}
    with ZipFile(archive) as contents:
        if set(contents.namelist()) != expected_members or len(contents.infolist()) != len(expected_members):
            raise RuntimeError("The Foundry ZIP contains unexpected executable paths")
        for name, required in subjects.items():
            with contents.open(name) as stream:
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
            if actual != required:
                raise RuntimeError(f"Foundry signed subject hash mismatch for {name}")
        with tempfile.NamedTemporaryFile(prefix="foundry-verification-", suffix=".blob",
                                         delete=False, dir=evidence) as quarantine:
            temporary = Path(quarantine.name)
            with contents.open("anvil.exe") as stream:
                shutil.copyfileobj(stream, quarantine, CHUNK_SIZE)
    try:
        arguments = [gh, "attestation", "verify", str(temporary), "--bundle", str(bundle_path),
                     "--repo", "foundry-rs/foundry", "--source-ref", "refs/tags/v1.5.1",
                     "--format", "json"]
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=75)
        record["exitCode"] = result.returncode
        if result.returncode:
            record["error"] = result.stderr.strip()
        else:
            verified = json.loads(result.stdout)
            record["verifiedAttestations"] = len(verified)
            if not verified:
                raise RuntimeError("GitHub CLI returned no verified Foundry attestation")
    finally:
        temporary.unlink()
    save_json(evidence / "foundry-attestation.json", record)
    print(json.dumps(record), flush=True)
    if record["exitCode"]:
        raise RuntimeError("Foundry bundle verification failed")


def extract():
    for name, tool in MANIFEST["tools"].items():
        archive = lab_path(WORK / "downloads" / tool["name"])
        if archive.stat().st_size != tool["bytes"] or digest(archive, tool["algorithm"]) != tool["digest"]:
            raise RuntimeError(f"Intake mismatch for {archive.name}")
        if name == "foundry":
            evidence = json.loads((WORK / "evidence" / "foundry-attestation.json").read_text(encoding="utf-8"))
            if (evidence.get("archiveSha256") != tool["digest"] or evidence.get("exitCode") != 0 or
                    evidence.get("verifiedAttestations", 0) < 1):
                raise RuntimeError("Foundry executable extraction requires a verified release attestation")
        selected = {"anvil.exe"} if name == "foundry" else None
        result = extract_checked(archive, WORK / name, selected)
        print(json.dumps({"tool": name, **result}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("acquire", "attest", "extract"))
    args = parser.parse_args()
    if sys.platform != "win32" or os.environ.get("PROCESSOR_ARCHITECTURE") != "AMD64":
        raise SystemExit("The approved toolchain requires Windows x64")
    try:
        {"acquire": acquire, "attest": attest, "extract": extract}[args.action]()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, urllib.error.URLError) as error:
        print(f"Intake stopped: {error}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()

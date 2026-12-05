"""Scan candidate or staged VERITRACE files without emitting matched values."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zlib


ROOT = Path(__file__).resolve().parents[2]
RULES = {
    "GITHUB_TOKEN": r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b",
    "AI_PROVIDER_KEY": r"\b(?:sk-(?:proj-|svcacct-|ant-api\d{2}-)?[A-Za-z0-9_-]{30,}|AIza[A-Za-z0-9_-]{35})\b",
    "CLOUD_TOKEN": r"\b(?:(?:AKIA|ASIA)[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{24,})\b",
    "PRIVATE_KEY_PEM": r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----",
    "JWT": r"\beyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b",
    "AUTH_HEADER": r"\b(?:Bearer|Basic)\s+[A-Za-z0-9+/=_-]{16,}\b",
    "URI_CREDENTIALS": r"(?i)\b(?:postgres(?:ql)?|mysql|mssql|redis(?:s)?|mongodb(?:\+srv)?|https?|amqps?)://[^/\s:\"<>@]+:[^/\s\"<>@]+@",
    "WALLET_MATERIAL": r"(?im)(?:^\s*\(\d{1,2}\)\s*0x[0-9a-f]{64}\b|(?:private[_ -]?key|secret[_ -]?key)\s*[\"']?\s*[:=]\s*[\"']?(?:0x)?[0-9a-f]{64}\b)",
    "CREDENTIAL_ASSIGNMENT": r"""(?im)(?:^|[\s,{])(?:[A-Z0-9]+[_:-])?(?:api[_-]?key|secret(?:[_-]?key)?|pass(?:word|phrase)|pwd|token|mnemonic|client[_-]?secret)[\w:_.-]*\s*["']?\s*[:=]\s*["']?(?P<value>[^\s"'\x60,;}{<>()\[\]$\\]+)""",
    "WINDOWS_USER_PATH": r"(?i)\b[A-Z]:[/\\]+Users[/\\]+[^/\\\s\"':<>]+(?=[/\\]|[\"'\s]|$)",
    "LOCAL_PROFILE_PATH": r"(?i)(?:/(?:home|Users)/[^/\\\s\"':<>]+|\\AppData\\(?:Local|Roaming)\\)",
    "EMAIL_ADDRESS": r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b",
}
PATTERNS = {kind: re.compile(pattern) for kind, pattern in RULES.items()}
PLACEHOLDER = re.compile(
    r"(?i)^(?:null|none|true|false|empty|invalid|example|dummy|placeholder|synthetic|redacted|"
    r"missing|string|secret|private|public|required|hash|[A-Za-z]+Value|REPLACE[_A-Z0-9-]*|"
    r"Your[_A-Z0-9-]*|env[:_.][\w.:-]+|example[._-][\w.-]+)$"
)
BINARY_MEDIA = {".jpg", ".jpeg", ".png"}


def git(*args):
    result = subprocess.run(["git", "--no-optional-locks", *args], cwd=ROOT,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    return result.stdout


def names(*args):
    return sorted(set(git(*args).decode("utf-8").rstrip("\0").split("\0")) - {""})


def file_text(data):
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        decoded = data.decode(encoding)
    except UnicodeDecodeError:
        return None
    return decoded if "\0" not in decoded else None


def findings(source):
    for number, line in enumerate(source.splitlines(), start=1):
        for kind, pattern in PATTERNS.items():
            for occurrence in pattern.finditer(line):
                if kind == "CREDENTIAL_ASSIGNMENT" and PLACEHOLDER.fullmatch(occurrence["value"]):
                    continue
                yield {"line": number, "kind": kind}
                break


def review(staged):
    flags = ["--cached"] if staged else ["--cached", "--others", "--exclude-standard"]
    files = names("ls-files", "-z", *flags)
    inventory, alerts = [], []
    ignored = names("ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory")
    for path in files:
        source = ROOT / path
        if not staged and (source.is_symlink() or source.is_junction() or not source.is_file()):
            alerts.append({"path": path, "kind": "NON_REGULAR_PATH"})
            continue
        data = git("cat-file", "blob", ":" + path) if staged else source.read_bytes()
        parsed = file_text(data)
        fmt = "text" if parsed is not None else "visual" if source.suffix.lower() in BINARY_MEDIA else "binary"
        if fmt == "binary":
            alerts.append({"path": path, "kind": "UNREVIEWED_BINARY"})
        if parsed is not None:
            alerts.extend({"path": path, **hit} for hit in findings(parsed))
        inventory.append({"path": path, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                          "format": fmt, "estimatedCompressedBytes": len(zlib.compress(data, level=6))})
    return {"source": "git_index" if staged else "working_tree_candidates", "inventory": inventory,
            "files": len(inventory), "bytes": sum(row["bytes"] for row in inventory),
            "estimatedCompressedBytes": sum(row["estimatedCompressedBytes"] for row in inventory),
            "findings": alerts, "byCategory": dict(Counter(row["kind"] for row in alerts)),
            "ignoredGroups": ignored,
            "stagedModes": git("ls-files", "--stage", "-z").decode().split("\0")[:-1] if staged else []}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("--output", required=True, type=Path, help="Sanitized inventory JSON under the workspace")
    settings = parser.parse_args()
    path = settings.output.resolve()
    if not path.is_relative_to(ROOT):
        parser.error("Report destination must be inside the workspace")
    result = review(settings.staged)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: result[key] for key in ("source", "files", "bytes", "estimatedCompressedBytes", "byCategory")}))


if __name__ == "__main__":
    main()

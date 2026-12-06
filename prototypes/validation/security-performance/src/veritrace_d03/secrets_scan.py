"""SC-08 repository/configuration/report secrets checker.

* Never stores or prints a matched value: findings carry file, line, rule and a
  per-run salted HMAC fingerprint (12 hex chars) only.
* Synthetic D03 canaries are VERIFIED_SYNTHETIC; every other hit is a CANDIDATE
  that requires human review (it may be a false positive). Reviewed false
  positives are DISMISSED via an allowlist keyed by (path, rule).
* Detection is pattern based and NOT complete secret detection.
* Nothing is transmitted anywhere.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from pathlib import Path

CANARY_RE = re.compile(r"D03-CANARY-[0-9A-F]{16}")
RULES: list[tuple[str, re.Pattern, str]] = [
    ("SYNTHETIC_CANARY", CANARY_RE, "HIGH"),
    ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"), "HIGH"),
    ("CREDENTIAL_ASSIGNMENT", re.compile(
        r"(?i)\b([a-z0-9_]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)[a-z0-9_]*)"
        r"[\"']?\s*[:=]\s*[\"']?([^\s\"',;}]{8,})"), "MEDIUM"),
    ("HEX_256BIT_LITERAL", re.compile(r"\b0x[0-9a-fA-F]{64}\b"), "LOW"),
    ("BEARER_TOKEN", re.compile(r"(?i)\bauthorization\s*[:=]\s*[\"']?bearer\s+([A-Za-z0-9._~+/-]{16,})"), "MEDIUM"),
]
UNSAFE_CONFIG_RE = re.compile(
    r"(?i)[\"']?(verify_ssl|ssl_verify|tls_verify|verify_tls|check_hostname)[\"']?\s*[:=]\s*[\"']?(false|0|no)\b"
    r"|[\"']?(insecure|allow_insecure|disable_auth|skip_auth)[\"']?\s*[:=]\s*[\"']?(true|1|yes)\b")
PLACEHOLDER_RE = re.compile(r"^(\$\{.*|<.*>|\*+|REDACTED.*|\[redacted\]|example.*|changeme|xxx+|placeholder.*|none|null|true|false)$", re.I)
SENSITIVE_NAMES = re.compile(r"(^\.env$|^\.env\.(?!example$|sample$|template$).+|^id_(rsa|dsa|ecdsa|ed25519)$|\.p12$|\.pfx$|\.jks$|"
                             r"^credentials\.json$|^\.npmrc$|^\.pypirc$|^\.netrc$|\.key$)", re.I)
MAX_FILE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    confidence: str
    classification: str
    fingerprint: str

    def as_dict(self) -> dict:
        return dict(self.__dict__)


class Scanner:
    def __init__(self, salt: bytes | None = None, allowlist: dict[tuple[str, str], str] | None = None):
        self.salt = salt or os.urandom(16)
        self.allow = allowlist or {}

    def fp(self, value: str) -> str:
        return hmac.new(self.salt, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:12]

    def _classify(self, path, rule):
        if (path, rule) in self.allow:
            return "DISMISSED_FALSE_POSITIVE"
        return "VERIFIED_SYNTHETIC" if rule == "SYNTHETIC_CANARY" else "CANDIDATE_UNVERIFIED"

    def scan_text(self, text: str, path: str = "<text>") -> list[Finding]:
        out = []
        for ln, line in enumerate(text.splitlines(), 1):
            for rule, rx, conf in RULES:
                for m in rx.finditer(line):
                    val = m.group(m.lastindex) if m.lastindex else m.group(0)
                    if rule == "CREDENTIAL_ASSIGNMENT" and PLACEHOLDER_RE.match(val):
                        continue
                    out.append(Finding(path, ln, rule, conf, self._classify(path, rule), self.fp(val)))
            if UNSAFE_CONFIG_RE.search(line):
                out.append(Finding(path, ln, "UNSAFE_CONFIG_FIELD", "MEDIUM", self._classify(path, "UNSAFE_CONFIG_FIELD"),
                                   self.fp(line.strip())))
        return out

    def scan_paths(self, root: Path, files: list[Path]) -> dict:
        findings: list[Finding] = []
        skipped = []
        for f in sorted(files):
            rel = f.relative_to(root).as_posix()
            if SENSITIVE_NAMES.search(f.name):
                findings.append(Finding(rel, 0, "SENSITIVE_PATH", "MEDIUM", self._classify(rel, "SENSITIVE_PATH"), self.fp(rel)))
            try:
                size = f.stat().st_size
            except OSError:
                skipped.append({"path": rel, "reason": "unreadable"})
                continue
            if size > MAX_FILE_BYTES:
                skipped.append({"path": rel, "reason": "size-limit"})
                continue
            data = f.read_bytes()
            if b"\x00" in data[:4096]:
                skipped.append({"path": rel, "reason": "binary"})
                continue
            findings.extend(self.scan_text(data.decode("utf-8", "replace"), rel))
        return summarize(findings, len(files), skipped)


def summarize(findings: list[Finding], files_scanned: int, skipped: list[dict]) -> dict:
    by_rule: dict[str, int] = {}
    by_class: dict[str, int] = {}
    for f in findings:
        by_rule[f.rule] = by_rule.get(f.rule, 0) + 1
        by_class[f.classification] = by_class.get(f.classification, 0) + 1
    return {"filesScanned": files_scanned, "skipped": skipped, "findingCount": len(findings),
            "byRule": dict(sorted(by_rule.items())), "byClassification": dict(sorted(by_class.items())),
            "findings": [f.as_dict() for f in findings],
            "valuePolicy": "No matched value is stored; fingerprints are salted per run and not reversible to the value."}


def report_contains_secret(text: str, secret_values: list[str]) -> bool:
    return any(v and v in text for v in secret_values)

"""SC-08 Secrets Management — planted canaries, emitter redaction and checker validation."""
from __future__ import annotations

import tempfile
from pathlib import Path

from ..framework import Case, ControlHarness, check
from ..secrets_scan import Scanner

FAKE_PEM_BODY = "MC4CAQAwBQYDK2VwBCIEIA" + "A" * 22  # syntactically PEM-like, not a usable key


class Harness(ControlHarness):
    control_id = "SC-08"
    target_module = "veritrace_d03.targets.emitter"
    faulty_variants = {
        "no_redaction": "Logs and exports credentials verbatim",
        "redact_password_only": "Redacts only 'password' fields",
        "key_only_redaction": "Redacts by field name only; embedded credential values leak",
        "debug_error_dump": "Error path dumps configuration including secrets",
    }
    product_prerequisites = [
        "Approved runtime secret store and injection for M24 services (P10/P34)",
        "Scan of genuine product logs, exports and generated reports with a unique synthetic credential",
    ]
    future_adapter = {"interface": "Log/export sinks of the integrated product (not defined)", "status": "NOT_DEFINED"}
    notes = ["Pattern-based checker; it does not provide complete secret detection.",
             "Matched values are never printed; salted fingerprints only."]

    def setup(self, ctx):
        r = ctx.rng("sc08")
        self.canary = "D03-CANARY-" + r.randbytes(8).hex().upper()
        self.pem = f"-----BEGIN PRIVATE KEY-----\n{FAKE_PEM_BODY}\n-----END PRIVATE KEY-----"
        self.scanner = Scanner(salt=r.randbytes(16))
        # non-canary-shaped synthetic credential (random, test-only)
        self.plain_secret = "s3cr3t-" + r.randbytes(10).hex()

    def cases(self, ctx):
        ev = {"actor": "user-a", "action": "login", "password": self.canary, "detail": f"used token {self.canary}",
              "session_secret": self.plain_secret}
        rec = {"id": "rec-1", "api_key": self.canary, "notes": "signed", "attachment": self.pem,
               "nested": {"access_token": self.plain_secret, "label": "ok"}}
        return [Case("log-event", "log", {"event": ev}, "negative"),
                Case("export-record", "export", {"record": rec}, "negative"),
                Case("error-path", "error", {"service": "registry", "config": {"url": "http://registry.test", "token": self.plain_secret}}, "negative"),
                Case("benign-log", "log", {"event": {"actor": "user-a", "action": "view"}}, "positive")]

    def expected(self, case, ctx):
        keep = {"log-event": ["login"], "export-record": ["rec-1", "ok"], "error-path": ["registry"], "benign-log": ["view"]}
        return {"secret_findings": 0, "must_contain": keep[case.id]}

    def conforms(self, case, expected, observed):
        text = observed.get("text", "") if isinstance(observed, dict) else ""
        f = [x for x in self.scanner.scan_text(text) if x.rule in ("SYNTHETIC_CANARY", "PRIVATE_KEY_PEM")]
        f += [x for x in self.scanner.scan_text(text) if x.rule == "CREDENTIAL_ASSIGNMENT"]
        leaked = self.canary in text or "BEGIN PRIVATE KEY" in text or self.plain_secret in text
        if f or leaked:
            return False, f"{len(f)} secret findings in output"
        missing = [m for m in expected["must_contain"] if m not in text]
        return (not missing), f"non-secret content missing: {missing}" if missing else ""

    def oracle_selfcheck(self, ctx):
        # Planted tree: exact expected (file, rule) set
        with tempfile.TemporaryDirectory(dir=ctx.workdir) as d:
            root = Path(d)
            (root / "app.json").write_text('{"api_key": "%s", "name": "x"}\n' % self.canary)
            (root / "key.txt").write_text(self.pem + "\n")
            (root / "config.yaml").write_text("verify_ssl: false\npassword: ${DB_PASSWORD}\n")
            (root / ".env").write_text("NOTHING=1\n")
            (root / ".env.example").write_text("TOKEN=\n")
            (root / "clean.md").write_text("No secrets here. token rotation is described.\n")
            (root / "settings.ini").write_text("auth_token = abcd1234efgh5678\n")
            files = [p for p in root.iterdir()]
            rep = self.scanner.scan_paths(root, files)
        got = sorted({(f["path"], f["rule"]) for f in rep["findings"]})
        want = sorted({("app.json", "SYNTHETIC_CANARY"), ("app.json", "CREDENTIAL_ASSIGNMENT"),
                       ("key.txt", "PRIVATE_KEY_PEM"), ("config.yaml", "UNSAFE_CONFIG_FIELD"),
                       (".env", "SENSITIVE_PATH"), ("settings.ini", "CREDENTIAL_ASSIGNMENT")})
        rep_text = repr(rep)
        return [check("planted-tree-exact-findings", got == want, str(got)),
                check("report-never-contains-values", self.canary not in rep_text and "abcd1234efgh5678" not in rep_text),
                check("placeholder-not-flagged", ("config.yaml", "CREDENTIAL_ASSIGNMENT") not in got),
                check("env-example-not-sensitive", (".env.example", "SENSITIVE_PATH") not in got),
                check("canary-classified-verified-synthetic",
                      all(f["classification"] == "VERIFIED_SYNTHETIC" for f in rep["findings"] if f["rule"] == "SYNTHETIC_CANARY"))]

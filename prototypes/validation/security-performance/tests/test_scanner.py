"""Secrets scanner: detects planted synthetic material, never stores or prints the value."""
import json
import secrets

from veritrace_d03 import secrets_scan


def _synthetic():
    # Constructed at test time so no secret-shaped literal sits in the source tree.
    return "D03SYNTH" + secrets.token_hex(12)


def test_detects_and_does_not_disclose(tmp_path):
    val = _synthetic()
    (tmp_path / "app.cfg").write_text(f"db_password = {val}\nname = ok\n")
    (tmp_path / "key.pem").write_text("-----BEGIN " + "PRIVATE KEY-----\nAAAA\n-----END " + "PRIVATE KEY-----\n")
    (tmp_path / ".env").write_text("X=1\n")
    s = secrets_scan.Scanner()
    res = s.scan_paths(tmp_path, sorted(p for p in tmp_path.iterdir()))
    rules = res["byRule"]
    assert rules.get("CREDENTIAL_ASSIGNMENT") == 1 and rules.get("PRIVATE_KEY_PEM") == 1 and rules.get("SENSITIVE_PATH") == 1
    text = json.dumps(res)
    assert not secrets_scan.report_contains_secret(text, [val])
    assert all(f["classification"] == "CANDIDATE_UNVERIFIED" for f in res["findings"])


def test_placeholders_not_flagged():
    s = secrets_scan.Scanner()
    for line in ["password = ${DB_PASSWORD}", "token = <redacted>", "api_key = changeme", "secret = ***"]:
        assert [f for f in s.scan_text(line) if f.rule == "CREDENTIAL_ASSIGNMENT"] == [], line


def test_fingerprint_salted_and_stable_within_run():
    a, b = secrets_scan.Scanner(), secrets_scan.Scanner()
    assert a.fp("v") == a.fp("v") and a.fp("v") != b.fp("v")


def test_allowlisted_finding_dismissed():
    s = secrets_scan.Scanner(allowlist={("docs/x.md", "UNSAFE_CONFIG_FIELD"): "documented example"})
    f = s.scan_text("verify_ssl: false", "docs/x.md")
    assert f and all(x.classification == "DISMISSED_FALSE_POSITIVE" for x in f)


def test_binary_and_oversize_skipped(tmp_path):
    (tmp_path / "b.bin").write_bytes(b"\x00" * 10)
    big = tmp_path / "big.txt"
    big.write_bytes(b"a" * (secrets_scan.MAX_FILE_BYTES + 1))
    res = secrets_scan.Scanner().scan_paths(tmp_path, [tmp_path / "b.bin", big])
    assert {s["reason"] for s in res["skipped"]} == {"binary", "size-limit"}


def test_run_outputs_contain_no_planted_canary(run_dir):
    own = json.loads((run_dir / "secrets-own-output-scan.json").read_text())
    assert own["findingCount"] == 0 and own["filesScanned"] > 20, own

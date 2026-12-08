"""Publication guards: published identities preserved, product tree untouched, vendored contract intact,
integration patches apply cleanly to the published MEC05 tree, candidate schema stays outside the ledger."""
from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest

MEC06 = Path(__file__).resolve().parents[1]
REPO = MEC06.parents[1]
PRODUCT = Path(os.environ.get("VT_PRODUCT_ROOT", REPO / "product")).resolve()
MEC05_COMMIT = "ce489385145c542d5632a876d0c9be9d9988379d"
F04_COMMIT = "8dd8114a4f86de2c3372a22775e127b529de1d2e"

# Published migration identities at MEC05 ce489385 (0006 = DR-09 value in MEC05_DEVELOPER_DECISION_REGISTER).
PUBLISHED_MIGRATIONS = {
    "0001_foundation.sql": "8e0491185d3b9e0c58c6ae5c9cc61225e2653950af22f7c58da988919550c75c",
    "0002_upstream_kind.sql": "0e4e89b82c628ec59595e832e09298cd130ba673d0a050d6577bad331f6c5ac9",
    "0003_chain_binding.sql": "d4a56ee52833cc2855adee17545ddad9816e38a716da31e1d11e7b2656b160ba",
    "0004_admin_lookup_grant.sql": "ab04bec1832b1b21e3eadef972b4610e8fe20fd89e432fec7fca35ee1920d2d3",
    "0005_registry_requalification.sql": "57f5aa1cec6801e9fe327ba85713ae0d35d7dd38d44fbef8f2987b454f70952e",
    "0006_forensics_provenance_custody.sql": "b0dc5e0a44f5d557ef55911994a6fea872ad29670629a065069a40ab088d3360",
}


INTEGRATED = any((PRODUCT / "src" / "veritrace" / "migrations").glob("*_collectors_vault.sql"))


def _git(*a) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(REPO), *a], capture_output=True, text=True)


def test_published_migration_identities_preserved():
    d = PRODUCT / "src" / "veritrace" / "migrations"
    for name, digest in PUBLISHED_MIGRATIONS.items():
        assert hashlib.sha256((d / name).read_bytes()).hexdigest() == digest, name


def test_migration_ledger_contains_only_product_migrations(lab_env):
    rows = lab_env["owner"].execute("SELECT version, name, sha256 FROM vt_meta.schema_migration ORDER BY version").dicts()
    published = list(PUBLISHED_MIGRATIONS.values())
    assert [r["sha256"] for r in rows][:6] == published
    if INTEGRATED:                                # staged candidate: C01 is the next forward-only migration
        mig = next((PRODUCT / "src" / "veritrace" / "migrations").glob("*_collectors_vault.sql"))
        assert len(rows) == 7 and rows[6]["sha256"] == hashlib.sha256(mig.read_bytes()).hexdigest()
    else:
        assert len(rows) == 6                     # C01 is applied as a candidate, never registered in the ledger


@pytest.mark.skipif(PRODUCT != (REPO / "product").resolve(), reason="checks the repository product tree")
def test_product_tree_identical_to_published_mec05():
    if _git("cat-file", "-t", MEC05_COMMIT).stdout.strip() != "commit":
        pytest.skip("MEC05 commit not available in this clone")
    r = _git("diff", "--quiet", MEC05_COMMIT, "--", "product")
    assert r.returncode == 0, "MEC06 must not modify shared product files"
    assert _git("status", "--porcelain", "--", "product").stdout == ""


def test_vendored_vault_guard_matches_published_f04():
    from vt_mec06.vault import VAULT_GUARD_SHA256, vendored_guard_digest
    assert vendored_guard_digest() == VAULT_GUARD_SHA256
    r = _git("show", f"{F04_COMMIT}:security/f04/src/vt_f04/vault_guard.py")
    if r.returncode == 0:
        assert hashlib.sha256(r.stdout.encode()).hexdigest() == VAULT_GUARD_SHA256
    r = _git("show", f"{F04_COMMIT}:security/f04/COMPONENTS.json")
    if r.returncode == 0:
        assert VAULT_GUARD_SHA256 in r.stdout


@pytest.mark.skipif(PRODUCT != (REPO / "product").resolve(), reason="patches target the repository tree")
@pytest.mark.parametrize("patch", sorted(p.name for p in (MEC06 / "patches").glob("*.patch")))
def test_integration_patch_applies_cleanly(patch):
    """Published tree: each patch applies without fuzz. Integrated tree: each patch is exactly applied."""
    args = ["git", "apply", "--check"] + (["--reverse"] if INTEGRATED else [])
    r = subprocess.run(args + [str(MEC06 / "patches" / patch)], cwd=REPO, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    touched = {ln[6:] for ln in (MEC06 / "patches" / patch).read_text().splitlines() if ln.startswith("+++ b/")}
    assert touched and all(not t.startswith("product/src/veritrace/migrations/") for t in touched)


def test_candidate_schema_does_not_alter_published_objects():
    sql = (MEC06 / "sql" / "MEC06_C01_collectors_vault.sql").read_text()
    import re
    altered = set(re.findall(r"ALTER TABLE vt\.([a-z_]+)", sql)) | set(re.findall(r"DROP\s+\w+\s+vt\.([a-z_]+)", sql))
    new = set(re.findall(r"CREATE TABLE vt\.([a-z_]+)", sql))
    assert altered <= new, f"C01 must only alter tables it creates: {altered - new}"
    assert "DROP " not in sql.upper().replace("DROP DATABASE", "")


def test_policy_gates_do_not_invent_values():
    from vt_mec06 import policy
    for gate in (policy.disposal_gate, policy.hold_gate, policy.encryption_gate):
        h = gate()
        assert h.decision in ("PD-02", "PD-04") and "NOT_APPROVED" in h.reason
    text = (MEC06 / "src" / "vt_mec06" / "policy.py").read_text().lower()
    for invented in ("retention_days", "retention_period", "kek =", "master_key", "expiry_days"):
        assert invented not in text

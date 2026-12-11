"""PRB-CL-30: laboratory vault key-file and plaintext-substitution hardening (SC-06, policy LAB_ONLY_NOT_PD04).

Reproduced by Cloud web on 80a1313 (four failures, one passing control) and recreated here from the VS Code
assignment's WP2 specification:

* a key file reached through a symbolic link is refused (the link target could be swapped);
* a key file owned by another user is refused (that user could replace the laboratory key);
* where encryption is required, a stored object without the VTVAULT1 header is refused with
  ``PLAINTEXT_WHERE_ENCRYPTION_REQUIRED`` instead of being served as a legacy object (an attacker with write
  access to the vault could otherwise replace ciphertext by the same bytes in plaintext, undetected);
* ``register_original`` records the encryption state of the stored object, not the state of the process;
* control: a private, regular key file of the service user still loads;
* step 5 (added after the fix, VS Code WP2 follow-up): ``scripts/lab-up.sh`` switches the requirement on only for a
  store created with the key, and ``Settings.vault_require_encrypted`` reaches the vault through ``Services``.

Synthetic data only. The registration case uses the laboratory PostgreSQL fixture.
"""

from __future__ import annotations

import hashlib
import io
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from vt_mec06 import vault_crypt as vc  # noqa: E402

T1 = "6a031953-92e3-4139-97ac-dc189484a83b"
SHA = "cd" * 32
PARTS = ("objects", T1, SHA[:2], SHA)


@pytest.fixture()
def restore_cipher():
    prior = vc.active()
    yield
    vc.configure(prior)


def test_prb_cl_30_key_file_symlink_is_refused(tmp_path):
    key = tmp_path / "vault.key"
    vc.VaultCipher.create_key_file(key)
    link = tmp_path / "linked-vault.key"
    link.symlink_to(key)
    with pytest.raises(ValueError):
        vc.VaultCipher.from_file(link)


def test_prb_cl_30_key_file_owned_by_another_user_is_refused(tmp_path, monkeypatch):
    key = tmp_path / "vault.key"
    vc.VaultCipher.create_key_file(key)
    if os.geteuid() == 0:
        os.chown(key, 65534, 65534)  # nobody: a real foreign owner in the root-run laboratory fixture
    else:
        effective = os.geteuid()
        monkeypatch.setattr(os, "geteuid", lambda: effective + 1)
    with pytest.raises(ValueError):
        vc.VaultCipher.from_file(key)


def test_prb_cl_30_plaintext_substitution_is_detected_when_encryption_is_required(tmp_path, restore_cipher):
    from veritrace.storage import ObjectStore, StorageIntegrityError

    vc.configure(vc.VaultCipher(os.urandom(32)), require_encrypted=True)
    store = ObjectStore(tmp_path / "data")
    body = b"PRB-CL-30 substitution canary " + os.urandom(8).hex().encode()
    writer = store.writer(1 << 20)
    writer.write(body)
    ref = store.commit(T1, writer.finish())
    obj = store.resolve(ref, T1)
    assert obj.read_bytes().startswith(vc.MAGIC)
    os.chmod(obj, 0o600)
    obj.write_bytes(body)  # the same bytes, encryption stripped: the digest alone cannot see the substitution
    digest = hashlib.sha256(body).digest()
    assert store.verify(ref, T1, digest, len(body)) is False
    with pytest.raises(StorageIntegrityError) as refused:
        store.read_verified(ref, T1, digest, expected_size=len(body))
    assert refused.value.detail["reason"] == "PLAINTEXT_WHERE_ENCRYPTION_REQUIRED"
    with pytest.raises(vc.VaultCryptoError) as direct:
        vc.open_plain(io.BytesIO(body), PARTS)
    assert direct.value.reason == "PLAINTEXT_WHERE_ENCRYPTION_REQUIRED"


def test_prb_cl_30_registration_records_the_object_state_not_the_process_state(lab_env, services, restore_cipher):
    from mec05_helpers import evidence, stored_path
    from test_workflow_services import login
    from vt_mec06.vault import VaultService

    vc.configure(None)  # the original is written by a keyless process: it is stored in plaintext
    eid = evidence(services, data=b"PRB-CL-30 legacy plaintext original " + os.urandom(8).hex().encode())
    tenant = lab_env["creds"]["t-alpha"]["tenant_id"]
    assert not stored_path(services, tenant, eid).read_bytes().startswith(vc.MAGIC)
    vc.configure(vc.VaultCipher(os.urandom(32)))  # the registering process now holds a laboratory key
    out = VaultService(services.db, services.settings.data_dir).register_original(
        login(services, "t-alpha", "custodian"), eid, correlation_id="prb-cl-30")
    assert out["encryption_status"] == vc.STATUS_PLAINTEXT
    with services.db.tenant_tx(tenant) as t:
        row = t.one("SELECT encryption_status FROM vt.vault_object WHERE evidence_id=$1 AND object_class='ORIGINAL'",
                    eid)
    assert row["encryption_status"] == vc.STATUS_PLAINTEXT


def test_prb_cl_30_control_private_regular_key_file_of_the_service_user_loads(tmp_path, restore_cipher):
    key = tmp_path / "vault.key"
    vc.VaultCipher.create_key_file(key)
    cipher = vc.VaultCipher.from_file(key)
    assert len(cipher.key_id) == 8
    vc.configure(cipher)
    reader, size = vc.open_plain(io.BytesIO(cipher.encrypt_bytes(b"control", PARTS)), PARTS)
    assert (reader.read(), size) == (b"control", 7)


LAB_UP = Path(__file__).resolve().parents[1] / "scripts" / "lab-up.sh"


def _write_env(lab: Path, **env: str) -> list[str]:
    """Run the ``write_env`` function of scripts/lab-up.sh, unchanged, against a synthetic laboratory directory."""
    import subprocess

    script = LAB_UP.read_text(encoding="utf-8")
    start = script.index("write_env() {\n")
    function = script[start:script.index("\n}\n", start) + 3]
    run_env = {"PATH": os.environ["PATH"], "LAB_DIR": str(lab), "DOUBLE": "", **env}
    subprocess.run(["bash", "-c", function + "write_env\n"], env=run_env, check=True, timeout=30)
    return (lab / "app.env").read_text(encoding="utf-8").splitlines()


def test_prb_cl_30_require_encrypted_is_switched_on_only_for_a_store_created_with_the_key(
        tmp_path, lab_env, double, restore_cipher):
    """Step 5: lab-up.sh switches the requirement on for a fresh store only, and Settings carries it to the vault."""
    from conftest import make_settings
    from veritrace.api import Services
    from veritrace.config import load_settings

    lab = tmp_path / "lab"
    lab.mkdir()
    (lab / "secrets.env").write_text("VERITRACE_DB_APP_PASSWORD=synthetic-app-password-not-a-secret\n",
                                     encoding="utf-8")
    required = "VERITRACE_VAULT_REQUIRE_ENCRYPTED=1"

    # A fresh store (no stored object) created with the key: the marker is written and the requirement is set.
    lines = _write_env(lab)
    assert required in lines and f"VERITRACE_VAULT_KEY_FILE={lab}/vault.key" in lines
    assert (lab / "vault.require-encrypted").is_file()
    loaded = load_settings({"VERITRACE_ENV_FILE": str(lab / "app.env")})
    assert loaded.vault_require_encrypted is True and loaded.vault_key_file == lab / "vault.key"

    # The marker is kept for later starts, after objects exist.
    legacy = lab / "data" / "objects" / "t" / "ab" / ("ab" * 32)
    legacy.parent.mkdir(parents=True)
    legacy.write_bytes(b"stored object")
    assert required in _write_env(lab)

    # A store that already holds objects and has no marker may hold legacy plaintext: no requirement, no marker.
    (lab / "vault.require-encrypted").unlink()
    assert required not in _write_env(lab)
    assert not (lab / "vault.require-encrypted").exists()
    assert load_settings({"VERITRACE_ENV_FILE": str(lab / "app.env")}).vault_require_encrypted is False

    # The plaintext laboratory profile has neither a key nor the requirement.
    plain = _write_env(lab, VERITRACE_VAULT_PLAINTEXT="1")
    assert required not in plain and not any(x.startswith("VERITRACE_VAULT_KEY_FILE=") for x in plain)

    # `fresh` removes the marker together with the data directory.
    assert 'rm -rf "$LAB_DIR/data" "$LAB_DIR/credentials.json" "$LAB_DIR/vault.require-encrypted"' in \
        LAB_UP.read_text(encoding="utf-8")

    # The requirement needs a key, and Services passes it to the vault.
    with pytest.raises(ValueError, match="vault_require_encrypted needs vault_key_file"):
        make_settings(lab_env, double, vault_key_file=None, vault_require_encrypted=True)
    key = tmp_path / "service-vault.key"
    vc.VaultCipher.create_key_file(key)
    for flag in (True, False):
        s = Services(make_settings(lab_env, double, vault_key_file=key, vault_require_encrypted=flag))
        try:
            assert vc.encryption_required() is flag and vc.active() is not None
        finally:
            s.db.close()


# ---------------------------------------------------------------- read path reports the object's state (Cloud web)
# Reproduced on c4bc920: ``read_original`` (and therefore ``X-Encryption-Status`` on
# GET /api/v1/evidence/{id}/content) reported ``vault_crypt.status()`` - the key state of the reading process - so a
# legacy plaintext original read by a keyed process was labelled LAB_AES256GCM_NOT_PD04.
def _read_meta(services, eid, role="custodian"):
    from test_workflow_services import login
    from vt_mec06.vault import VaultService

    data, meta = VaultService(services.db, services.settings.data_dir).read_original(
        login(services, "t-alpha", role), eid, purpose="object state check", correlation_id="cloud-read-state")
    return data, meta


def test_read_original_reports_the_stored_object_state_not_the_process_state(lab_env, services, restore_cipher):
    from mec05_helpers import evidence

    vc.configure(None)  # written by a keyless process: stored in plaintext
    payload = b"legacy plaintext read by a keyed process " + os.urandom(8).hex().encode()
    eid = evidence(services, data=payload)
    vc.configure(vc.VaultCipher(os.urandom(32)))  # the reading process now holds a laboratory key
    data, meta = _read_meta(services, eid)
    assert data == payload
    assert meta["encryption_status"] == vc.STATUS_PLAINTEXT


def test_read_original_control_encrypted_object_reports_encrypted(lab_env, services, restore_cipher):
    from mec05_helpers import evidence, stored_path

    vc.configure(vc.VaultCipher(os.urandom(32)))
    payload = b"encrypted original " + os.urandom(8).hex().encode()
    eid = evidence(services, data=payload)
    tenant = lab_env["creds"]["t-alpha"]["tenant_id"]
    assert stored_path(services, tenant, eid).read_bytes().startswith(vc.MAGIC)
    data, meta = _read_meta(services, eid)
    assert data == payload
    assert meta["encryption_status"] == vc.STATUS_ENCRYPTED

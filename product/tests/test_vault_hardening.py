"""PRB-CL-30: laboratory vault key-file and plaintext-substitution hardening (SC-06, policy LAB_ONLY_NOT_PD04).

Reproduced by Cloud web on 80a1313 (four failures, one passing control) and recreated here from the VS Code
assignment's WP2 specification:

* a key file reached through a symbolic link is refused (the link target could be swapped);
* a key file owned by another user is refused (that user could replace the laboratory key);
* where encryption is required, a stored object without the VTVAULT1 header is refused with
  ``PLAINTEXT_WHERE_ENCRYPTION_REQUIRED`` instead of being served as a legacy object (an attacker with write
  access to the vault could otherwise replace ciphertext by the same bytes in plaintext, undetected);
* ``register_original`` records the encryption state of the stored object, not the state of the process;
* control: a private, regular key file of the service user still loads.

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

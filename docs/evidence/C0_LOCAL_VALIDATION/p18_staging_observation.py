"""P18 before-fix observation with synthetic evidence and an ephemeral key."""

import hashlib
import json
import os
from stat import S_IMODE
import time
import uuid

from veritrace.storage import ObjectStore
from vt_mec06 import vault_crypt, vault_io


def test_plaintext_exists_before_encrypted_publication(tmp_path, record_property):
    store = ObjectStore(tmp_path / "private-vault")
    body = b"VERITRACE synthetic P18 staging observation\n" * 1024
    digest = hashlib.sha256(body).digest()
    tenant = str(uuid.uuid4())
    dest = ("objects", tenant, digest.hex()[:2], digest.hex())
    with_key = vault_crypt.VaultCipher(os.urandom(32))
    findings = {}

    def see(path):
        assert path.read_bytes() == body
        return {"plaintextObserved": True, "stagingMode": oct(S_IMODE(path.stat().st_mode)),
                "parentMode": oct(S_IMODE(path.parent.stat().st_mode))}

    vault_crypt.configure(with_key)
    try:
        writer = store.writer(1 << 20)
        writer.write(body)
        sample_start = time.monotonic_ns()
        findings["http_evidence_stager"] = see(writer.path)
        staged = writer.finish()
        assert staged.sha256 == digest
        time.sleep(0.05)
        see(staged.path)
        elapsed = time.monotonic_ns() - sample_start
        ref = store.commit(tenant, staged)
        assert not staged.path.exists()
        assert (store.root.joinpath(*dest)).read_bytes().startswith(vault_crypt.MAGIC)
        assert store.read_verified(ref, tenant, digest, expected_size=len(body)) == body
        findings["http_evidence_stager"].update(minimumObservedPlaintextNs=elapsed,
                                                  stagingRemoved=True, encryptedDestinationVerified=True)

        collector_body = body + b"collector"
        collector_digest = hashlib.sha256(collector_body).hexdigest()
        collector_dest = ("objects", tenant, collector_digest[:2], collector_digest)
        writer = vault_io.BoundedWriter(store.root, ("staging",), max_bytes=1 << 20)
        writer.write(collector_body)
        collector_sample = time.monotonic_ns()
        path = store.root.joinpath(*writer.parts)
        assert path.read_bytes() == collector_body
        collector_modes = {"stagingMode": oct(S_IMODE(path.stat().st_mode)),
                           "parentMode": oct(S_IMODE(path.parent.stat().st_mode))}
        staged = writer.finish()
        time.sleep(0.05)
        assert path.read_bytes() == collector_body
        elapsed = time.monotonic_ns() - collector_sample
        assert vault_io.publish_immutable(store.root, staged, collector_dest) == "CREATED"
        assert not path.exists()
        assert store.root.joinpath(*collector_dest).read_bytes().startswith(vault_crypt.MAGIC)
        findings["collector_stager"] = dict(collector_modes, plaintextObserved=True,
                                           minimumObservedPlaintextNs=elapsed, stagingRemoved=True,
                                           encryptedDestinationVerified=True)

        interrupted = store.writer(1 << 20)
        interrupted.write(body)
        interrupted.abort()
        assert not interrupted.path.exists()
        findings["http_evidence_stager"]["explicitAbortRemovedStaging"] = True
    finally:
        vault_crypt.configure(None)
    record_property("p18_observation", json.dumps(findings, sort_keys=True))

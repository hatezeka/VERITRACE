"""Validated configuration for the isolated-laboratory profile.

All settings come from ``VERITRACE_*`` environment variables (optionally loaded from an
env file outside the repository). Validation fails closed: the application refuses to
start with a non-loopback bind address, an unknown profile, or missing secrets.
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator

PROFILE_LAB = "isolated-laboratory"


class Settings(BaseModel):
    model_config = {"frozen": True, "extra": "forbid"}

    profile: Literal["isolated-laboratory"] = PROFILE_LAB
    bind_host: str = "127.0.0.1"
    bind_port: int = Field(8780, ge=1024, le=65535)

    db_host: str = "127.0.0.1"
    db_port: int = 55432
    db_name: str = "veritrace"
    db_app_user: str = "veritrace_app"
    db_app_password: SecretStr
    db_owner_user: str = "veritrace_owner"
    db_owner_password: SecretStr | None = None
    db_pool_size: int = Field(8, ge=1, le=64)

    data_dir: Path
    # SC-06 laboratory encryption at rest (LAB_ONLY_NOT_PD04). A 32-byte key file, mode 0600, kept outside
    # data_dir. Unset keeps the plaintext laboratory profile.
    vault_key_file: Path | None = None
    # PRB-CL-30: refuse stored objects without the VTVAULT1 header. Only for a store created with the key (no
    # legacy plaintext objects); scripts/lab-up.sh sets it for a fresh store only. Requires vault_key_file.
    vault_require_encrypted: bool = False
    max_evidence_bytes: int = Field(64 * 1024 * 1024, ge=1, le=2 * 1024 * 1024 * 1024)
    session_ttl_seconds: int = Field(8 * 3600, ge=60, le=7 * 24 * 3600)
    login_max_failures: int = Field(5, ge=1, le=100)
    login_lockout_seconds: int = Field(300, ge=1)
    # SC-10 general API quota per caller (laboratory default; CR-11 sets the approved value). 0 disables it.
    api_quota_per_minute: int = Field(600, ge=0, le=1_000_000)
    api_quota_burst: int = Field(120, ge=1, le=100_000)

    worker_enabled: bool = True
    worker_poll_seconds: float = Field(1.0, gt=0, le=60)
    worker_lease_seconds: int = Field(60, ge=5, le=3600)
    soc_max_open_gaps_per_epoch: int | None = Field(None, ge=1, le=10_000)
    ai_admission_worker_user: str | None = None
    ai_admission_worker_password: SecretStr | None = None

    registry_base_url: str | None = None
    registry_timeout_seconds: float = Field(20.0, gt=0, le=300)
    registry_writer_scope: str = "lab-registry-default-signer"
    # PUB-01: which upstream the gateway talks to. Mandatory when a Registry is configured, so a
    # TEST DOUBLE can never be mistaken for the genuine pinned Compellio laboratory.
    upstream_kind: Literal["GENUINE_LAB", "TEST_DOUBLE"] | None = None
    # P28 read-only BCBCTI observation (PRB-CL-12/13): loopback TAXII 2.1 base URL, the upstream kind that is
    # recorded with every observation, and the verified collection profile. Unset: the feature is unavailable.
    bcbcti_base_url: str | None = None
    bcbcti_upstream_kind: Literal["GENUINE_LAB", "RECORDED_GENUINE_REPLAY", "TEST_DOUBLE"] = "TEST_DOUBLE"
    bcbcti_collections: list[str] = Field(default_factory=list, max_length=50)
    # CAP-17-01 product submission. Off unless the configuration records the owner's explicit write
    # authorization (who, when, scope); the text is stored with every approved intent.
    bcbcti_write_enabled: bool = False
    bcbcti_write_authorization: str | None = Field(None, max_length=500)
    bcbcti_timeout_seconds: float = Field(10.0, gt=0, le=120)
    rpc_url: str | None = None
    chain_id: int | None = None
    expected_tar_code_sha256: str | None = None
    rpc_timeout_seconds: float = Field(10.0, gt=0, le=120)
    # MEC04 trusted network identity. Pinned from trusted provisioning evidence, never learned.
    genesis_hash: str | None = None
    expected_creation_code_sha256: str | None = None
    creation_code_length: int | None = Field(None, ge=1, le=49152)
    # Confirmations = head - containing block + 1. LAB_ANVIL_INCLUSION (chain 31337 only) requires the
    # transaction's containing block to be canonical and mined (>= 1). It is not production finality.
    # PUBLIC_TESTNET_DEPTH: the one approved public testnet (veritrace_verify.networks), minimum depth, not finality.
    confirmation_policy: Literal["LAB_ANVIL_INCLUSION", "PUBLIC_TESTNET_DEPTH"] = "LAB_ANVIL_INCLUSION"
    min_confirmations: int = Field(1, ge=1, le=1000)
    # Automatic Merkle-batch commitment (IN-05). Disable when an authorization covers a fixed number of TAR
    # writes: batches are still sealed and included locally, but no batch TAR is requested.
    batch_anchoring: bool = True
    registry_history_bound: int = Field(64, ge=1, le=1024)
    reconcile_max_observations: int = Field(5, ge=1, le=100)

    verifier_trust_file: Path | None = None
    allow_non_loopback_dependencies: bool = False

    @field_validator("bind_host")
    @classmethod
    def _loopback_only(cls, v: str) -> str:
        if not ipaddress.ip_address(v).is_loopback:
            raise ValueError("the isolated-laboratory profile binds to loopback addresses only")
        return v

    @field_validator("bcbcti_collections", mode="before")
    @classmethod
    def _collections_from_env(cls, v):
        # Environment values are strings: a comma-separated list of upstream collection IDs.
        if isinstance(v, str):
            return [c.strip() for c in v.split(",") if c.strip()]
        return v

    @model_validator(mode="after")
    def _bcbcti_write_admission(self) -> "Settings":
        if self.bcbcti_write_enabled:
            if not self.bcbcti_base_url:
                raise ValueError("bcbcti_write_enabled requires bcbcti_base_url")
            if not (self.bcbcti_write_authorization or "").strip():
                raise ValueError("bcbcti_write_enabled requires bcbcti_write_authorization (the recorded owner "
                                 "authorization for external BCBCTI writes)")
            if self.bcbcti_upstream_kind == "RECORDED_GENUINE_REPLAY":
                raise ValueError("a recorded replay is read-only; BCBCTI writes need a live upstream")
        return self

    @field_validator("genesis_hash")
    @classmethod
    def _block_hash(cls, v: str | None) -> str | None:
        if v is None:
            return v
        v = v.lower()
        if not v.startswith("0x") or len(v) != 66 or any(c not in "0123456789abcdef" for c in v[2:]):
            raise ValueError("genesis_hash must be 0x followed by 64 hex characters")
        return v

    @field_validator("expected_tar_code_sha256", "expected_creation_code_sha256")
    @classmethod
    def _hex64(cls, v: str | None) -> str | None:
        if v is None:
            return v
        v = v.lower().removeprefix("0x")
        if len(v) != 64 or any(c not in "0123456789abcdef" for c in v):
            raise ValueError("expected_tar_code_sha256 must be 64 hex characters")
        return v

    @model_validator(mode="after")
    def _vault_key_outside_data(self) -> "Settings":
        if self.vault_key_file is not None:
            key, data = Path(self.vault_key_file).resolve(), Path(self.data_dir).resolve()
            if key == data or data in key.parents:
                raise ValueError("vault_key_file must be outside data_dir")
        if self.vault_require_encrypted and self.vault_key_file is None:
            raise ValueError("vault_require_encrypted needs vault_key_file")
        return self

    @model_validator(mode="after")
    def _admission_worker_credentials(self) -> "Settings":
        if (self.ai_admission_worker_user is None) != (self.ai_admission_worker_password is None):
            raise ValueError("Configure both ML availability worker credentials")
        if self.ai_admission_worker_user in (self.db_app_user, self.db_owner_user):
            raise ValueError("Use the dedicated admission worker login for ML availability")
        return self

    @model_validator(mode="after")
    def _dependencies_loopback(self) -> "Settings":
        from urllib.parse import urlsplit
        # The switch relaxes only the loopback rule; the network and confirmation rules below always apply.
        for name in ("registry_base_url", "rpc_url", "bcbcti_base_url"):
            url = getattr(self, name)
            if url is None or self.allow_non_loopback_dependencies:
                continue
            u = urlsplit(url)
            host = u.hostname or ""
            try:
                ok = ipaddress.ip_address(host).is_loopback
            except ValueError:
                ok = host == "localhost"
            if not ok and name == "rpc_url" and self.confirmation_policy == "PUBLIC_TESTNET_DEPTH":
                # An approved public testnet node (veritrace_verify.networks) is reached over verified TLS only;
                # the Registry and every other dependency stay local.
                if u.scheme != "https":
                    raise ValueError("a public testnet RPC must be an https URL")
                continue
            if not ok:
                raise ValueError(f"{name} must be a loopback address in the isolated-laboratory profile")
        if (self.registry_base_url is None) != (self.rpc_url is None):
            raise ValueError("registry_base_url and rpc_url must be configured together")
        if self.rpc_url is not None and self.chain_id is None:
            raise ValueError("chain_id is required when rpc_url is configured")
        if self.chain_id is not None:
            from veritrace_verify import networks
            problem = networks.policy_problem(self.confirmation_policy, self.chain_id, self.min_confirmations)
            if problem:
                raise ValueError(problem)
        if (self.expected_creation_code_sha256 is None) != (self.creation_code_length is None):
            raise ValueError("expected_creation_code_sha256 and creation_code_length must be configured together")
        if self.registry_base_url is not None and self.upstream_kind is None:
            raise ValueError("upstream_kind (GENUINE_LAB or TEST_DOUBLE) must be declared when a Registry is configured")
        return self

    @property
    def registry_configured(self) -> bool:
        return self.registry_base_url is not None and self.rpc_url is not None

    def redacted(self) -> dict:
        d = self.model_dump()
        for k in ("db_app_password", "db_owner_password", "ai_admission_worker_password"):
            d[k] = "***" if d.get(k) else None
        d["data_dir"] = str(self.data_dir)
        d["verifier_trust_file"] = str(self.verifier_trust_file) if self.verifier_trust_file else None
        return d


def _read_env_file(path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def load_settings(env: dict[str, str] | None = None) -> Settings:
    source = dict(os.environ if env is None else env)
    env_file = source.get("VERITRACE_ENV_FILE")
    if env_file:
        merged = _read_env_file(env_file)
        merged.update(source)
        source = merged
    values: dict[str, object] = {}
    for field in Settings.model_fields:
        key = "VERITRACE_" + field.upper()
        if key in source and source[key] != "":
            values[field] = source[key]
    return Settings(**values)

"""Build the F02.01 ML binding inputs from the tenant vault."""

import uuid
from contextlib import nullcontext

from veritrace_ai.authz import AIRequestContext, require, require_evidence_granted

from . import strictjson
from .errors import BadRequest, NotVisible, PayloadTooLarge


class VaultMLInputs:
    def __init__(self, db, vault, *, max_bytes: int):
        self.db = db
        self.vault = vault
        self.max_bytes = max_bytes

    def prepare(self, ctx: AIRequestContext, evidence_id: str, *, version: int,
                claimed_sha256: str | None = None, tx=None) -> dict:
        """Read the exact approved input and return arguments for the mandatory-profile ML service."""
        require(ctx, "ai.ml.infer")
        try:
            identity = str(uuid.UUID(evidence_id))
        except (AttributeError, TypeError, ValueError) as error:
            raise NotVisible() from error
        if type(version) is not int or not 1 <= version <= 2**31 - 1:
            raise BadRequest("An exact evidence version is required.")
        require_evidence_granted(ctx, identity, ctx.tenant_id)
        with (self.db.tenant_tx(ctx.tenant_id) if tx is None else nullcontext(tx)) as t:
            row = t.one("SELECT tenant_id, raw_sha256, storage_ref, size_bytes FROM vt.evidence "
                        "WHERE evidence_id = $1 AND version = $2 AND tenant_id = $3 AND state = 'PUBLISHED'",
                        identity, version, ctx.tenant_id)
            if row is None:
                raise NotVisible()
            require_evidence_granted(ctx, identity, str(row["tenant_id"]))
            digest = bytes(row["raw_sha256"])
            if claimed_sha256 is not None and claimed_sha256 != digest.hex():
                raise BadRequest("The evidence digest differs from its stored reference.",
                                 detail={"reason": "CONTRADICTORY_EVIDENCE_DIGEST"})
            if row["size_bytes"] > self.max_bytes:
                raise PayloadTooLarge(detail={"max_bytes": self.max_bytes})
            content = self.vault.read_verified(row["storage_ref"], ctx.tenant_id, digest,
                                               expected_size=row["size_bytes"])
        try:
            unit = strictjson.loads_object(content)
        except strictjson.StrictJSONError as error:
            raise BadRequest("The evidence is not a valid ML JSON unit.",
                             detail={"reason": "UNIT_DERIVATION_MISMATCH"}) from error
        record = {"evidenceId": identity, "evidenceVersion": str(version), "tenantId": ctx.tenant_id,
                  "sha256": digest.hex()}
        return {"unit": unit, "input_refs": [dict(record)], "evidence_records": [record],
                "evidence_contents": {identity: content}, "unit_derivation": "UNIT_JSON_V1"}

"""Collection runs, interrupted-collection recovery, collection evidence manifests and source provenance.

A *collection run* reads items from one authorized synthetic source and captures them into the spool. Its
acquisition identities are derived deterministically from (run id, item index), so a run that is interrupted
and resumed captures the same item under the same identity and the receiver deduplicates it. The run journal
is append-only JSON lines with an fsync per record; a torn final line from a crash is detected and recorded,
never silently repaired.

At the end of a run the collector signs a *collection manifest* (``veritrace.collection-manifest/v1``) that
lists every item it captured, with digest, size and sequence, plus every coverage gap it knows about. The
manifest is submitted as ordinary DATA evidence, so its bytes are preserved and sealed by the product like
any other original. It states what the collector claims; it does not prove completeness of the source.

``source_provenance`` builds the receiver-side provenance projection of one admitted item from stored facts
only (no inference): source, attributed asset version, collector, enrollment, key fingerprint, profile
version and digest, epoch, sequence classification, claimed clocks and receipt time.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass, field
from typing import Callable, Iterable

from veritrace_math import jcs

from . import envelope as E
from . import vault_io
from .spool import Spool, SpoolEntry

MANIFEST_SCHEMA = "veritrace.collection-manifest/v1"
MANIFEST_MEDIA = "application/vnd.veritrace.collection-manifest+json"
MANIFEST_DOMAIN = b"VERITRACE/COLLECTION-MANIFEST/v1\x00"


def acquisition_id_for(run_id: str, index: int) -> str:
    """Stable identity for item ``index`` of a run: retries and resumed runs reuse it."""
    return "acq." + hashlib.sha256(f"{run_id}|{index}".encode()).hexdigest()[:40]


@dataclass
class SourceItem:
    """One item from an authorized *synthetic* source (a fixture), never a host or endpoint read."""
    index: int
    data: bytes
    media_type: str = "application/octet-stream"
    sequence: int | None = None
    acquired_at_claimed: str | None = None


@dataclass
class RunState:
    run_id: str
    planned: int = 0
    captured: dict[int, str] = field(default_factory=dict)      # index -> acquisition id
    failed: dict[int, str] = field(default_factory=dict)
    finished: bool = False
    torn_tail: bool = False


class CollectionJournal:
    def __init__(self, spool: Spool, run_id: str):
        if not E.ACQ_RE.match("run." + run_id[:56]) or "/" in run_id:
            raise ValueError("invalid run id")
        self.spool, self.run_id = spool, run_id
        self.name = "run-" + hashlib.sha256(run_id.encode()).hexdigest()[:32] + ".jsonl"

    def append(self, record: dict) -> None:
        line = (json.dumps(dict(record, run_id=self.run_id), sort_keys=True) + "\n").encode()
        rfd = vault_io.open_root(self.spool.root)
        try:
            dfd = vault_io.walk_dirs(rfd, ("runs",), create=True)
        finally:
            os.close(rfd)
        try:
            fd = os.open(self.name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=dfd)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise vault_io.VaultIntegrityError("JOURNAL_NOT_REGULAR")
                os.write(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            os.close(dfd)

    def state(self) -> RunState:
        st = RunState(self.run_id)
        try:
            raw = vault_io.read_beneath(self.spool.root, ("runs", self.name), max_bytes=64 << 20)
        except vault_io.VaultMissing:
            return st
        lines = raw.split(b"\n")
        if lines and lines[-1] != b"":
            st.torn_tail = True       # crash during the last append: that record never completed
            lines = lines[:-1]
        for ln in lines:
            if not ln:
                continue
            r = json.loads(ln)
            if r["event"] == "PLANNED":
                st.planned = r["count"]
            elif r["event"] == "CAPTURED":
                st.captured[r["index"]] = r["acquisition_id"]
                st.failed.pop(r["index"], None)
            elif r["event"] == "FAILED":
                st.failed[r["index"]] = r["reason"]
            elif r["event"] == "FINISHED":
                st.finished = True
        return st


@dataclass
class RunContext:
    tenant_id: str
    collector_id: str
    enrollment_version: int
    source_id: str
    stream_id: str
    profile_version: int
    epoch_no: int
    key: E.LabCollectorKey


def run_collection(ctx: RunContext, spool: Spool, run_id: str, items: Iterable[SourceItem], *, planned: int,
                   interrupt_after: int | None = None, emitted_at: Callable[[], str] | None = None) -> RunState:
    """Capture (or resume capturing) a run. ``interrupt_after`` simulates a crash after N new captures."""
    j = CollectionJournal(spool, run_id)
    st = j.state()
    if st.torn_tail:
        j.append({"event": "TORN_TAIL_DETECTED"})
    if st.planned == 0:
        j.append({"event": "PLANNED", "count": planned})
    if st.finished:
        return st
    new = 0
    for it in items:
        acq = acquisition_id_for(run_id, it.index)
        if it.index in st.captured and spool.get(acq) is not None:
            continue                               # resumed: already captured under the same identity
        env = E.build(kind="DATA", tenant_id=ctx.tenant_id, collector_id=ctx.collector_id,
                      enrollment_version=ctx.enrollment_version, source_id=ctx.source_id, stream_id=ctx.stream_id,
                      profile_version=ctx.profile_version, epoch_no=ctx.epoch_no, sequence=it.sequence,
                      acquisition_id=acq,
                      payload={"sha256": hashlib.sha256(it.data).hexdigest(), "size": len(it.data),
                               "media_type": it.media_type},
                      clocks={"acquired_at_claimed": it.acquired_at_claimed,
                              "emitted_at_claimed": emitted_at() if emitted_at else None})
        canonical, sig = E.sign(env, ctx.key)
        sub = E.parse_and_verify(canonical, sig, ctx.key.public_key)
        if interrupt_after is not None and new >= interrupt_after:
            raise InterruptedError(f"simulated interruption before item {it.index}")
        spool.capture(canonical=canonical, signature=sig, submission=sub, chunks=[it.data])
        j.append({"event": "CAPTURED", "index": it.index, "acquisition_id": acq,
                  "sha256": sub.payload_sha256.hex(), "size": sub.payload_size, "sequence": it.sequence})
        st.captured[it.index] = acq
        new += 1
    return st


def finish_run(ctx: RunContext, spool: Spool, run_id: str, *, started_at_claimed: str | None,
               finished_at_claimed: str | None, sequence: int | None = None) -> tuple[bytes, SpoolEntry]:
    """Build, sign and spool the collection manifest for a run (as a DATA submission)."""
    j = CollectionJournal(spool, run_id)
    st = j.state()
    items = []
    for idx in sorted(st.captured):
        e = spool.get(st.captured[idx])
        if e is None:
            continue
        items.append({"index": idx, "acquisition_id": e.acquisition_id, "sha256": e.payload_sha256,
                      "size": e.payload_size, "sequence": e.sequence})
    coverage = [{"index": i, "kind": "NOT_CAPTURED", "reason": r} for i, r in sorted(st.failed.items())]
    missing = sorted(set(range(st.planned)) - set(st.captured) - set(st.failed))
    coverage += [{"index": i, "kind": "NOT_CAPTURED", "reason": "RUN_ENDED_BEFORE_ITEM"} for i in missing]
    if st.torn_tail:
        coverage.append({"kind": "JOURNAL_TORN_TAIL", "reason": "INTERRUPTED_APPEND"})
    leaf = [hashlib.sha256(jcs.canonicalize_value(i)).hexdigest() for i in items]
    body = {"schema": MANIFEST_SCHEMA, "tenant_id": ctx.tenant_id, "collector_id": ctx.collector_id,
            "enrollment_version": ctx.enrollment_version, "key_fingerprint": ctx.key.fingerprint,
            "source_id": ctx.source_id, "stream_id": ctx.stream_id, "profile_version": ctx.profile_version,
            "epoch_no": ctx.epoch_no, "run_id": run_id, "planned": st.planned, "items": items,
            "item_digest_list_sha256": hashlib.sha256("".join(leaf).encode()).hexdigest(),
            "coverage": coverage, "started_at_claimed": started_at_claimed,
            "finished_at_claimed": finished_at_claimed,
            "scope_note": "Collector claim of what it captured from an authorized synthetic source; not proof of "
                          "source completeness, authenticity or factual correctness."}
    body_jcs = jcs.canonicalize_value(body)
    signed = jcs.canonicalize_value({"manifest": body,
                                     "signature": E.b64u(ctx.key.sign_domain(MANIFEST_DOMAIN, body_jcs))})
    acq = "man." + hashlib.sha256(run_id.encode()).hexdigest()[:40]
    env = E.build(kind="DATA", tenant_id=ctx.tenant_id, collector_id=ctx.collector_id,
                  enrollment_version=ctx.enrollment_version, source_id=ctx.source_id, stream_id=ctx.stream_id,
                  profile_version=ctx.profile_version, epoch_no=ctx.epoch_no, sequence=sequence, acquisition_id=acq,
                  payload={"sha256": hashlib.sha256(signed).hexdigest(), "size": len(signed),
                           "media_type": MANIFEST_MEDIA},
                  clocks={"acquired_at_claimed": finished_at_claimed, "emitted_at_claimed": finished_at_claimed})
    canonical, sig = E.sign(env, ctx.key)
    sub = E.parse_and_verify(canonical, sig, ctx.key.public_key)
    entry = spool.capture(canonical=canonical, signature=sig, submission=sub, chunks=[signed])
    j.append({"event": "FINISHED", "manifest_acquisition_id": acq, "items": len(items)})
    return signed, entry


def verify_collection_manifest(data: bytes, public_key: bytes) -> dict:
    """Receiver/auditor check of a collection manifest's collector signature and canonical form."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    obj = jcs.parse_strict(data)
    if jcs.canonicalize_value(obj) != data or set(obj) != {"manifest", "signature"}:
        raise ValueError("MANIFEST_NOT_CANONICAL")
    body = obj["manifest"]
    if body.get("schema") != MANIFEST_SCHEMA:
        raise ValueError("MANIFEST_SCHEMA")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            E.unb64u(obj["signature"], max_len=64), MANIFEST_DOMAIN + jcs.canonicalize_value(body))
    except InvalidSignature as e:
        raise ValueError("MANIFEST_SIGNATURE_INVALID") from e
    leaf = [hashlib.sha256(jcs.canonicalize_value(i)).hexdigest() for i in body["items"]]
    if hashlib.sha256("".join(leaf).encode()).hexdigest() != body["item_digest_list_sha256"]:
        raise ValueError("MANIFEST_ITEM_LIST_DIGEST")
    return body


def source_provenance(observation: dict, *, profile: dict, attribution: dict | None) -> dict:
    """Receiver-side provenance projection of one admitted item, from stored facts only."""
    return {
        "schema": "veritrace.source-provenance/v1",
        "evidence_id": observation.get("evidence_id"),
        "intake_id": observation.get("intake_id"),
        "source": {"source_id": observation["source_id"], "stream_id": observation["stream_id"],
                   "profile_version": profile["profile_version"], "profile_sha256": profile["profile_sha256"],
                   "sequence_semantics": profile["sequence_semantics"]},
        "asset_attribution": attribution or {"status": "UNATTRIBUTED"},
        "collector": {"collector_id": observation["collector_id"],
                      "enrollment_version": observation["enrollment_version"],
                      "key_fingerprint": observation["key_fingerprint"]},
        "epoch_no": observation["epoch_no"], "sequence": observation["sequence"],
        "classification": observation["classification"], "gap": observation.get("gap"),
        "acquisition_id": observation["acquisition_id"], "envelope_sha256": observation["envelope_sha256"],
        "clocks": {"acquired_at_claimed": observation.get("acquired_at_claimed"),
                   "emitted_at_claimed": observation.get("emitted_at_claimed"),
                   "received_at": observation.get("received_at"), "receipt_clock": "server-utc",
                   "claimed_clocks_verified": False},
        "scope_note": "Attribution and claimed clocks are context, not proof of origin or time.",
    }


__all__ = ["SourceItem", "RunContext", "run_collection", "finish_run", "verify_collection_manifest",
           "acquisition_id_for", "source_provenance", "CollectionJournal", "MANIFEST_MEDIA"]

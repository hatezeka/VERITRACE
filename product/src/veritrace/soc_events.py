"""Bind the published SOC event service to its canonical PostgreSQL tables."""

import uuid
from contextlib import contextmanager

from veritrace_soc.common import iso, stable_id
from veritrace_soc.events import EventService
from veritrace_soc.store import StaleRevision

from .errors import StateNotReady
from .soc_audit import SocAudit
from .soc_gaps import GapJournal


def event_record(row):
    source, receipt = row["source_time"], row["receipt_time"]
    skew_ms = None
    if source is not None and row["clock_quality"] in ("SYNCHRONIZED", "SKEWED"):
        skew_ms = int((source - receipt).total_seconds() * 1000)
    attribution = row["attribution"]
    profile = row.get("profile") or {}
    return {
        "event_id": str(row["event_id"]), "tenant_id": str(row["tenant_id"]),
        "event_revision": row["event_revision"], "observation_id": row["observation_id"],
        "parser": {"profile_id": attribution.get("profile_id"), "version": row["profile_version"]},
        "state": row["state"], "superseded_by": row["superseded_by"], "revision": row["revision"],
        "status": row["parse_state"], "parse_issues": row["parse_issues"], "fields": row["fields"],
        "field_sources": profile.get("field_map", {}),
        "times": {"source_time": iso(source), "receipt_time": iso(receipt), "effective_time": iso(row["effective_time"]),
                  "effective_basis": row["effective_basis"], "clock_quality": row["clock_quality"], "skew_ms": skew_ms},
        "attribution": attribution, "uncertainty": row["uncertainty"],
        "stream": {"stream_id": row["stream_id"], "epoch": row["stream_epoch"],
                   "sequence": None if row["sequence"] is None else int(row["sequence"])},
        "raw": {"digest": row["raw_digest"], "evidence_ref": row["evidence_ref"], "size": row["raw_size"]},
        "sequence_observation": row["sequence_observation"], "digest": row["digest"],
    }


EVENT_ROWS = ("SELECT e.*, p.profile FROM vt.soc_event e JOIN vt.soc_source_profile p "
              "ON (p.tenant_id, p.source_id, p.version) = (e.tenant_id, e.source_id, e.profile_version)")


class EventRepository:
    """The event service port bound to one tenant/source transaction and lock."""

    def __init__(self, tx, tenant_id: str, source_id: str):
        self.tenant_id = tenant_id
        self.bound = EventTransaction(tx, tenant_id, source_id)

    @contextmanager
    def transaction(self, tenant_id):
        if tenant_id != self.tenant_id:
            raise ValueError("SOC event repository tenant changed")
        yield self.bound

    def read(self, tenant_id, table, key):
        with self.transaction(tenant_id) as t:
            return t.get(table, key)

    def scan(self, tenant_id, table, predicate):
        with self.transaction(tenant_id) as t:
            return t.scan(table, predicate)


class EventTransaction:
    def __init__(self, tx, tenant_id: str, source_id: str):
        self.tx, self.tenant_id, self.source_id = tx, tenant_id, source_id

    def scan(self, table, predicate):
        if table != "source_profile":
            raise ValueError("SOC event repository only scans source profiles")
        rows = self.tx.q("SELECT profile, state, digest, approved_by, revision FROM vt.soc_source_profile "
                         "WHERE source_id = $1", self.source_id)
        return [row for row in rows if predicate(row)]

    def get(self, table, key):
        if table == "source_profile":
            version = key.removeprefix(self.source_id + "@")
            return self.tx.one("SELECT profile, state, digest, approved_by, revision FROM vt.soc_source_profile "
                               "WHERE source_id = $1 AND version = $2", self.source_id, version)
        if table == "event":
            event_id, revision = key.split("#", 1)
            row = self.tx.one(EVENT_ROWS + " WHERE e.event_id = $1 AND e.event_revision = $2",
                              event_id, int(revision))
            return None if row is None else event_record(row)
        if table == "event_conflict":
            return self.tx.one("SELECT conflict_id FROM vt.soc_event_conflict WHERE conflict_id = $1", key)
        raise ValueError("Unsupported SOC event table")

    def insert(self, table, key, record):
        if table == "source_profile":
            profile = record["profile"]
            self.tx.run("INSERT INTO vt.soc_source_profile (tenant_id, source_id, version, profile, digest, state, approved_by) "
                        "VALUES ($1,$2,$3,$4,$5,$6,$7)", self.tenant_id, self.source_id, profile["version"], profile,
                        record["digest"], record["state"], record["approved_by"])
        elif table == "event":
            self._insert_event(key, record)
        elif table == "event_conflict":
            self.tx.run("INSERT INTO vt.soc_event_conflict (tenant_id, conflict_id, event_id, observation_id, "
                        "original_digest, competing_digest, recorded_at, state) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
                        self.tenant_id, key, record["event_id"], record["observation_id"], record["original_digest"],
                        record["competing_digest"], record["recorded_at"], record["state"])
        else:
            raise ValueError("Unsupported SOC event insert")

    def _insert_event(self, key, record):
        times, stream, raw = record["times"], record["stream"], record["raw"]
        self.tx.run(
            "INSERT INTO vt.soc_event (tenant_id,event_id,event_revision,observation_id,source_id,profile_version,"
            "state,parse_state,fields,parse_issues,source_time,receipt_time,effective_time,effective_basis,clock_quality,"
            "attribution,uncertainty,raw_digest,evidence_ref,stream_id,sequence,digest,sequence_observation,raw_size,"
            "stream_epoch,work_subject_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,"
            "$20,$21,$22,$23,$24,$25,$26)",
            self.tenant_id, record["event_id"], record["event_revision"], record["observation_id"], self.source_id,
            record["parser"]["version"], record["state"], record["status"], record["fields"], record["parse_issues"],
            times["source_time"], times["receipt_time"], times["effective_time"], times["effective_basis"],
            times["clock_quality"], record["attribution"], record["uncertainty"], raw["digest"], raw["evidence_ref"],
            stream["stream_id"], stream["sequence"], record["digest"], record["sequence_observation"], raw["size"],
            stream["epoch"], stable_id("SOC_DETECT_EVALUATE", key),
        )

    def update(self, table, key, record, *, expected_revision):
        if table == "source_profile":
            version = key.removeprefix(self.source_id + "@")
            changed = self.tx.run("UPDATE vt.soc_source_profile SET state = $3, revision = revision + 1 "
                                  "WHERE source_id = $1 AND version = $2 AND revision = $4",
                                  self.source_id, version, record["state"], expected_revision)
        elif table == "event":
            event_id, revision = key.split("#", 1)
            changed = self.tx.run("UPDATE vt.soc_event SET state = $3, superseded_by = $4, revision = revision + 1 "
                                  "WHERE event_id = $1 AND event_revision = $2 AND revision = $5",
                                  event_id, int(revision), record["state"], record["superseded_by"], expected_revision)
        else:
            raise ValueError("Unsupported SOC event update")
        if changed != 1:
            raise StaleRevision(detail={"reason": "STALE_REVISION"})
        return self.get(table, key)

    def enqueue(self, kind, subject_id, payload_digest=None):
        if kind != "SOC_DETECT_EVALUATE":
            raise ValueError("Unsupported SOC event work kind")
        self.tx.run("INSERT INTO vt.work (work_id, tenant_id, kind, subject_id, state) VALUES ($1,$2,$3,$4,'QUEUED') "
                    "ON CONFLICT (tenant_id, kind, subject_id) DO NOTHING",
                    str(uuid.uuid4()), self.tenant_id, kind, stable_id(kind, subject_id))


class DurableEvents:
    def __init__(self, db):
        self.db = db

    @staticmethod
    def _bind(t, tenant_id, source_id, *, correlation_id="-"):
        t.run("SELECT pg_advisory_xact_lock(hashtextextended('soc-event:' || $1::text || ':' || $2::text, 0))",
              tenant_id, source_id)
        def sequence(actor, event):
            journal = GapJournal(t, tenant_id, write=True)
            return journal.observe_event(actor, event, correlation_id=correlation_id)

        return EventService(EventRepository(t, tenant_id, source_id), SocAudit(t), sequence_hook=sequence)

    def register_profile(self, principal, profile, *, correlation_id):
        with self.db.tenant_tx(principal.tenant_id) as t:
            events = self._bind(t, principal.tenant_id, profile.source_id)
            return events.register_profile(principal, profile, correlation_id=correlation_id)

    def ingest(self, principal, raw, *, correlation_id):
        denied = None
        with self.db.tenant_tx(principal.tenant_id) as t:
            events = self._bind(t, principal.tenant_id, raw.source_id, correlation_id=correlation_id)
            if raw.evidence_ref is not None:
                self._validate_vault_ref(t, raw.evidence_ref, raw.payload)
            try:
                return events.ingest(principal, raw, correlation_id=correlation_id)
            except StateNotReady as error:
                if error.detail.get("reason") != "NO_APPROVED_PROFILE":
                    raise
                # The only write on this path is the refusal audit.
                denied = error
        raise denied

    @staticmethod
    def _validate_vault_ref(t, reference, payload):
        from veritrace_soc.common import bytes_digest
        from veritrace_soc.model import EvidenceKind

        from .errors import BadRequest, NotVisible

        try:
            evidence_id = str(uuid.UUID(reference.ref_id))
            version = int(reference.version)
        except (TypeError, ValueError) as error:
            raise BadRequest("A versioned original-evidence reference is required.") from error
        if reference.kind != EvidenceKind.EVIDENCE or not 1 <= version <= 2**31 - 1 or str(version) != reference.version:
            raise BadRequest("A versioned original-evidence reference is required.")
        row = t.one("SELECT raw_sha256 FROM vt.evidence WHERE evidence_id = $1 AND version = $2 AND state = 'PUBLISHED'",
                    evidence_id, version)
        if row is None:
            raise NotVisible()
        stored = "sha256:" + bytes(row["raw_sha256"]).hex()
        if reference.digest != stored or bytes_digest(payload) != stored:
            raise BadRequest("The evidence reference and submitted bytes must match the stored digest.",
                             detail={"reason": "CONTRADICTORY_EVIDENCE_DIGEST"})

"""Durable, tenant-scoped replay of the published Engine H boundary."""

import hashlib
import json
from dataclasses import asdict
from fractions import Fraction

from veritrace_c02 import gaps as H
from veritrace_c02.common import ValidationError
from veritrace_soc.common import ValidationFailed, parse_rfc3339, to_ms
from veritrace_soc.missing import MissingEvidenceBoundary, StreamConfig
from veritrace_soc.model import Actor

from .errors import DependencyUnavailable, NotVisible, StateNotReady
from .soc_audit import SocAudit


MAX_REPLAY_INPUTS = 10_000
TIME_ARGUMENTS = {"observe": "receipt_time", "heartbeat": "receipt_time", "evaluate": "now",
                  "close_scope": "at", "revise_basis": "at"}
OPERATIONS = frozenset((*TIME_ARGUMENTS, "configure_stream", "register_epoch", "record_delay_sample"))


class ReplayAudit:
    def append(self, **_event):
        # Replaying a committed input never appends a second product audit event.
        pass


def configuration_input(config: StreamConfig) -> dict:
    raw = asdict(config)
    raw.pop("tenant_id")
    grace = raw["grace"]
    if isinstance(config.grace, H.AdaptiveGracePolicy):
        grace["kind"] = "adaptive"
        grace["quantile"] = str(config.grace.quantile)
    else:
        grace["kind"] = "fixed"
    return raw


def stream_configuration(tenant_id: str, body: dict) -> StreamConfig:
    try:
        if "tenant_id" in body:
            raise ValueError("caller supplied tenant")
        settings = dict(body)
        grace = dict(settings.pop("grace"))
        kind = grace.pop("kind")
        if kind == "adaptive":
            grace["quantile"] = Fraction(str(grace["quantile"]))
            policy = H.AdaptiveGracePolicy(**grace)
        elif kind == "fixed":
            policy = H.FixedGracePolicy(**grace)
        else:
            raise ValueError("unknown grace policy")
        heartbeat = settings["heartbeat"]
        if heartbeat is not None:
            H.HeartbeatPolicy(*heartbeat)
            settings["heartbeat"] = tuple(heartbeat)
        if type(settings["clock_qualified"]) is not bool or type(settings["contiguous"]) is not bool:
            raise ValueError("explicit boolean required")
        return StreamConfig(tenant_id=tenant_id, grace=policy, **settings)
    except (KeyError, TypeError, ValueError, ZeroDivisionError, ValidationError) as error:
        raise ValidationFailed(["INVALID_STREAM_CONFIGURATION"]) from error


def _digest(result):
    # Keep 64-bit sequence numbers exact in this internal replay record.
    return hashlib.sha256(json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                                     allow_nan=False).encode()).digest()


class GapJournal:
    def __init__(self, tx, tenant_id: str, *, capacity: int | None = None, write: bool = False):
        self.t, self.tenant_id, self.writable = tx, tenant_id, write
        if write:
            tx.run("SELECT pg_advisory_xact_lock(hashtextextended('soc-gap:' || $1::text, 0))", tenant_id)
        rows = tx.q("SELECT * FROM vt.soc_gap_input ORDER BY position LIMIT $1", MAX_REPLAY_INPUTS + 1)
        if len(rows) > MAX_REPLAY_INPUTS:
            raise DependencyUnavailable("The Engine H replay limit was exceeded.")
        self.position = len(rows)
        self.capacity = rows[0]["capacity"] if rows else capacity
        if write and capacity is not None and self.capacity != capacity:
            raise StateNotReady(detail={"reason": "ENGINE_H_CAPACITY_CHANGE_REQUIRES_QUALIFICATION"})
        self.boundary = None
        if self.capacity is None:
            return
        self.boundary = MissingEvidenceBoundary(ReplayAudit(), max_open_gaps_per_epoch=self.capacity)
        for position, row in enumerate(rows, 1):
            actor = Actor(str(row["principal_id"]), tenant_id, tuple(row["roles"]))
            prior = self._apply(actor, row["operation"], row["parameters"], row["correlation_id"])
            if row["position"] != position or row["capacity"] != self.capacity or _digest(prior) != row["output_sha256"]:
                raise DependencyUnavailable("Stored Engine H replay could not be verified.")
        self.boundary.audit = SocAudit(tx)

    def _apply(self, actor, operation, data, correlation_id):
        if operation not in OPERATIONS:
            raise ValueError("Unknown Engine H operation")
        if operation == "configure_stream":
            profile = stream_configuration(actor.tenant_id, data)
            return self.boundary.configure_stream(actor, profile, correlation_id=correlation_id)
        params = dict(data)
        if operation in TIME_ARGUMENTS:
            name = TIME_ARGUMENTS[operation]
            params[name] = parse_rfc3339(params[name])
            if params[name] is None:
                raise ValidationFailed(["INVALID_OBSERVATION_TIME"])
        if operation not in ("heartbeat", "record_delay_sample"):
            params["correlation_id"] = correlation_id
        return getattr(self.boundary, operation)(actor, **params)

    def append(self, actor, operation, parameters, *, correlation_id):
        if not self.writable or actor.tenant_id != self.tenant_id:
            raise NotVisible()
        if self.boundary is None:
            raise StateNotReady(detail={"reason": "NO_APPROVED_ENGINE_H_CAPACITY"})
        if self.position >= MAX_REPLAY_INPUTS:
            raise DependencyUnavailable("The Engine H replay limit was reached.")
        if operation == "configure_stream":
            existing = self.t.one("SELECT heartbeat FROM vt.soc_stream WHERE source_id=$1 AND stream_id=$2",
                                  parameters["source_id"], parameters["stream_id"])
            requested = parameters["heartbeat"]
            heartbeat = None if requested is None else list(requested)
            if existing is not None and existing["heartbeat"] != heartbeat:
                raise StateNotReady(detail={"reason": "ENGINE_H_HEARTBEAT_POLICY_IMMUTABLE"})
        result = self._apply(actor, operation, parameters, correlation_id)
        self.position += 1
        self.t.run("INSERT INTO vt.soc_gap_input (tenant_id,position,principal_id,roles,capacity,operation,parameters,"
                   "correlation_id,output_sha256) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
                   self.tenant_id, self.position, actor.principal_id, tuple(actor.roles), self.capacity, operation,
                   parameters, correlation_id, _digest(result))
        self._project(actor, operation, parameters, result)
        return result

    def _project(self, actor, operation, params, result):
        t, tenant = self.t, self.tenant_id
        if operation == "configure_stream":
            t.run("INSERT INTO vt.soc_stream (tenant_id,source_id,stream_id,profile_version,semantics,heartbeat,"
                  "grace_policy,clock_qualified) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) "
                  "ON CONFLICT (tenant_id,source_id,stream_id) DO UPDATE SET heartbeat=EXCLUDED.heartbeat,"
                  "grace_policy=EXCLUDED.grace_policy,clock_qualified=EXCLUDED.clock_qualified,revision=vt.soc_stream.revision+1",
                  tenant, params["source_id"], params["stream_id"], params["profile_version"],
                  "CONTIGUOUS" if params["contiguous"] else "UNSEQUENCED",
                  None if params["heartbeat"] is None else list(params["heartbeat"]),
                  params["grace"], params["clock_qualified"])
        elif operation == "register_epoch":
            t.run("INSERT INTO vt.soc_epoch (tenant_id,source_id,stream_id,epoch_id,authenticated,start_sequence,"
                  "basis_ref,registered_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) "
                  "ON CONFLICT (tenant_id,source_id,stream_id,epoch_id) DO NOTHING",
                  tenant, params["source_id"], params["stream_id"], params["epoch"], params["authenticated"],
                  params["start_sequence"], params["basis_ref"], actor.principal_id)
        elif operation == "observe":
            t.run("INSERT INTO vt.soc_observation (tenant_id,source_id,stream_id,epoch_id,observation_id,sequence,"
                  "evidence_id,digest,receipt_ms,arrival,classification) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) "
                  "ON CONFLICT (tenant_id,source_id,stream_id,epoch_id,observation_id) DO NOTHING",
                  tenant, params["source_id"], params["stream_id"], params["epoch"], params["observation_id"],
                  params["sequence"], params["evidence_id"], bytes.fromhex(params["digest_hex"]),
                  to_ms(parse_rfc3339(params["receipt_time"])), result["engine_arrival"], result["classification"])
        elif operation == "heartbeat" and result != "NO_HEARTBEAT_CONTRACT":
            t.run("INSERT INTO vt.soc_heartbeat (tenant_id,source_id,stream_id,heartbeat_id,epoch_id,receipt_ms,outcome)"
                  " VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (tenant_id,source_id,stream_id,heartbeat_id) DO NOTHING",
                  tenant, params["source_id"], params["stream_id"], params["heartbeat_id"], params["epoch"],
                  to_ms(parse_rfc3339(params["receipt_time"])), result)
        if operation == "observe":
            self._project_gaps({*result["gaps_opened"], *(item["gap_id"] for item in result["transitions"])})
        elif operation == "evaluate":
            self._project_gaps({item["gap_id"] for item in result})
        elif operation in ("close_scope", "revise_basis"):
            self._project_gaps({result["gap_id"]})

    def _project_gaps(self, changed):
        if not changed:
            return
        engine = self.boundary.engine
        for scope in engine.scopes():
            history = engine.history_records(scope)
            parents = {gap.parent for gap in history if gap.gap_id in changed and gap.parent is not None}
            for gap in history:
                if gap.gap_id not in changed | parents and gap.parent not in parents:
                    continue
                self.t.run(
                    "INSERT INTO vt.soc_gap (tenant_id,gap_id,source_id,stream_id,epoch_id,lo,hi,state,coarse,"
                    "unknown_cause,premature_confirmation,basis_time_ms,revealed_by,parent_gap_id,superseded_by) "
                    "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) "
                    "ON CONFLICT (tenant_id,gap_id) DO UPDATE SET state=EXCLUDED.state, unknown_cause=EXCLUDED.unknown_cause,"
                    " premature_confirmation=EXCLUDED.premature_confirmation, basis_time_ms=EXCLUDED.basis_time_ms,"
                    " superseded_by=EXCLUDED.superseded_by,"
                    " revision=vt.soc_gap.revision+1 WHERE (vt.soc_gap.state,vt.soc_gap.unknown_cause,"
                    " vt.soc_gap.premature_confirmation,vt.soc_gap.basis_time_ms,vt.soc_gap.superseded_by) IS DISTINCT FROM "
                    "(EXCLUDED.state,EXCLUDED.unknown_cause,EXCLUDED.premature_confirmation,EXCLUDED.basis_time_ms,"
                    " EXCLUDED.superseded_by)",
                    self.tenant_id, gap.gap_id, scope.source, scope.stream, scope.epoch, gap.lo, gap.hi, gap.state.value,
                    gap.coarse, gap.unknown_cause, gap.premature_confirmation, gap.basis_time, gap.revealed_by,
                    gap.parent, gap.superseded_by,
                )

    def observe_event(self, actor, event: dict, *, correlation_id: str):
        stream = event["stream"]
        source = event["attribution"]["source_id"]
        if self.boundary is None or not self.t.one("SELECT 1 AS configured FROM vt.soc_stream WHERE source_id=$1 "
                                                   "AND stream_id=$2", source, stream["stream_id"]):
            return {"classification": "UNAVAILABLE", "detail": "NO_STREAM_CONTRACT", "is_missing_evidence": False}
        epoch = stream["epoch"] or self.boundary.current_epoch(self.tenant_id, source, stream["stream_id"])
        return self.append(actor, "observe", {
            "source_id": source, "stream_id": stream["stream_id"], "epoch": epoch or "unregistered-epoch",
            "sequence": stream["sequence"], "evidence_id": event["event_id"], "digest_hex": event["raw"]["digest"][7:],
            "receipt_time": event["times"]["receipt_time"], "observation_id": event["observation_id"],
        }, correlation_id=correlation_id)


class DurableGaps:
    def __init__(self, db, *, capacity: int | None):
        self.db, self.capacity = db, capacity

    def apply(self, actor, operation, parameters, *, correlation_id):
        with self.db.tenant_tx(actor.tenant_id) as t:
            journal = GapJournal(t, actor.tenant_id, capacity=self.capacity, write=True)
            return journal.append(actor, operation, parameters, correlation_id=correlation_id)

    def register_collector_epoch(self, actor, source, stream, epoch_no, *, correlation_id):
        from veritrace_soc.authz import require

        require(actor, "soc.gap.adjudicate")
        with self.db.tenant_tx(actor.tenant_id) as t:
            journal = GapJournal(t, actor.tenant_id, capacity=self.capacity, write=True)
            found = t.one("SELECT epoch_id, start_sequence FROM vt.collector_epoch WHERE source_id=$1 "
                          "AND stream_id=$2 AND epoch_no=$3 AND state IN ('ACTIVE','ENDED') AND authorized_by IS NOT NULL",
                          source, stream, epoch_no)
            if found is None:
                raise NotVisible()
            epoch = str(found["epoch_id"])
            journal.append(actor, "register_epoch", {
                "source_id": source, "stream_id": stream, "epoch": epoch, "authenticated": True,
                "start_sequence": found["start_sequence"], "basis_ref": epoch,
            }, correlation_id=correlation_id)
            return epoch

    def list(self, actor, *, source_id=None):
        from veritrace_soc.authz import require

        require(actor, "soc.gap.read")
        with self.db.tenant_tx(actor.tenant_id) as t:
            if not t.one("SELECT 1 AS configured FROM vt.soc_stream WHERE ($1::text IS NULL OR source_id=$1) LIMIT 1",
                         source_id):
                return None
            journal = GapJournal(t, actor.tenant_id)
            if journal.boundary is None:
                raise DependencyUnavailable("The configured Engine H stream has no replay record.")
            return journal.boundary.gaps(actor, source_id=source_id)

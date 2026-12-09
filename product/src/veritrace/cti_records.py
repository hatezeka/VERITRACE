"""Store local TAXII envelope admission in the existing CTI tables."""

from veritrace_soc.common import bytes_digest, iso
from veritrace_soc.cti import CtiService

from .errors import Conflict, NotVisible
from .soc_audit import SocAudit
from .soc_detection import DetectionRepository, DetectionTransaction


class CtiTransaction(DetectionTransaction):
    def __init__(self, tx, tenant, received_by, collection=None, source=None, envelope_digest=None):
        super().__init__(tx, tenant)
        self.collection, self.source, self.envelope_digest = collection, source, envelope_digest
        self.received_by = received_by

    def get(self, table, key):
        if table == "cti_collection":
            return self.tx.one("SELECT * FROM vt.cti_collection WHERE collection_id=$1", key)
        if table == "cti_source":
            return self.tx.one(
                "SELECT *, decided_by AS by, '[]'::jsonb AS history, recorded_at AS at FROM vt.cti_source WHERE source_id=$1",
                key,
            )
        if table != "cti_object":
            raise ValueError("Unsupported CTI lookup")
        ids = key.split("|")
        if len(ids) != 3:
            return None
        row = self.tx.one(
            "SELECT * FROM vt.cti_object WHERE (collection_id,stix_id,version)=($1,$2,$3)", *ids,
        )
        if row is None:
            return None
        observables = self.tx.q(
            "SELECT obs_type AS type,value,sco_id,conjunctive,validation FROM vt.cti_observable "
            "WHERE (collection_id,stix_id,version)=($1,$2,$3) ORDER BY obs_type,value", *ids,
        )
        history = self.tx.q(
            "SELECT at, actor, from_state, to_state, reason FROM vt.soc_lifecycle_history "
            "WHERE entity='CTI_OBJECT' AND entity_key=$1 ORDER BY seq", key,
        )
        return {**row, "key": key, "valid_from": iso(row["valid_from"]), "valid_until": iso(row["valid_until"]),
                "observables": observables,
                "history": [{"at": iso(item["at"]), "actor": str(item["actor"]), "from": item["from_state"],
                             "to": item["to_state"], "reason": item["reason"]} for item in history]}

    def scan(self, table, predicate):
        if table != "cti_object" or self.collection is None:
            raise ValueError("CTI intake scan requires an exact collection")
        return [row for row in self.tx.q("SELECT collection_id,stix_id,version FROM vt.cti_object WHERE collection_id=$1",
                                         self.collection) if predicate(row)]

    def insert(self, table, key, record):
        if table == "cti_collection":
            n = self.tx.run(
                "INSERT INTO vt.cti_collection (tenant_id,collection_id,name,classification,created_by,created_at) "
                "VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
                self.tenant, key, record["name"], record["classification"], record["created_by"], record["created_at"],
            )
            if not n:
                raise Conflict("The CTI collection already exists.")
        elif table == "cti_source":
            self.tx.run("INSERT INTO vt.cti_source (tenant_id,source_id,name,reliability,basis,decided_by,recorded_at) "
                        "VALUES ($1,$2,$3,$4,$5,$6,$7)", self.tenant, key, record["name"], record["reliability"],
                        record["basis"], record["by"], record["at"])
        elif table == "cti_object":
            self._insert_object(key, record)
        elif table in ("cti_quarantine", "cti_conflict"):
            self._quarantine(key, record)
        else:
            raise ValueError("Unsupported CTI insert")

    def update(self, table, key, record, *, expected_revision):
        if table != "cti_source":
            raise ValueError("Unsupported CTI update")
        # This API qualifies intake only. Preserve the existing adjudicated source
        # record until a durable source-revision operation is available.
        current = self.require(table, key)
        if any(current[name] != record[name] for name in ("name", "reliability", "basis")):
            raise Conflict("The existing source requires a new adjudication revision.")
        return current

    def _insert_object(self, key, row):
        self.tx.run(
            "INSERT INTO vt.cti_object (tenant_id,collection_id,stix_id,version,stix_type,digest,object,state,"
            "assertion_kind,source_id,producer,producer_confidence,disposition_claim,valid_from,valid_until,"
            "revoked_in_source,matchable,predecessor,received_by,received_at,envelope_digest,warnings,evidence) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,'ACCEPTED',$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)",
            self.tenant, row["collection_id"], row["stix_id"], row["version"], row["stix_type"], row["digest"],
            row["object"], row["assertion_kind"], row["source_id"], row["producer"], row["producer_confidence"],
            row["disposition_claim"], row["valid_from"], row["valid_until"], row["revoked_in_source"], row["matchable"],
            row["predecessor"], row["received_by"], row["received_at"], row["envelope_digest"], tuple(row["warnings"]),
            row["evidence"],
        )
        for value in row["observables"]:
            self.tx.run(
                "INSERT INTO vt.cti_observable (tenant_id,collection_id,stix_id,version,obs_type,value,sco_id,conjunctive,validation)"
                " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING",
                self.tenant, row["collection_id"], row["stix_id"], row["version"], value["type"], value["value"],
                value["sco_id"], value["conjunctive"], value["validation"],
            )
        self._history("CTI_OBJECT", key, 1, row["history"][0])

    def _quarantine(self, key, row):
        conflict = row.get("key")
        if conflict is None:
            object_id, version = row.get("stix_id"), row.get("version")
            reasons, competing, observed = row["reasons"], row.get("digest"), row["received_at"]
        else:
            _, object_id, version = conflict.split("|")
            reasons, competing, observed = ["SAME_VERSION_DIFFERENT_DIGEST"], row["competing_digest"], row["recorded_at"]
        self.tx.run(
            "INSERT INTO vt.cti_quarantine (tenant_id,quarantine_id,collection_id,stix_id,version,digest,reasons,"
            "envelope_digest,competing_object,conflicts_with,source_id,received_by,received_at,original_digest) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
            self.tenant, key, self.collection, object_id, version, competing, tuple(reasons), self.envelope_digest,
            row.get("competing_object"), conflict, self.source, self.received_by, observed, row.get("original_digest"),
        )


def cti_operation(db, actor, method, cid, arguments):
    collection, source = arguments.get("collection_id"), arguments.get("source_id")
    envelope = arguments.get("envelope")
    with db.tenant_tx(actor.tenant_id) as t:
        if method != "get":
            t.run("SELECT pg_advisory_xact_lock(hashtextextended('cti:' || $1::text, 0))", actor.tenant_id)
        transaction = CtiTransaction(t, actor.tenant_id, actor.principal_id, collection, source,
                                     bytes_digest(envelope) if envelope else None)
        if method in ("receive", "get"):
            collection_id = collection if method == "receive" else arguments["key"].split("|", 1)[0]
            scope = transaction.get("cti_collection", collection_id)
            if scope is None or (scope["classification"] != "TLP:CLEAR" and str(scope["created_by"]) != actor.principal_id):
                raise NotVisible()
            if method == "receive" and transaction.get("cti_source", source) is None:
                raise NotVisible()
        service = CtiService(DetectionRepository(transaction), SocAudit(t))
        if method == "get":
            record = service.get(actor, **arguments)
            SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="cti.object.read",
                               resource_type="cti_object", resource_id=arguments["key"], outcome="SUCCESS",
                               correlation_id=cid)
            return record
        return getattr(service, method)(actor, **arguments, correlation_id=cid)

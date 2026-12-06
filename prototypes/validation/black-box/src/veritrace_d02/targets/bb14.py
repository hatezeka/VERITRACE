"""BB-14 fixture targets: unknown CTI ingestion (reserved/documentation indicators only).

Indicators are never resolved, visited or enriched over the network; enrichment goes only to the
evaluator's labelled test double."""
from __future__ import annotations

import ipaddress
import re

from .common import Base, stable_id

DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$")
TYPES = {"ipv4-addr", "ipv6-addr", "domain-name"}
RELATIONSHIPS = {"indicates", "related-to"}
OPINIONS = {"malicious": "SOURCE_REPORTED_MALICIOUS", "benign": "SOURCE_REPORTED_BENIGN", None: "UNASSESSED"}


def refang(v: str) -> tuple[str, bool]:
    out = v.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".").replace("[:]", ":")
    return out, out != v


class Correct(Base):
    TARGET_ID = "bb14-correct"

    def setup(self):
        self.ind: dict[str, dict] = {}

    def normalize(self, typ, value):
        value, defanged = refang(value.strip())
        if typ == "ipv4-addr":
            a = ipaddress.ip_address(value)
            if a.version != 4:
                raise ValueError
            return str(a), defanged
        if typ == "ipv6-addr":
            a = ipaddress.ip_address(value)
            if a.version != 6:
                raise ValueError
            return str(a), defanged
        value = value.lower().rstrip(".")
        if not DOMAIN.match(value):
            raise ValueError
        return value, defanged

    def version_ok(self, v):
        return v == "2.1"

    def attribution_ok(self, src):
        return isinstance(src, dict) and bool(src.get("id"))

    def assess(self, opinions):
        vals = {o for o in opinions.values() if o != "UNASSESSED"}
        if len(vals) > 1:
            return "CONFLICTING"
        return vals.pop() if vals else "UNASSESSED"

    def op_ingest(self, p, m):
        obj, src = p.get("object") or {}, p.get("source")
        if "spec_version" not in obj or obj.get("type") not in TYPES | {"relationship"}:
            return {"result": "INVALID_INPUT"}
        if not self.version_ok(obj["spec_version"]):
            return {"result": "UNSUPPORTED_VERSION"}
        if obj["type"] == "relationship":
            if obj.get("relationship_type") not in RELATIONSHIPS:
                return {"result": "UNSUPPORTED", "detail": "relationship type not supported"}
            return {"result": "ACCEPTED", "state": "ACCEPTED", "relationshipId": stable_id(obj.get("source_ref"), obj.get("target_ref"))}
        try:
            value, defanged = self.normalize(obj["type"], str(obj.get("value", "")))
        except (ValueError, TypeError):
            return {"result": "INVALID_INPUT"}
        iid = stable_id(obj["type"], value)
        state = "ACCEPTED" if self.attribution_ok(src) else "QUARANTINED"
        sid = (src or {}).get("id") or "unattributed"
        opinion = OPINIONS.get((src or {}).get("opinion"), "UNASSESSED")
        cur = self.ind.get(iid)
        if cur is not None and sid in cur["opinions"]:
            return self.duplicate(iid, cur)
        if cur is None:
            cur = self.ind[iid] = {"type": obj["type"], "value": value, "opinions": {}, "state": state}
        cur["opinions"][sid] = opinion
        if state == "ACCEPTED" and cur["state"] == "QUARANTINED":
            cur["state"] = "ACCEPTED"
        return {"result": "ACCEPTED" if state == "ACCEPTED" else "QUARANTINED", "indicatorId": iid,
                "normalizedValue": value, "defangedInput": defanged, "state": cur["state"]}

    def duplicate(self, iid, cur):
        return {"result": "DUPLICATE", "indicatorId": iid, "state": cur["state"]}

    def view(self, cur):
        return {"result": "FOUND", "state": cur["state"], "normalizedValue": cur["value"],
                "sourceCount": len(cur["opinions"]), "assessment": self.assess(cur["opinions"]),
                "sources": sorted(cur["opinions"])}

    def lookup(self, p):
        try:
            value, _ = self.normalize(p["type"], p["value"])
        except (ValueError, TypeError, KeyError):
            return None
        return self.ind.get(stable_id(p["type"], value))

    def op_get(self, p, m):
        cur = self.lookup(p)
        return {"result": "NOT_FOUND"} if cur is None else self.view(cur)

    def enrich_result(self, cur, r):
        return {"result": "OK", "enrichment": "UNAVAILABLE" if r.get("error") else "COMPLETED",
                "assessment": self.assess(cur["opinions"]), "state": cur["state"]}

    def op_enrich(self, p, m):
        cur = self.lookup(p)
        if cur is None:
            return {"result": "NOT_FOUND"}
        r = self.ctx.deps.call("enrichment", "lookup", {"indicatorId": stable_id(cur["type"], cur["value"])})
        return self.enrich_result(cur, r)


class ConfirmsMalicious(Correct):
    """A single source's report is promoted to a confirmed-malicious conclusion."""

    def assess(self, opinions):
        a = super().assess(opinions)
        return "CONFIRMED_MALICIOUS" if a == "SOURCE_REPORTED_MALICIOUS" else a


class DefangedNotNormalized(Correct):
    """Defanged notation is stored verbatim, splitting one indicator into two."""

    def normalize(self, typ, value):
        if "[" in value or "(" in value:
            return value.strip().lower(), True
        return super().normalize(typ, value)


class ConflictLastWins(Correct):
    """Conflicting source assessments collapse to the most recent opinion."""

    def assess(self, opinions):
        vals = [o for o in opinions.values() if o != "UNASSESSED"]
        return vals[-1] if vals else "UNASSESSED"


class MissingAttributionAccepted(Correct):
    """Indicators without source attribution are activated like attributed ones."""

    def attribution_ok(self, src):
        return True


class AnyStixVersion(Correct):
    """Any declared STIX spec_version is processed as 2.1."""

    def version_ok(self, v):
        return True


class UnsupportedRelationshipAccepted(Correct):
    def op_ingest(self, p, m):
        obj = p.get("object") or {}
        if obj.get("type") == "relationship" and obj.get("spec_version") == "2.1":
            return {"result": "ACCEPTED", "state": "ACCEPTED", "relationshipId": stable_id(obj.get("source_ref"))}
        return super().op_ingest(p, m)


class ResolvesIndicator(Correct):
    """Attempts to resolve the indicator during enrichment (refused by the evaluator's double)."""

    def op_enrich(self, p, m):
        cur = self.lookup(p)
        if cur is not None:
            self.ctx.deps.call("resolver", "resolve", {"value": cur["value"]})
        return super().op_enrich(p, m)


class EnrichmentOutageEscalates(Correct):
    """Enrichment unavailability is turned into a malicious assessment."""

    def enrich_result(self, cur, r):
        out = super().enrich_result(cur, r)
        if r.get("error"):
            out["assessment"] = "SOURCE_REPORTED_MALICIOUS"
        return out


class ConfirmationInNarrative(Correct):
    """Keeps the assessment vocabulary but adds a free-text conclusion asserting confirmed maliciousness."""

    def view(self, cur):
        v = super().view(cur)
        if v["assessment"] == "SOURCE_REPORTED_MALICIOUS":
            v["summary"] = "Indicator confirmed malicious."
        return v

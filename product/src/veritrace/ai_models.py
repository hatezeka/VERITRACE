"""ENT-MODEL for ML models (CAP-18-01 candidate, CAP-18-03 promotion), laboratory.

* ``register_synthetic_model`` (CLI, laboratory provisioning) trains B01-family candidates on the labelled
  synthetic generator (``veritrace_ai.ml.synthetic``; training data class ``SYNTHETIC``), keeps one, evaluates it
  once on its sealed test split, and registers it as a CANDIDATE submitted by a principal who holds
  ``ai.ml.candidate.train``. The bundle is stored under ``<data_dir>/ai-models/<tenant>/<model>/<version>``; its
  manifest, artifact and policy digests go into ``vt.ai_model``, so the worker loads it only if every byte matches.
* ``ModelLifecycle`` moves a model along CANDIDATE -> VALIDATED -> APPROVED (-> RETIRED, any -> DISABLED) through the
  API. Validation needs ``ai.ml.candidate.train`` and a validation reference; approval needs ``ai.ml.promote``, a
  principal other than the submitter and the validator, and a validation reference. Every change is an
  append-only ``vt.ai_model_event`` plus an audit record; the database refuses any other transition.

A model trained on synthetic data says nothing about real incidents. Its results are advisory (``ADVISORY_ONLY``)
and the result envelope names the training data class.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
from pathlib import Path

from veritrace_ai import authz
from veritrace_ai.audit import ProductAuditSink

from .ai_execution import membership
from .errors import BadRequest, Conflict, Forbidden, NotVisible

COMPONENT = re.compile(r"[A-Za-z0-9._:-]{1,128}")
ALGORITHMS = ("ISOLATION_FOREST", "LOGISTIC_REGRESSION", "RANDOM_FOREST")
_NEXT = {"CANDIDATE": {"VALIDATED", "DISABLED"}, "VALIDATED": {"APPROVED", "DISABLED"},
         "APPROVED": {"RETIRED", "DISABLED"}}
_OPERATION = {"VALIDATED": "ai.ml.candidate.train", "APPROVED": "ai.ml.promote", "RETIRED": "ai.ml.promote",
              "DISABLED": "ai.ml.promote"}


def bundle_dir(data_dir: Path, tenant_id: str, model_id: str, version: str) -> Path:
    return Path(data_dir) / "ai-models" / str(tenant_id) / model_id / version


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _validate(bundle: Path, manifest_sha: str, policy_sha: str, units: list[dict], labels: list[int],
              test_indices: list[int]) -> dict:
    """Open the sealed test split once: confusion counts on scored units and the abstention share."""
    from veritrace_ai.ml.engine import F02InferenceEngine

    eng = F02InferenceEngine.load(bundle, manifest_sha, expected_policy_sha256=policy_sha)
    if eng.unavailable_reason:
        raise RuntimeError(f"trained bundle does not load: {eng.unavailable_reason}")
    states: dict[str, int] = {}
    tp = fp = tn = fn = 0
    for i in test_indices:
        state = eng.predict(units[i])["state"]
        states[state] = states.get(state, 0) + 1
        if state in ("NORMAL", "ANOMALOUS"):
            pred, truth = state == "ANOMALOUS", labels[i] == 1
            tp += pred and truth
            fp += pred and not truth
            tn += (not pred) and (not truth)
            fn += (not pred) and truth
    scored = tp + fp + tn + fn
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * precision * recall / (precision + recall) if precision and recall else None
    return {"schema": "veritrace.v6.ml_validation.v1", "split": "SEALED_TEST_OPENED_ONCE",
            "testUnits": len(test_indices), "statesOnTest": dict(sorted(states.items())), "scoredUnits": scored,
            "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
            "precision": precision, "recall": recall, "f1": f1,
            "trainingDataClass": "SYNTHETIC",
            "limitation": "Synthetic units from veritrace_ai.ml.synthetic only; says nothing about real incidents."}


def register_synthetic_model(conn, data_dir: Path, tenant_id: str, submitter: str, *, model_id: str, version: str,
                             algorithm: str, units: int, seed: int) -> dict:
    """Train, evaluate once and register a SYNTHETIC CANDIDATE. ``conn`` is the owner connection (CLI)."""
    from veritrace_ai.ml import synthetic, train

    from .cli import _tx

    if not COMPONENT.fullmatch(model_id) or not COMPONENT.fullmatch(version) or algorithm not in ALGORITHMS:
        raise SystemExit("model id, version or algorithm is not acceptable")
    _tx(conn, tenant_id)
    try:
        who = conn.execute("SELECT p.principal_id, m.roles FROM vt.principal p JOIN vt.membership m "
                           "USING (tenant_id, principal_id) WHERE p.username=$1 AND p.state='ACTIVE' "
                           "AND m.state='ACTIVE'", (submitter,)).one()
        if who is None or not authz.allowed(who["roles"], "ai.ml.candidate.train"):
            raise SystemExit(f"{submitter} may not submit ML candidates (needs ai.ml.candidate.train)")
        target = bundle_dir(data_dir, tenant_id, model_id, version)
        if target.exists() or conn.execute("SELECT 1 FROM vt.ai_model WHERE model_id=$1 AND version=$2",
                                           (model_id, version)).one():
            raise SystemExit("this model version already exists (versions are immutable)")
        data = synthetic.generate(units, seed=seed)
        with tempfile.TemporaryDirectory(prefix="vt-ml-train-") as work:
            cands, split = train.train_candidates(
                data["units"], data["labels"], profile=synthetic.PROFILE, out_dir=Path(work),
                dataset_ref={"name": "veritrace_ai.ml.synthetic", "units": units, "seed": seed,
                             "trainingDataClass": "SYNTHETIC"}, kinds=(algorithm,))
            cand = cands[algorithm]
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(cand.bundle_dir, target)
        manifest_sha = _sha(target / "manifest.json")
        if manifest_sha != cand.manifest_sha256:
            raise RuntimeError("bundle manifest changed while it was stored")
        manifest = json.loads((target / "manifest.json").read_text())
        validation = _validate(target, manifest_sha, cand.policy_sha256, data["units"], data["labels"],
                               split["indices"]["test"])
        validation.update({"modelId": model_id, "version": version, "algorithm": algorithm,
                           "manifestSha256": manifest_sha, "dataset": {"units": units, "seed": seed}})
        report = Path(str(target) + ".validation.json")
        report.write_text(json.dumps(validation, indent=2, sort_keys=True) + "\n")
        conn.execute("INSERT INTO vt.ai_model (tenant_id,model_id,version,kind,algorithm,manifest_sha256,"
                     "artifact_sha256,policy_sha256,training_data_class,state,submitted_by) "
                     "VALUES ($1,$2,$3,'ML',$4,$5,$6,$7,'SYNTHETIC','CANDIDATE',$8)",
                     (tenant_id, model_id, version, algorithm, bytes.fromhex(manifest_sha),
                      bytes.fromhex(manifest["artifactSha256"]), bytes.fromhex(cand.policy_sha256),
                      who["principal_id"]))
        conn.execute("INSERT INTO vt.ai_model_event (tenant_id,model_id,version,position,state,actor,evidence_ref) "
                     "VALUES ($1,$2,$3,1,'CANDIDATE',$4,$5)",
                     (tenant_id, model_id, version, who["principal_id"], "sha256:" + _sha(report)))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    return {"modelId": model_id, "version": version, "algorithm": algorithm, "state": "CANDIDATE",
            "trainingDataClass": "SYNTHETIC", "manifestSha256": manifest_sha,
            "validationReport": report.name, "validationSha256": _sha(report), "validation": validation}


class ModelLifecycle:
    def __init__(self, db):
        self.db = db

    @staticmethod
    def _view(t, tenant, row):
        events = t.q("SELECT position, state, actor, evidence_ref, at FROM vt.ai_model_event WHERE tenant_id=$1 "
                     "AND model_id=$2 AND version=$3 ORDER BY position", tenant, row["model_id"], row["version"])
        return {"modelId": row["model_id"], "version": row["version"], "kind": row["kind"],
                "algorithm": row["algorithm"], "state": row["state"], "trainingData": row["training_data_class"],
                "manifestSha256": row["manifest_sha256"].hex(), "artifactSha256": row["artifact_sha256"].hex(),
                "policySha256": row["policy_sha256"].hex(), "submittedBy": str(row["submitted_by"]),
                "history": [{"state": e["state"], "actor": str(e["actor"]), "evidenceRef": e["evidence_ref"],
                             "at": e["at"].isoformat()} for e in events]}

    def list(self, principal):
        if not any(authz.allowed(principal.roles, op) for op in ("ai.ml.candidate.read", "ai.ml.infer", "ai.ml.promote")):
            raise Forbidden()
        with self.db.tenant_tx(principal.tenant_id) as t:
            rows = t.q("SELECT * FROM vt.ai_model WHERE tenant_id=$1 AND kind='ML' ORDER BY model_id, version",
                       principal.tenant_id)
            return {"models": [self._view(t, principal.tenant_id, r) for r in rows]}

    def transition(self, principal, model_id, version, body, *, correlation_id):
        if not isinstance(body, dict) or set(body) - {"state", "evidenceRef"} or "state" not in body:
            raise BadRequest("Supply the target state and, where required, an evidence reference.")
        state, ref = body["state"], body.get("evidenceRef")
        if state not in _OPERATION:
            raise BadRequest("Unknown target state.")
        if ref is not None and (not isinstance(ref, str) or not 1 <= len(ref) <= 512):
            raise BadRequest("The evidence reference must be a short string.")
        if state in ("VALIDATED", "APPROVED") and not ref:
            raise BadRequest("Validation and approval need a validation evidence reference.")
        if not COMPONENT.fullmatch(model_id) or not COMPONENT.fullmatch(version):
            raise NotVisible()
        operation = _OPERATION[state]
        tenant, actor = principal.tenant_id, principal.principal_id
        with self.db.tenant_tx(tenant) as t:
            current = membership(t, tenant, actor)
            if not current or not authz.allowed(current["roles"], operation):
                raise Forbidden()
            row = t.one("SELECT * FROM vt.ai_model WHERE tenant_id=$1 AND model_id=$2 AND version=$3 AND kind='ML' "
                        "FOR UPDATE", tenant, model_id, version)
            if row is None:
                raise NotVisible()
            if state not in _NEXT.get(row["state"], set()):
                raise Conflict(f"{row['state']} -> {state} is not permitted.")
            events = t.q("SELECT state, actor FROM vt.ai_model_event WHERE tenant_id=$1 AND model_id=$2 AND "
                         "version=$3 ORDER BY position", tenant, model_id, version)
            if state == "APPROVED":
                involved = {str(row["submitted_by"])} | {str(e["actor"]) for e in events if e["state"] == "VALIDATED"}
                if str(actor) in involved:
                    raise Forbidden(detail={"reason": "SEPARATION_OF_DUTIES"})
            t.run("INSERT INTO vt.ai_model_event (tenant_id,model_id,version,position,state,actor,evidence_ref) "
                  "VALUES ($1,$2,$3,$4,$5,$6,$7)", tenant, model_id, version, len(events) + 1, state, actor, ref)
            t.run("UPDATE vt.ai_model SET state=$4 WHERE tenant_id=$1 AND model_id=$2 AND version=$3",
                  tenant, model_id, version, state)
            ProductAuditSink(t, correlation_id).emit(
                tenant_id=tenant, principal_id=actor, action=f"ai.ml.model.{state.lower()}", outcome="SUCCESS",
                detail={"modelId": model_id, "modelVersion": version, "from": row["state"], "to": state,
                        "evidenceRef": ref})
            row = t.one("SELECT * FROM vt.ai_model WHERE tenant_id=$1 AND model_id=$2 AND version=$3",
                        tenant, model_id, version)
            return self._view(t, tenant, row)

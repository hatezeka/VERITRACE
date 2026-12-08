"""Frontend projection (F03 handoff) of an IN-06 envelope: ``veritrace.f02.ai_projection.v1``.

The projection is a read model for an already-authorized reader. It carries labels the UI must display
verbatim, so that simulated, fallback or unavailable AI output can never be shown as live intelligence:
  runtimeLabel   LIVE_MODEL | RULE_BASED | EXTRACTIVE_FALLBACK_NOT_LLM | TEST_FIXTURE_NOT_LIVE | NO_MODEL_EXECUTED
  banner         mandatory text for non-live runtimes and synthetic training data
It omits native payloads, prompts and raw model text; spans are references (evidence, version, offsets) that
the UI resolves through the evidence API under the reader's own grant.

F02.01 (BR-F03-08, GAP-F02-BR08-01) adds ``inputDigest`` with an explicit ``inputDigestKind`` so that a digest is
never shown as something it is not:
  NLP  EVIDENCE_BYTES            the SHA-256 of the extracted evidence version (from the vault record)
  LLM  QUERY_TEXT                the SHA-256 of the query; ``evidenceDigests`` lists the cited inputs' digests
  ML   ML_EVIDENCE_BINDING       the ``bindingDigest`` of ``veritrace.f02.ml_evidence_binding.v1``; ``evidenceBinding``
                                 shows source-evidence digests separately from the derived-feature digest
  ML   ML_JOB_INPUT_UNBOUND      no vault binding was supplied: the job input digest (unit and references) only
"""

from __future__ import annotations

from typing import Mapping

PROJECTION_SCHEMA = "veritrace.f02.ai_projection.v1"
_RUNTIME = {"GENUINE_MODEL": "LIVE_MODEL", "DETERMINISTIC_RULES": "RULE_BASED",
            "EXTRACTIVE_FALLBACK_NOT_LLM": "EXTRACTIVE_FALLBACK_NOT_LLM", "TEST_FIXTURE": "TEST_FIXTURE_NOT_LIVE",
            "UNAVAILABLE": "NO_MODEL_EXECUTED"}
_BADGE = {"EVIDENCE_SUPPORTED_FACT": "Quoted from evidence", "TEXTUAL_ASSERTION": "Source claims",
          "MODEL_INTERPRETATION": "AI interpretation - review required", "WITHHELD": "Withheld"}


def _input_digest(result: Mapping) -> dict:
    d, native = result["discipline"], result.get("native") or {}
    refs = result.get("inputRefs") or []
    if d == "NLP":
        return {"inputDigest": refs[0].get("sha256") if refs else None, "inputDigestKind": "EVIDENCE_BYTES",
                "evidenceDigests": [r.get("sha256") for r in refs]}
    if d == "LLM":
        return {"inputDigest": (native.get("result") or native).get("queryDigest"), "inputDigestKind": "QUERY_TEXT",
                "evidenceDigests": sorted({r.get("sha256") for r in refs if r.get("sha256")})}
    b = native.get("evidenceBinding")
    if b:
        fr = b["featureRepresentation"]
        return {"inputDigest": b["bindingDigest"], "inputDigestKind": "ML_EVIDENCE_BINDING",
                "evidenceDigests": [s["sha256"] for s in b["sourceEvidence"]],
                "evidenceBinding": {
                    "schema": b["schema"], "bindingDigest": b["bindingDigest"],
                    "sourceEvidence": [{k: s[k] for k in ("evidenceId", "evidenceVersion", "sha256", "authority")}
                                       for s in b["sourceEvidence"]],
                    "unitDigest": b["unit"]["digest"], "unitDerivationVerified": b["unit"]["derivation"]["verified"],
                    "featureDigest": fr["digest"], "featureDigestLabel": "Derived features - not the evidence digest",
                    "featureSchemaVersion": fr["schemaVersion"], "transformationId": b["transformation"]["id"],
                    "modelId": b["model"]["modelId"], "modelVersion": b["model"]["version"],
                    "inferenceConfigurationDigest": b["inferenceConfiguration"]["digest"]},
                "bindingProfile": native.get("bindingProfile")}
    return {"inputDigest": native.get("inputDigest"), "inputDigestKind": "ML_JOB_INPUT_UNBOUND",
            "evidenceDigests": [], "bindingStatus": native.get("bindingStatus"),
            "bindingProfile": native.get("bindingProfile")}


def to_frontend(result: Mapping) -> dict:
    m = result["model"]
    label = _RUNTIME[m["runtime"]]
    banners = []
    if label != "LIVE_MODEL" and label != "RULE_BASED":
        banners.append({"NO_MODEL_EXECUTED": "No AI model ran for this result.",
                        "EXTRACTIVE_FALLBACK_NOT_LLM": "Extractive fallback: verbatim sentences, not AI-generated text.",
                        "TEST_FIXTURE_NOT_LIVE": "Test fixture output - not live intelligence."}[label])
    if m.get("trainingData") == "SYNTHETIC":
        banners.append("Model trained on synthetic data - laboratory qualification only.")
    if any(p.get("outcome") in ("INVALID", "UNTRUSTED") for p in result["protectedIntegrity"]):
        banners.append("Evidence integrity verification failed - AI output cannot change that result.")
    findings = []
    for f in result["findings"]:
        if f["findingClass"] == "WITHHELD":
            findings.append({"id": f["findingId"], "class": "WITHHELD", "badge": _BADGE["WITHHELD"],
                             "reason": f.get("withheldReason")})
            continue
        findings.append({
            "id": f["findingId"], "class": f["findingClass"], "badge": _BADGE[f["findingClass"]],
            "producer": f["producer"], "text": f.get("statement") or f.get("surface"),
            "entityType": f.get("entityType"), "predicate": f.get("predicate"),
            "assertion": {k: f["assertion"].get(k) for k in ("status", "polarity", "certainty", "attribution")}
            if f.get("assertion") else None,
            "citations": [{"evidenceId": s["evidenceId"], "evidenceVersion": s["evidenceVersion"], "start": s["start"],
                           "end": s["end"], "verified": s["verified"]} for s in f.get("supports", []) if s["kind"] == "SPAN"],
            "features": [{"name": s["feature"], "value": s["value"]} for s in f.get("supports", []) if s["kind"] == "FEATURE"],
        })
    conf = result["confidence"]
    return {
        "schema": PROJECTION_SCHEMA, "resultDigest": result["resultDigest"], "jobId": result["jobId"],
        "discipline": result["discipline"], "jobState": result["jobState"], "runtimeLabel": label, "banners": banners,
        "model": {"id": m["modelId"], "version": m["version"]},
        "confidence": None if conf.get("value") is None else
        {"value": conf["value"], "semantics": conf["semantics"], "calibrated": conf.get("calibrated", False)},
        "evidenceState": result["evidenceState"], "humanReview": {k: result["humanReview"].get(k) for k in
                                                                  ("required", "reasons", "priority", "consequential")},
        "protectedIntegrity": [{"evidenceId": p.get("evidenceId"), "kind": p.get("kind"), "outcome": p.get("outcome")}
                               for p in result["protectedIntegrity"]],
        "findings": findings, "limitations": list(result["limitations"]),
        **_input_digest(result),
        "authority": "Advisory only - does not change verification, custody or authorization.",
    }

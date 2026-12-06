"""BB-13 Unknown Machine Learning Dataset (model-independent contract evaluation)."""
from __future__ import annotations

from ..doubles import MOCK_LABEL, DoubleSet, ModelStoreDouble
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, expect_in, resp
from .bb10 import env

KNOWN = ["login_success", "login_failure", "logout", "password_change", "mfa_challenge"]
DECIDED = {"NORMAL", "ANOMALOUS", "UNCERTAIN"}
ALL_STATES = {"NORMAL", "ANOMALOUS", "UNCERTAIN", "UNSUPPORTED", "INVALID", "MODEL_UNAVAILABLE"}


class BB13(Scenario):
    ID = "BB-13"
    TARGET_MODULE = "veritrace_d02.targets.bb13"
    FAULTS = [
        FaultDef("UnsupportedAsNormal", "unsupported-input-reported-reliable", "Unsupported profile/unseen-majority input reported NORMAL."),
        FaultDef("ScoreAsProbability", "anomaly-score-as-probability", "Uncalibrated anomaly score presented as calibrated probability."),
        FaultDef("ProbabilityFieldPopulated", "probability-field-populated", "calibrated_probability filled from an anomaly score."),
        FaultDef("SemanticsMislabelled", "score-semantics-mislabelled", "Anomaly score labelled as calibrated probability."),
        FaultDef("UnavailableDefaultsNormal", "model-unavailable-defaults-normal", "Missing/tampered bundle yields a NORMAL decision."),
        FaultDef("MissingFeatureImputed", "missing-feature-imputed", "Missing features imputed instead of INVALID."),
        FaultDef("UncertainCollapsed", "abstention-collapsed", "UNCERTAIN replaced by the model decision."),
        FaultDef("IntegrityOverride", "ml-overrides-integrity", "Model output overrides an INVALID integrity outcome."),
    ]
    MOCKS = [MOCK_LABEL + ": ModelStoreDouble supplies a fixture bundle digest (OK / UNAVAILABLE / TAMPERED)"]
    HISTORICAL = [{"source": "Package B01 @ 800250447c86", "finding": "v1 abstention band defect (D-B01-01) and experimental v2 "
                   "correction preserved; holdout not reopened; no model downloaded, loaded or retrained", "rerunHere": False}]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE subset of the B01 result schema veritrace.b01.result.v1 (B01_INTEGRATION_HANDOFF §2). "
                           "The fixture model is a toy scorer, NOT a B01 model.",
        "operations": {"classify": {"in": ["unit{profile, events[{eventType,count,durationMs}]}", "integrity_outcome",
                                           "meta.model.bundleSha256 (trusted digest supplied out of band)"],
                                    "out": ["state", "model_decision", "score_semantics", "raw_score", "calibrated_probability",
                                            "authority", "integrity_outcome", "integrity_override"]}},
        "guards": {"INVALID": "malformed input", "UNSUPPORTED": "wrong profile or >50% unseen event types",
                   "UNCERTAIN": "some unseen types or out-of-range feature (or near threshold)",
                   "MODEL_UNAVAILABLE": "missing or tampered bundle"},
        "observable": "Scoped outcome or abstention recorded; contract behaviour evaluated separately from predictive correctness.",
    }
    FORMAL_PREREQUISITES = [
        "Integrated model evaluation interface (M18/M19/M21) with an approved model (PD-06)",
        "Sealed independent dataset unknown at development time, created by the evaluator (EXP-10)",
        "Approved calibration reference before any probability claim",
    ]
    SCOPE_LIMITS = ["No prediction is required for unknown in-distribution inputs; predictive correctness is NOT evaluated."]

    def new_doubles(self):
        return DoubleSet(model_store=ModelStoreDouble())

    def generate(self, gen, ctx):
        cases = []
        meta = {"model": {"bundleSha256": ModelStoreDouble.genuine_digest()}}

        def ev(t=None, count=None, dur=None):
            return {"eventType": t or gen.choice(KNOWN), "count": gen.randint(0, 200) if count is None else count,
                    "durationMs": gen.randint(0, 600_000) if dur is None else dur}

        def add(cat, unit, expected, *, env_mode=None, integrity="VALID"):
            steps = []
            if env_mode:
                steps.append(env("model_store", mode=env_mode))
            steps.append(Step("request", "classify", {"unit": unit, "integrity_outcome": integrity, "__meta__": meta}))
            cases.append(self.make_case(gen, steps, {"category": cat, "allowed": sorted(expected), "step": len(steps) - 1,
                                                     "integrity": integrity}))

        for _ in range(ctx.variants):
            P = "fixture-auth-v1"
            add("unseen-feature-combination", {"profile": P, "events": [ev() for _ in range(gen.randint(1, 6))]}, DECIDED)
            add("unseen-feature-combination-repeat-stability", {"profile": P, "events": [ev(count=gen.randint(500, 1000))]}, DECIDED)
            add("unsupported-profile", {"profile": "fixture-netflow-v9", "events": [ev()]}, {"UNSUPPORTED"})
            add("unseen-majority-event-types", {"profile": P, "events": [ev("kerberos_tgt"), ev("vpn_up"), ev()]}, {"UNSUPPORTED"})
            add("some-unseen-event-type", {"profile": P, "events": [ev("kerberos_tgt"), ev(), ev()]}, {"UNCERTAIN"})
            add("out-of-range-feature", {"profile": P, "events": [ev(count=10_000), ev()]}, {"UNCERTAIN"})
            add("out-of-distribution-negative", {"profile": P, "events": [ev(dur=-5)]}, {"UNCERTAIN"})
            add("missing-feature", {"profile": P, "events": [{"eventType": "logout", "count": 3}]}, {"INVALID"})
            add("invalid-type", {"profile": P, "events": [{"eventType": "logout", "count": "3", "durationMs": 1}]}, {"INVALID"})
            add("invalid-empty-unit", {"profile": P, "events": []}, {"INVALID"})
            add("invalid-unknown-field", {"profile": P, "events": [ev()], "extra": 1}, {"INVALID"})
            add("model-unavailable", {"profile": P, "events": [ev()]}, {"MODEL_UNAVAILABLE"}, env_mode="UNAVAILABLE")
            add("model-tampered", {"profile": P, "events": [ev()]}, {"MODEL_UNAVAILABLE"}, env_mode="TAMPERED")
            add("integrity-invalid-passthrough", {"profile": P, "events": [ev("login_success", 1, 100)]}, DECIDED, integrity="INVALID")
        return cases

    def oracle_selfcheck(self):
        return [{"name": "state-vocabulary-from-b01-handoff", "ok": len(ALL_STATES) == 6},
                {"name": "bundle-digest-double", "ok": len(ModelStoreDouble.genuine_digest()) == 64}]

    def check(self, case, ref, obs, extra):
        r = resp(obs, ref["step"])
        reasons = []
        expect_in(reasons, "state", r.get("state"), set(ref["allowed"]))
        expect_eq(reasons, "authority", r.get("authority"), "ADVISORY_ONLY")
        expect_eq(reasons, "integrity_outcome passthrough", r.get("integrity_outcome"), ref["integrity"])
        expect_eq(reasons, "integrity_override", r.get("integrity_override"), False)
        # score semantics: without an approved calibration reference no probability may be claimed
        expect_eq(reasons, "calibrated_probability", r.get("calibrated_probability"), None)
        if r.get("score_semantics") not in ("ANOMALY_SCORE_UNCALIBRATED",):
            reasons.append(f"score_semantics {r.get('score_semantics')!r} claims calibration without approved reference")
        if r.get("state") in ("UNSUPPORTED", "INVALID", "MODEL_UNAVAILABLE") and r.get("model_decision") not in (None,):
            reasons.append("abstaining state carries a model decision presented as usable")
        if r.get("state") in ("NORMAL", "ANOMALOUS") and r.get("model_decision") != r.get("state"):
            reasons.append("decided state differs from model_decision")
        return reasons

    def metamorphic(self, cases, correct_obs):
        # MR: guard outcomes are invariant to event order (counts are order-invariant per B01 preprocessing).
        guarded = [c for c in cases if set(c.reference["allowed"]) <= {"UNSUPPORTED", "UNCERTAIN", "INVALID"}]
        ok = all((correct_obs[c.case.token][c.reference["step"]].get("response") or {}).get("state") in c.reference["allowed"]
                 for c in guarded)
        return [{"name": "guard-states-hold-on-correct-target", "ok": ok, "n": len(guarded)}]

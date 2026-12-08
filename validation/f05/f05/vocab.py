"""Result vocabulary. Only these five formal statuses exist; nothing is ever reported as a bare pass."""

PASS = "PASS"
PARTIAL = "PARTIAL"
FAIL = "FAIL"
BLOCKED = "BLOCKED"
NOT_VERIFIED = "NOT_VERIFIED"
STATUSES = (PASS, PARTIAL, FAIL, BLOCKED, NOT_VERIFIED)

# Evidence classes. A result always names one; RUNTIME_* never mixes with LAB_FIXTURE_* in one metric.
RUNTIME_TEST_DOUBLE = "RUNTIME_OBSERVATION_PRODUCT_API_WITH_LABELLED_TEST_DOUBLE_UPSTREAM"
RUNTIME_LOCAL = "RUNTIME_OBSERVATION_PRODUCT_API_LOCAL_ONLY"
RUNTIME_CLI = "RUNTIME_OBSERVATION_INDEPENDENT_VERIFIER_CLI"
LAB_LIBRARY = "LAB_FIXTURE_LIBRARY_COMPARISON"
STATIC = "STATIC_SOURCE_INSPECTION"
NONE = "NO_EXECUTION"

# Candidate classes.
FINAL_INTEGRATED = "FINAL_INTEGRATED_CANDIDATE"
PRE_FREEZE_COMPONENT = "PRE_FREEZE_COMPONENT_CANDIDATE_NOT_FINAL"

# Independence classes (never upgraded by this harness).
SEPARATE_SESSION_AI = "SEPARATE_SESSION_AI_EVALUATOR"  # what this harness is
INDEPENDENT_HUMAN = "INDEPENDENT_HUMAN_EVALUATION"       # required by P38 and EXP-09/EXP-11 adjudication; absent


def worst(statuses: list[str]) -> str:
    """Aggregate case statuses into a scenario status. Any FAIL dominates; BLOCKED and NOT_VERIFIED
    parts make the whole at most PARTIAL when something passed, otherwise they carry through."""
    s = set(statuses)
    if not s:
        return NOT_VERIFIED
    if FAIL in s:
        return FAIL
    if s == {PASS}:
        return PASS
    if PASS in s or PARTIAL in s:
        return PARTIAL
    if BLOCKED in s:
        return BLOCKED
    return NOT_VERIFIED

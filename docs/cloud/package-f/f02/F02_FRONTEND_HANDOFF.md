# F02 frontend handoff (for F03)

- **Contract:** `veritrace.f02.ai_projection.v1`, produced by `veritrace_ai.projection.to_frontend(envelope)`.
- **Status:** implemented and tested (`test_frontend_projection_labels_non_live_output`). No React code was written; F03 owns the UI.

## Fields

| Field | Display rule |
|---|---|
| `runtimeLabel` | Always visible. Values: `LIVE_MODEL`, `RULE_BASED`, `EXTRACTIVE_FALLBACK_NOT_LLM`, `TEST_FIXTURE_NOT_LIVE`, `NO_MODEL_EXECUTED`. |
| `banners[]` | Shown verbatim and never dismissable. They cover non-live runtimes, synthetic training data, and failed integrity verification. |
| `discipline`, `jobState`, `model{id,version}` | The header. |
| `confidence` | `null` means no numeric confidence (always the case for LLM). When present, show the `semantics` next to the value, for example "anomaly score (not a probability)". |
| `evidenceState` | SUPPORTED, INSUFFICIENT, UNAVAILABLE, CONTRADICTORY, UNVERIFIED, INTEGRITY_FAILED or NOT_APPLICABLE. |
| `findings[].class` and `badge` | "Quoted from evidence", "Source claims", "AI interpretation - review required" or "Withheld". Show WITHHELD rows only as a count and a reason, never their text. |
| `findings[].citations[]` | `{evidenceId, evidenceVersion, start, end, verified}`. Resolve the text through the evidence API under the reader's own grant; the projection carries no quotes. |
| `findings[].assertion` | Polarity, certainty and attribution as tags, for example NEGATED, UNCERTAIN, THIRD_PARTY_REPORTED. |
| `findings[].features[]` | ML context features, labelled "descriptive deviation, not cause". |
| `humanReview` | `required`, `reasons`, `priority`, `consequential`. A Review action appears only for users holding CAP-20-02 `review`/`approve`, and never for the requester. |
| `protectedIntegrity[]` | Outcomes in the Package C vocabulary. The UI must state that AI output cannot change them. |
| `authority` | A fixed sentence. |

## Rules

- Never present `TEST_FIXTURE_NOT_LIVE`, `EXTRACTIVE_FALLBACK_NOT_LLM` or `NO_MODEL_EXECUTED` results as live AI intelligence.
- Do not compute any trust or risk score from AI fields; trust dimensions come from M21 only.
- Dashboard sections that need live AI data stay "not connected" until the API in `F02_DATABASE_AND_API_REQUIREMENTS.md` exists.

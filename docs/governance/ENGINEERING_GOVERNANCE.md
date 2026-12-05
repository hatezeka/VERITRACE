# Engineering governance

1. Establish the authorized phase, branch and source revisions before editing. Record source claims, interpretations and unresolved questions separately. Source-derived requirements use stable IDs and specific locations.
2. Use the JSON register as the canonical baseline. Keep the CSV projection synchronized. Require affected IDs, modules, phases, acceptance methods, and required evidence in changes. Preserve old IDs and link superseding decisions.
3. Treat documentation, implementation, validation and release readiness as separate assertions. Establish independent reproducibility from pinned inputs and observable outcomes. Record negative checks, fixtures, expected outputs, actual results and limitations. Keep evidence and secrets out of publishable artifacts.
4. Maintain secure boundaries for tenants, evidence access, wallets and CTI. Use authorized local testing and official upstream contracts. Demonstrate the real integrations for release.
5. Review scientific protocols, controls and black-box scenarios against the approved baseline before execution. Record hypotheses, comparators, measures, repeatability and failure modes.
6. Update the blocker and phase logs. Escalate material source conflicts and ask before crossing phase gates. Preserve unrelated workloads and use dedicated infrastructure. Never commit or push without authorization.

[Source register](SOURCE_REGISTER.md) · [Scope](SCOPE_PRESERVATION.md) · [Blockers](../progress/BLOCKERS.md)
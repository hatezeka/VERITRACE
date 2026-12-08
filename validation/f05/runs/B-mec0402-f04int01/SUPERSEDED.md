# Superseded run (kept for traceability)

This run had two evaluator defects:

- **BB-12 crashed.** The harness used the MEC05 principal `custodian-2`, which does not exist on MEC04.02.
- **The SC-19 audit probe read an unfiltered list.** MEC04.02 ignores audit query filters, and the probe reported `denial_audited: true` from unrelated entries. That result is **invalid**.

Run B2 re-executed the targeted steps with a new fresh seed.

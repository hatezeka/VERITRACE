# Superseded run (kept for traceability)

This run completed with no harness crash. Its SC-19 probe had an **evaluator defect**: it asked the audit API
to filter by `outcome=DENIED`, so it would have missed a denial recorded under any other non-success outcome,
and on candidates without audit filters it reads unfiltered lists. The probe now filters client-side, on the
package's resource id and on any non-success outcome of a `package.approve*` action.

Run A3 re-executed the full suite on the same frozen tree with a new fresh seed. All other A2 results stand as
executed. Their statuses equal A3's except where A3's report says otherwise.

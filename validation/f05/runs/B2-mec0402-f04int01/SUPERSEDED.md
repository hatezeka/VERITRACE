# Superseded run (kept for traceability)

BB-12 contained an **evaluator oracle defect**. The pre-MEC05 candidate has no custody and provenance write
routes, so it returns 405 for both real and absent identifiers. The oracle expected 400/403/404/422 and
recorded two FAILs. Those mutations are now recorded as NOT_VERIFIED ("route not present"). SC-03 and SC-04
inherited those FAILs. All other B2 results stand. Run B3 re-executed the same targeted steps with a new seed.

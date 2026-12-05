# Multidimensional trust and separate risk

Represent T(e) as (integrity, authenticity, completeness, reliability, quality, uncertainty). Every dimension is a typed record (state, estimate where meaningful, interval where justified, evidence IDs, time, scope, method/version). States include verified, failed, unknown, indeterminate, conflicting, unavailable and not applicable. A risk output R is a separate likelihood/severity analysis scoped to a threat and asset. Avoid combining a probability with an ordinal factor unless calibrated and justified.

| Dimension | Determination |
|---|---|
| Integrity | Deterministic raw hash, manifest/hash, chain commitment and proof outcomes for exact version |
| Authenticity | Valid signature and trusted scope of key and actor with time/revocation evidence |
| Completeness | Observable expected coverage over authenticated stream/epoch and clock policy |
| Reliability | Source-specific adjudicated past results with uncertainty and dependency to avoid double counting |
| Quality | Schema validity, freshness, provenance and corroboration from CTI and normalized evidence |
| Uncertainty | Missing inputs, interval widths, inter-source conflict, model calibration and evidence provenance |

Use noncompensatory rules for cryptographic failures. A proof failure yields failed regardless of statistical, CTI or AI confidence. Unavailable proof is not failure evidence. Preserve contradictory evidence and abstain. Compare rule-only baseline with vector evidence method for decisions and analyst explanation. MCDA/Pareto comparisons can rank within compatible validated states. Weighted aggregation requires validated independence/utility and sensitivity analysis, and is deferred. Bayesian estimates require justified priors and explicit likelihood/dependence; evidence theory requires calibration of masses and conflict handling. Confidence intervals quantify sampling uncertainty separately from disagreement. Derive reliability estimates only with labeled external evidence, report intervals by cohort, and prevent unsupported extrapolation [M04S, L04].
# D03 security validation protocol

This protocol defines how D03 assesses SC-01..SC-20. Today it runs against controlled synthetic targets. Later it runs against the integrated product through the adapters in `D03_INTEGRATION_HANDOFF.md`.

## 1. Sources

The canonical sources are read only through `catalog.read_pinned`, which raises `PinMismatch` when a file's SHA-256 differs from `configs/source-pins.json` (baseline `28968c9e`). The pinned files are:

- `docs/security/SECURITY_CONTROL_CATALOG.json`
- `docs/product/ROLE_CAPABILITY_MATRIX.csv`
- `docs/product/ACTORS_AND_PERMISSIONS.md`
- `docs/architecture/MASTER_ARCHITECTURE_V3.0.json` (release gates, required genuine integrations)
- the black-box scenario catalog
- the scientific experiment catalog
- the NFR specification
- the engineering roadmap
- the official requirements register
- the failure and recovery specification
- the internal interface specification

Control ID, title, objective, required behaviour, pass, failure, tests, evidence, requirements, modules and phases are all copied from the catalog. Specification and requirement identifiers are separate namespaces.

## 2. Procedure per control

1. **`setup`.** Build per-run synthetic material from a seeded RNG (`seed` 20261206). This covers keys, a test PKI, tenants, canaries and records. Nothing is reused from other packages.
2. **`oracle_selfcheck`.** The independent oracle must reproduce known answers before any target is judged. If it does not, the harness fails.
3. **Reference target.** Execute the `reference` target variant in a bounded subprocess. Each case's observation is compared with the oracle's expectation (`conforms`). Target exceptions are recorded as observations.
4. **Faulty variants.** Execute every faulty variant against the same cases. The outcome is:
   - DETECTED when at least one case is non-conforming and execution COMPLETED;
   - SURVIVED when all cases conform;
   - ERROR when execution did not complete.
5. **`extra_checks`.** Run control-specific assessor checks, for example the SC-05 evidence-claim rejection and the SC-14 literal-secret check.
6. **Outcome.** The harness is PASS only if the reference fully conforms, the self-checks pass, the extra checks pass, and every faulty variant is DETECTED. Any other combination is FAIL.
7. **Formal status.** `formalStatus` is always `BLOCKED` with listed prerequisites. A harness result is never promoted.
8. **Outcome digest.** The digest is RFC 8785 canonical JSON over the case verdicts, the expected and observed values (`digest_view` projection), the negative outcomes and the check names. Timing data is excluded.

## 3. Control-specific rules

- **SC-01.** Uses loopback-only TLS servers and an evaluator-generated EC PKI. No external host is contacted.
- **SC-02.** Uses synthetic Ed25519 tokens.
- **SC-03.** Evaluates the canonical matrix completely. A frontend projection is never treated as enforcement.
- **SC-04.** Foreign and absent resources must answer byte-identically. A second-tenant canary must never reach org-alpha.
- **SC-05.**
  - SQLite, in-memory or fixture-class evidence is classified NOT_ACCEPTABLE_ENGINE or NOT_FORMAL_EVIDENCE.
  - PASS_ELIGIBLE requires all of the following: PostgreSQL, the GENUINE_INTEGRATED_PRODUCT or INDEPENDENT_EVALUATOR class, and the 7 named cases, each PASS.
  - No PostgreSQL server exists here, so this check is BLOCKED.
- **SC-06.** Uses AES-GCM from `cryptography` only.
- **SC-07 and SC-17.** PD-04 is preserved. An unattested revocation time produces INDETERMINATE.
- **SC-08.** Values are never stored. Fingerprints are a per-run salted HMAC truncated to 48 bits.
- **SC-09.** OD-JCS-1 is preserved. Number admission beyond RFC 8785 is not decided by D03.
- **SC-10, SC-12 and SC-18.** Thresholds are labelled fixture values and are not approved policy.
- **SC-11.** A chain that is internally consistent but unanchored must never be reported as verified. Audit is not tamper-proof.
- **SC-13.** An unavailable advisory source is never reported as clean. The positive control queries a known-vulnerable version and never installs it.
- **SC-14.** Assessment is static only. Docker is never invoked.
- **SC-15.** No model inference is run. B03-EVAL-3 artifacts are never read.
- **SC-16.** Uses temporary, evaluator-owned data only. `safe_rmtree` refuses any path outside the owner root.
- **SC-20.** Only current executions count. A failure persists across re-runs. Historical evidence never satisfies a mandatory check and is not summed.

## 4. Recording

Each `run-all` writes one JSON file per control, plus a summary, report and manifest. The manifest holds digests of the implementation, configuration, fixture targets and outputs, together with the environment and timestamps.

`verify-manifest` recomputes every output digest and rejects files that are unlisted or that do not match.

## 5. Promotion to formal evidence (not performed)

A formal SC result requires all of the following:

- the integrated product, through an approved adapter;
- the GENUINE_INTEGRATED_PRODUCT or INDEPENDENT_EVALUATOR evidence class;
- the artifact's commit and SHA-256;
- approval by an independent reviewer who is distinct from the producer;
- recording in the release-gate inventory.

The D03 gate checker enforces all of these requirements.

# Canonical entity coverage (migrations 0001-0006)

Source of truth: `docs/product/DOMAIN_ENTITY_CATALOG.json` (52 entities). This file is generated from it. Implemented entities keep their canonical identity, ownership module and lifecycle vocabulary. Deferred entities are **not** redefined. Their relationships to implemented entities are left for the owning phase.

Implemented or partially implemented: 26 (20 implemented, 6 partial) · Deferred: 26. MEC05 added 7 (4 implemented; ENT-APPROVAL, ENT-DERIVED and ENT-PROV_NODE partial); the MEC03 baseline was 19 (16 + 3 partial).

Correction (MEC05.PUBLICATION, append-only record in `docs/reports/MEC05_DEVELOPER_DECISION_REGISTER.md` DR-08): the MEC05 candidate tree `c24fdda4` stated 22 implemented and 4 partial. Applying the baseline rule (an entity whose canonical lifecycle is only partly realised is PARTIAL, as for ENT-KEYREF, ENT-VAULT and ENT-HEALTH), ENT-DERIVED (review, release and withdrawal by revision and redaction are not implemented) and ENT-PROV_NODE (tombstone and withheld projection under policy are not implemented) are PARTIAL. Sixteen physical tables realise these seven entities; tables are not counted as entities.

| Entity | Name | Module | Status | Physical realisation / deferral |
|---|---|---|---|---|
| ENT-ORG | Organization tenant | M02 | IMPLEMENTED | vt.tenant |
| ENT-PRINCIPAL | Authenticated principal | M01 | IMPLEMENTED | vt.principal |
| ENT-SESSION | Session or delegated execution context | M01 | IMPLEMENTED | vt.session |
| ENT-MEMBERSHIP | Organization membership | M02 | IMPLEMENTED | vt.membership |
| ENT-GRANT | Scoped operation or recipient grant | M03 | DEFERRED | Owning module M03; relationships ENT-ORG, ENT-PRINCIPAL, ENT-APPROVAL, ENT-PACKAGE unimplemented |
| ENT-APPROVAL | Sensitive operation decision | M03 | PARTIAL | vt.custody_approval (MEC05, 0006): custody decisions only; generic M03 approvals deferred |
| ENT-ASSET | Tenant asset and alias history | M04 | DEFERRED | Owning module M04; relationships ENT-ORG, ENT-SOURCE, ENT-EVENT, ENT-INCIDENT unimplemented |
| ENT-COLLECTOR | Scoped collector enrollment | M05 | DEFERRED | Owning module M05; relationships ENT-PRINCIPAL, ENT-SOURCE, ENT-STREAM, ENT-KEYREF, ENT-APPROVAL unimplemented |
| ENT-SOURCE | Evidence source | M05 | DEFERRED | Owning module M05; relationships ENT-ASSET, ENT-COLLECTOR, ENT-STREAM, ENT-OBSERVATION unimplemented |
| ENT-STREAM | Stream expectation profile | M05 | DEFERRED | Owning module M05; relationships ENT-SOURCE, ENT-COLLECTOR, ENT-EPOCH, ENT-OBSERVATION unimplemented |
| ENT-EPOCH | Authenticated stream epoch | M05 | DEFERRED | Owning module M05; relationships ENT-STREAM, ENT-OBSERVATION, ENT-EVIDENCE, ENT-GAP, ENT-CHAIN_ENTRY unimplemented |
| ENT-OBSERVATION | Authenticated health or sequence observation | M05 | DEFERRED | Owning module M05; relationships ENT-STREAM, ENT-EPOCH, ENT-GAP unimplemented |
| ENT-INTAKE | Ingestion attempt and durable receipt | M06 | IMPLEMENTED | vt.intake |
| ENT-EVIDENCE | Original evidence version | M08 | IMPLEMENTED | vt.evidence |
| ENT-DERIVED | Derived or redacted evidence version | M09 | PARTIAL | vt.derived_artifact (MEC05, 0006): created only; review, release, withdrawal by revision and redaction deferred |
| ENT-EVENT | Normalized event revision | M06 | DEFERRED | Owning module M06; relationships ENT-EVIDENCE, ENT-ASSET, ENT-SOURCE, ENT-RULE, ENT-ALERT, ENT-INCIDENT unimplemented |
| ENT-MANIFEST | Canonical signed manifest | M07 | IMPLEMENTED | vt.manifest |
| ENT-KEYREF | Signing or chain trust key reference | M07 | PARTIAL | vt.keyref (laboratory keys only) |
| ENT-CHAIN_ENTRY | Epoch hash-chain entry or checkpoint | M07 | IMPLEMENTED | vt.chain_entry |
| ENT-BATCH | Merkle batch and membership proof | M07 | IMPLEMENTED | vt.batch, vt.batch_member |
| ENT-VAULT | Versioned encrypted vault object | M08 | PARTIAL | vt.evidence.storage_ref + object store (no encryption at rest) |
| ENT-RETENTION | Retention assignment, hold and tombstone | M08 | DEFERRED | Owning module M08; relationships ENT-VAULT, ENT-GRANT, ENT-APPROVAL, ENT-AUDIT unimplemented |
| ENT-FORENSIC | Forensic examination run | M09 | IMPLEMENTED | vt.forensic_examination, forensic_run, forensic_observation, forensic_finding, forensic_timeline, forensic_scope_item, forensic_assignment, forensic_status_event (MEC05, 0006); ENT-INCIDENT linkage deferred to P25 |
| ENT-PROV_NODE | Versioned typed provenance node | M10 | PARTIAL | vt.prov_node (MEC05, 0006; Engine G node types): registered only; tombstone/withheld projection under policy deferred (PD-02, M08 retention) |
| ENT-PROV_EDGE | Attributed provenance assertion | M10 | IMPLEMENTED | vt.prov_edge (MEC05, 0006; Engine G rules) |
| ENT-CONFLICT | Attributable discrepancy or contested assertion | M10 | IMPLEMENTED | vt.prov_conflict, vt.prov_conflict_review (MEC05, 0006) |
| ENT-CUSTODY | Custody event and authorized transfer checkpoint | M11 | IMPLEMENTED | vt.custody_action, vt.custody_chain (MEC05, 0006; SM-07); receipt attestation (CAP-11-02, PD-02) deferred |
| ENT-REG_INTENT | Registry operation intent | M12 | IMPLEMENTED | vt.reg_intent |
| ENT-EXT_ATTEMPT | External attempt and reconciliation observation | M12 | IMPLEMENTED | vt.ext_attempt |
| ENT-EXT_BIND | Qualified external commitment reference | M12 | IMPLEMENTED | vt.ext_bind |
| ENT-RULE | Versioned detection or correlation rule | M13 | DEFERRED | Owning module M13; relationships ENT-EVENT, ENT-ALERT, ENT-APPROVAL unimplemented |
| ENT-ALERT | Scoped detection result and disposition | M14 | DEFERRED | Owning module M14; relationships ENT-RULE, ENT-EVENT, ENT-INCIDENT, ENT-GAP, ENT-TRUST unimplemented |
| ENT-GAP | Observable gap and expectation assessment | M14 | DEFERRED | Owning module M14; relationships ENT-EPOCH, ENT-OBSERVATION, ENT-EVIDENCE, ENT-ALERT, ENT-TRUST, ENT-CONFLICT unimplemented |
| ENT-INCIDENT | Case and incident finding versions | M15 | DEFERRED | Owning module M15; relationships ENT-ALERT, ENT-EVENT, ENT-EVIDENCE, ENT-FORENSIC, ENT-TRUST, ENT-RISK, ENT-CTI, ENT-REPORT unimplemented |
| ENT-CTI | Private threat intelligence object/assertion | M16 | DEFERRED | Owning module M16; relationships ENT-CTI_SHARE, ENT-CTI_BIND, ENT-EVENT, ENT-INCIDENT, ENT-CONFLICT, ENT-NLP_RESULT unimplemented |
| ENT-CTI_SHARE | Private BCBCTI submission intent and per-item status | M17 | DEFERRED | Owning module M17; relationships ENT-CTI, ENT-APPROVAL, ENT-EXT_ATTEMPT, ENT-CTI_BIND, ENT-WORK, ENT-AUDIT unimplemented |
| ENT-CTI_BIND | CTI artifact-to-TAR/chain binding | M17 | DEFERRED | Owning module M17; relationships ENT-CTI, ENT-CTI_SHARE, ENT-EXT_BIND, ENT-VERIFY unimplemented |
| ENT-FEATURE | ML feature recipe and observation vector | M18 | DEFERRED | Owning module M18; relationships ENT-MODEL, ENT-EVENT, ENT-CTI, ENT-AN_JOB, ENT-ML_RESULT unimplemented |
| ENT-MODEL | Versioned model or pipeline registry record | M18 | DEFERRED | Owning module M18; relationships ENT-FEATURE, ENT-AN_JOB, ENT-ML_RESULT, ENT-NLP_RESULT, ENT-LLM_RESULT, ENT-APPROVAL unimplemented |
| ENT-AN_JOB | Typed analysis job request | M24 | DEFERRED | Owning module M24; relationships ENT-MODEL, ENT-FEATURE, ENT-EVIDENCE, ENT-CTI, ENT-WORK, ENT-ML_RESULT, ENT-NLP_RESULT, ENT-LLM_RESULT unimplemented |
| ENT-ML_RESULT | Versioned ML assessment | M18 | DEFERRED | Owning module M18; relationships ENT-FEATURE, ENT-MODEL, ENT-AN_JOB, ENT-TRUST, ENT-RISK unimplemented |
| ENT-NLP_RESULT | Versioned extraction and inferred relation output | M19 | DEFERRED | Owning module M19; relationships ENT-EVIDENCE, ENT-DERIVED, ENT-MODEL, ENT-AN_JOB, ENT-CTI, ENT-PROV_NODE unimplemented |
| ENT-LLM_RESULT | Evidence-grounded explanation draft and review | M20 | DEFERRED | Owning module M20; relationships ENT-AN_JOB, ENT-MODEL, ENT-EVIDENCE, ENT-NLP_RESULT, ENT-ML_RESULT, ENT-VERIFY, ENT-TRUST, ENT-REPORT unimplemented |
| ENT-TRUST | Multidimensional trust assessment | M21 | DEFERRED | Owning module M21; relationships ENT-EVIDENCE, ENT-VERIFY, ENT-GAP, ENT-CTI, ENT-ML_RESULT, ENT-NLP_RESULT, ENT-LLM_RESULT, ENT-CONFLICT, ENT-RISK unimplemented |
| ENT-RISK | Threat and asset risk assessment | M21 | DEFERRED | Owning module M21; relationships ENT-ASSET, ENT-INCIDENT, ENT-CTI, ENT-ML_RESULT, ENT-TRUST unimplemented |
| ENT-PACKAGE | Versioned independent verification package | M23 | IMPLEMENTED | vt.package |
| ENT-VERIFY | Independent verification run and per-check result | M22 | IMPLEMENTED | vt.verify_run |
| ENT-REPORT | Versioned product/audit/submission report | M23 | DEFERRED | Owning module M23; relationships ENT-INCIDENT, ENT-TRUST, ENT-RISK, ENT-VERIFY, ENT-LLM_RESULT, ENT-AUDIT, ENT-PACKAGE unimplemented |
| ENT-AUDIT | Security and operational audit record | M23 | IMPLEMENTED | vt.audit |
| ENT-WORK | Durable outbox intent and leased job | M24 | IMPLEMENTED | vt.work |
| ENT-BACKUP | Backup and restoration verification record | M24 | DEFERRED | Owning module M24; relationships ENT-VAULT, ENT-WORK, ENT-AUDIT, ENT-RETENTION, ENT-HEALTH unimplemented |
| ENT-HEALTH | Service and workload health observation | M24 | PARTIAL | live readiness/health views (not persisted) |

Deferred relationships that touch implemented entities, for example ENT-EVIDENCE → ENT-CUSTODY, ENT-PROV_EDGE, ENT-RETENTION and ENT-DERIVED, will be added by forward migrations 0002+ in the same single sequence.

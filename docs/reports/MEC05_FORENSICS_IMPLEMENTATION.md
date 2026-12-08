# MEC05 digital forensics implementation (P19, M09)

**Scope.** US-M09-001 (CAP-09-01) and US-M09-002 (CAP-09-02) through IF-11.

- **Code:** `product/src/veritrace/forensics/`
- **Schema:** migration 0006
- **Tests:** `tests/test_mec05_forensics.py` (28), plus HTTP, mutation and workflow coverage

## Model

An **examination** (ENT-FORENSIC) is a tenant-scoped forensic scope with:

- **Assigned investigators.** The creator is assigned first. Assignment and revocation are append-only. The last
  examiner cannot be revoked.
- **An evidence scope.** Each exact evidence version is associated together with its SHA-256, fixed at association.
- **The M09 lifecycle:** `PROPOSED → RUNNING ⇄ PAUSED → COMPLETED | FAILED → REVIEWED`.
  - A completed or failed examination may return to `RUNNING` for a new versioned run (OD-MEC05-01).
  - `REVIEWED` closes the examination.
  - Every transition carries an optimistic `expected_revision`, is checked both by the service and by a database
    trigger, and is appended to `forensic_status_event`.

Separate records are kept for:

| Record | Table | Nature |
|---|---|---|
| Run | `forensic_run` | immutable version: tool, version, recipe digest, exact inputs, output digest, reproduction link |
| Tool observation | `forensic_observation` | output of the recipe with the canonical outcome vocabulary, interval and clock source |
| Examiner finding | `forensic_finding` | an attributed **assertion** (`EXAMINER_ASSERTION`), always `support_status: DECLARED` and `NOT_VERIFIED`, with explicit uncertainty and supporting references; revisions append |
| Derived artifact | `derived_artifact` (ENT-DERIVED) | separate bytes, identity, digest, parents with the digests observed at derivation, transformation and tool |
| Timeline revision | `forensic_timeline` | ordered pairs, unresolved pairs and conflicts, with a content digest |

**Incident linkage.** Case assignment and closure at incident level belong to M15 (P25) and are not implemented
here. The examination is P19's "scoped case evidence context".

## Recipe `veritrace.examine/v1` (read-only, bounded)

The recipe reads the exact stored original from the vault. It never executes, decompresses, renders or extracts
anything. Its bounds are:

- 4 KiB for signature identification;
- 1 MiB for timestamp scans;
- 8 MiB for statistics;
- 1,000 ZIP central-directory entries;
- 64 MiB for files read at all.

| Observation | Basis |
|---|---|
| `SHA256_VERIFICATION` | independent SHA-256 and size of the stored bytes against the record (and `INPUT_DIGEST_DRIFT` against the association digest) |
| `FILE_TYPE`, `DECLARED_TYPE_CONSISTENCY` | 19 signatures (PDF, PNG, JPEG, GIF, ZIP, GZIP, BZIP2, XZ, 7Z, ELF, PE, OLE2, SQLite, PCAP/PCAPNG, EVTX, …) or a UTF-8 text heuristic; a contradiction with the declared type is `INVALID` |
| `CONTENT_STATISTICS` | Shannon entropy, printable ratio, NUL count, line feeds, UTF-8 validity, BOM |
| `RECEIPT_TIME`, `CLAIMED_ACQUISITION_TIME` | server receipt clock; submitter claim (acquisition after receipt is `INVALID`) |
| `EMBEDDED_TIMESTAMP` | ZIP DOS times (±14 h zone uncertainty), PDF `/CreationDate` and `/ModDate` (offset, UTC or zone-less), PNG `tIME` (UTC); a time definitely after receipt is `INVALID` |
| `ARCHIVE_LISTING` | ZIP central directory only (`extraction: NOT_PERFORMED`); flags `PATH_TRAVERSAL_NAME`, `ENCRYPTED_ENTRY`, `HIGH_COMPRESSION_RATIO`, `DUPLICATE_ENTRY_NAME` |
| `EXECUTABLE_CONTENT` | ELF and PE identified, never executed |
| `MANIFEST_CONSISTENCY` | manifest digest, evidence digest, size and type in the sealed manifest, Ed25519 signature (Engine F); signer authorization (key ACTIVE for MANIFEST in `vt.keyref`) is reported separately |
| `DUPLICATE_CONTENT` | identical bytes in other tenant evidence. Recorded as an observation only: **no provenance relationship is inferred** |
| `CONTENT_PARSING: UNSUPPORTED` | formats identified but not parsed: GZIP/BZIP2/XZ/7Z contents, OLE2, SQLite, PCAP, EVTX, JPEG/EXIF, GIF, ELF/PE internals |
| `CONTENT_AVAILABILITY` | `MISSING` or `UNAVAILABLE` original; the run is `PARTIAL` |

**Contradictions.** Each contradiction (digest, declared type, claimed acquisition, embedded time, manifest, input
drift) is kept as an attributable ENT-CONFLICT. Nothing is overwritten.

**Reproducibility.**

- The run output digest is SHA-256 over RFC 8785 JCS of the recipe and the deterministic observations.
- Observations that depend on tenant state (duplicates, manifest key state) are recorded but excluded from that digest.
- A reproduction run re-executes the same recipe on the same input digests and reports `REPRODUCED` or `NOT_REPRODUCED`.

**Derived artifacts.**

- The run's report is stored as a derived artifact (`application/json`).
- Examiners can register further derived bytes (for example a carved header) against evidence or derived parents.
- Provenance is written through Engine G:
  - a DERIVED node with declared parent digests;
  - `derived_from` to each parent;
  - `generated_by` an ACTIVITY (the run);
  - `performed_by` an AGENT (the examiner; Engine G's OD-G-1 and OD-G-2 reading).
- A parent digest that differs at derivation is kept as `LINEAGE_DIGEST_MISMATCH`.

**Timeline (US-M09-002).** Entries are drawn from:

- interval observations of the latest original run;
- the latest finding revisions with intervals;
- recorded custody actions on the scope.

A pair is ordered only if `a.hi < b.lo` (Engine G `Interval.definitely_before`). Overlapping pairs are listed as
unresolved. Conflicts are attached. Publishing a revision requires `adjudicate` and assignment.

**Controlled export.** The export is an audited, digest-bound JSON projection (`veritrace.forensic-examination-export/v1`).
It contains no original bytes. Retrieving derived bytes is audited and verified on read.

## Authorization (ROLE_CAPABILITY_MATRIX.csv)

| Role and grant | What it allows |
|---|---|
| ACT-FORENSIC (`prepare`, `adjudicate`) | create, assign, scope, run, derive, find and publish timelines, on assigned examinations only |
| ACT-CUSTODIAN (`review`) | read all; review and close, provided they are not an examiner |
| ACT-AUDITOR and ACT-INCIDENT (`read`) | read all |
| Others | nothing |

## Unsupported and deferred

- Deep parsing of the formats listed above; memory images; disk images; file carving tools.
- Redaction and the derived review/release/withdrawal lifecycle.
- Incident linkage (P25).
- Tool profiles other than `veritrace.examine/v1`.
- Signed examination results (attestation encoding is open; PD-04).

No result here is a legal admissibility determination or a regulatory certification.

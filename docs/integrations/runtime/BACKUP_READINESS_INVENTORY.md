# Backup readiness inventory

Sizes are Engine-reported estimates. A zero reading does not establish that no application state exists. Ownership is attributed from the inspected mounted service unless independently known. **All rows are BACKUP_NOT_VERIFIED.** Backup location, last successful time, integrity and restore test are unknown for every row. No files were found in the bounded backup-directory check. This result does not cover destinations that project owners have not supplied.

| Volume | Associated project | Service and data | Observed size | Consistency and restore procedure |
|---|---|---|---:|---|
| `veritrace-registry-lab_chain-data` | VERITRACE | Anvil | 0B | Chain procedure |
| `veritrace-registry-lab_registry-data` | VERITRACE | Registry | 0B | Registry procedure |
| `backend_hospitalflow_postgres_data` | HospitalFlow | PostgreSQL | 86.59MB | Database procedure |
| `skyguard-fusion_postgres_data` | SkyGuard FUSION | PostgreSQL | 48.76MB | Database procedure |
| `skyguard-fusion_media_data` | SkyGuard FUSION | Backend media | 0B | Files and configuration procedure |
| `skyguard-fusion_caddy_config` | SkyGuard FUSION | Caddy config | 0B | Files and configuration procedure |
| `skyguard-fusion_caddy_data` | SkyGuard FUSION | Caddy data | 0B | Files and configuration procedure |
| `umib_pgdata` | UMIB | PostgreSQL parent path | 0B | Database procedure |
| `9e1e1ecf7357377b0fa7f048536874172fa54e90df7040c39cd3b8048b3f9649` | UMIB | PostgreSQL data | 88.72MB | Database procedure |
| `e449d5444654efdaa17da556379f3ab3e9f9010053014a41b9f2d0fc699ce552` | UMIB PR52 | PostgreSQL data | 48.79MB | Database procedure |
| `e11ae027e11563939a823a84f98b4a8976f0bde6b4debc70054e1353d3abaa0c` | UMIB PR59 | PostgreSQL data | 49.01MB | Database procedure |
| `28004ca131a853143e7b7d0f2b8685b514d7ccff3f9dbab3e7fbe66084ba6744` | UMIB week04 | PostgreSQL data | 97.06MB | Database procedure |
| `buildx_buildkit_skyguard-repaired-amd64-ubuntu0_state` | SkyGuard FUSION | BuildKit state | 12.85GB | Files and configuration procedure |
| `buildx_buildkit_skyguard-isolated-amd64-v10_state` | SkyGuard FUSION | BuildKit state | 0B | Files and configuration procedure |
| `0406ce9fcdceae00edd4d60365966560bcfaf30c7e2b489ebce599f7b0d49ae9` | Unknown | Unattached volume | 0B | Identify owner before handling |

Also inventory the SkyGuard model and Caddyfile bind-mounted sources in the approved owner locations. Validate HospitalFlow Keycloak's persistent store and realms with its owner; no named volume was observed on its container. Include host PostgreSQL separately outside the Docker VHDX. Its database size and backup status remain unverified. Keep Compose manifests, application settings, keys and access-controlled backup credentials separately protected. Avoid exporting live environment values to reports.

- **Database procedure.** Use a version-compatible native logical database dump and required roles/globals, or the owner's documented physical backup and WAL strategy. For a stopped database, preserve the stopped volume, then restore and verify with its matching PostgreSQL major version in isolation. Keep a shared database untouched unless the owner approves the procedure. Validate archive formatting, restore into an isolated target and verify expected schema and representative data. Raw active-volume copies do not qualify.
- **Chain procedure.** Use the documented, orderly Anvil stop during the approved window to persist state. Preserve the named volume and record chain ID and block checkpoint. Validate the restore against both on an isolated private instance.
- **Registry procedure.** Preserve the stopped volume and its evidence separately. Restore to an isolated volume, validate layout and readability and later verify expected record retrieval when the genuine service is operational.
- **Files and configuration procedure.** Quiesce writers where required and capture project version, protected source inventory, file metadata, checksums and restore test. BuildKit state is lower priority than project data but remains protected. Validate restore in isolation and never replace live state to test a backup.

`BACKUP_EXISTS` records an identified artifact. `BACKUP_INTEGRITY_VERIFIED` additionally requires readability and integrity checks. `APPLICATION_CONSISTENT_BACKUP_VERIFIED` requires a verified consistency method. `RESTORE_TESTED` records a successful isolated restoration with project-specific checks. None of those four observations exists here.

The two observed VHDX files total 23,292,018,688 bytes, about 21.69 GiB. C: had about 31.06 GiB free and is the same device holding the source. It fails independent-copy and retained-host-headroom requirements. The proposed independent destination should have at least 30 GiB free, allow files larger than 22 GiB, and have additional room if owner dump sizes or measured copy growth exceed the reserve. Size an isolated restore destination separately. Do not copy an active Docker VHDX. [Raw path and size inventory](../../evidence/P03.00/P03.05_READ_ONLY.json) · [Official backup instructions](https://docs.docker.com/desktop/settings-and-maintenance/backup-and-restore/)
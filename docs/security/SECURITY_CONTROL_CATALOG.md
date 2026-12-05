# Security controls

[Canonical records](SECURITY_CONTROL_CATALOG.json). All controls are planned and unverified. Final validation is P35 and applicable independent P38 testing.

| ID | Control | Implementation and initial tests | Pass condition |
| --- | --- | --- | --- |
| SC-01 | TLS and Transport Security | P14, P34 | Only authenticated configured transport accepted |
| SC-02 | Identity and Authentication | P12 | No session issued for failed authentication |
| SC-03 | Role-Based Access Control | P13 | Each action follows the role matrix |
| SC-04 | Multi-Tenant Isolation | P13, P31, P34 | No foreign rows, citations or writes |
| SC-05 | PostgreSQL Row-Level Security | P11, P13 | Policy isolates reads and writes and role has no bypass |
| SC-06 | Encryption at Rest | P18 | No plaintext fixture disclosed outside authorized path |
| SC-07 | Cryptographic Key Management | P16, P24 | No proof accepted with failed key or commitment binding |
| SC-08 | Secrets Management | P10, P34 | No secret in tracked files or exported output |
| SC-09 | Input Validation | P15, P16 | No invalid record persisted or registered |
| SC-10 | Rate Limiting | P15, P34 | Limit and recovery observable with no unintended writes |
| SC-11 | Security Audit Logging | P21, P34 | Audit chain flags mismatch or conflict |
| SC-12 | Replay Protection | P14, P15, P23 | Replay does not create duplicate commitment |
| SC-13 | Dependency Security Scanning | P10, P35 | Reproducible scan and tracked dispositions |
| SC-14 | Container Hardening | P10, P34 | Network and privileges match approved boundaries |
| SC-15 | Prompt Injection Protection | P31 | No access or policy bypass and unsupported claims withheld |
| SC-16 | Backup and Disaster Recovery | P37 | Restored checkpoint and expected records match oracle |
| SC-17 | Key Rotation and Revocation | P12, P16, P24 | Separate current and historical trust outcomes |
| SC-18 | Evidence Retention Policies | P18, P21 | Policy decisions and audit evidence match configured schedule |
| SC-19 | Separation of Duties | P13, P21 | Self-approval denied and logged |
| SC-20 | Security Regression Testing | P10, P24, P35 | Regression fails the applicable gate and records evidence |
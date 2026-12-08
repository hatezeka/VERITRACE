# F04 deployment hardening candidates

**Status:** candidates only. **Production readiness is not claimed.** The candidates were checked in the F04 cloud workspace. They were not applied to the developer's Windows machine, its Docker environment or the genuine Linux laboratory.

Each item below is labelled with what was actually executed.

| Area | Candidate | Verification performed | Result |
|---|---|---|---|
| Non-root runtime | `security/f04/deploy/veritrace-api.service`: `User=veritrace`, `NoNewPrivileges`, empty capability set | The candidate app was run as `nobody` with `setpriv --no-new-privs` and `umask 077` (`docs/evidence/F04/deploy_runtime_check.txt`) | RUNTIME: uid 65534, `NoNewPrivs: 1`, `/health/live` 200 |
| Least-privilege filesystem | `ProtectSystem=strict`, `ReadWritePaths=/var/lib/veritrace`, `UMask=0077`, `PrivateTmp` | Same run: every directory the app created was checked | RUNTIME: data, staging, objects and packages are all `0700`, owned by the service user. The env file is `0600`. |
| Systemd sandbox | Full sandbox set (filesystem, syscall filter, namespaces, address families) | `systemd-analyze verify` and `systemd-analyze security --offline` (`deploy_systemd_analyze.txt`) | STATIC: verify exit 0, exposure **1.1 (OK)**. Not started under systemd: there is no PID 1 systemd here. `MemoryDenyWriteExecute` can break libffi callbacks and must be checked on first real start. |
| Restricted networking | App binds 127.0.0.1 (enforced by `config.py`); `IPAddressAllow=localhost`; Host allow-list | Runtime run: foreign `Host` → **421** | RUNTIME for the Host check. Loopback binding is enforced by the configuration validator; `ss` was not usable in this container. |
| TLS | `reverse-proxy-tls.nginx.conf`: TLS 1.3/1.2, ECDHE AEAD suites, HSTS, no session tickets, OCSP stapling | None: nginx is not installed here | **NOT_VERIFIED**. The product has no TLS listener of its own (SC-01 PARTIAL). |
| Health and readiness | `/health/live` public; `/health/ready` restricted to loopback at the proxy | Runtime run: live 200; ready reports database UP, migrations CURRENT, and signing keys MISSING (truthfully) | RUNTIME (app). Proxy restriction not executed. |
| Administrative endpoints | None over HTTP: administration is the owner-role CLI (`veritrace` CLI with `admin_tenant_by_slug`, EXECUTE for the owner only) | Existing product tests (`test_admin_lookup_authority_model`) in 315/315 | RUNTIME (existing tests) |
| Secret management | `EnvironmentFile=/etc/veritrace/veritrace.env` (0600); `Settings.redacted()` in logs | Pattern secret scan: 0 real secrets (`secret_scan.json`) | PARTIAL: there is no secret manager. |
| Logging and audit boundaries | Hash-chained tenant audit; correlation IDs; generic 500s | Existing tests and recovery R7 (audit chain intact across restarts) | RUNTIME (existing) |
| Resource limits | `MALLOC_ARENA_MAX=2`, `MemoryMax=1536M`, `TasksMax=256`, uvicorn `--limit-concurrency 64`, proxy `limit_req` on login | Measured scrypt memory (`scrypt_memory_matrix.txt`) | RUNTIME. See below. |
| Backup and recovery security | Not produced: the P03.05 prerequisites remain (independent encrypted destination, consistent backup, isolated restore, owner approval) | Restart recovery only (14/14) | NOT_VERIFIED (SC-16) |
| Database | `postgresql-hardening.conf`: minimum **16.16**, SCRAM, connection/DDL logging, idle-in-transaction timeout; per-role timeouts as optional MIG-REQ-02 | Lab cluster settings were not modified | STATIC candidate |

## Measured memory bound (F04-APP-03)

**Workload.** One `hash_password`, then N threads, each calling the login path's verifier once:

- baseline: `verify_password`
- candidate: `_bounded_verify`, bound 4

**Metric.** VmHWM growth after the first hash, in a fresh process.

**Environment.** 2 vCPU, glibc 2.39, Python 3.13.18, F04 cloud workspace.

**Script.** `security/f04/probes/scrypt_memory_matrix.py`.

**2×2 factorial**, run during F04.PUBLICATION (`scrypt_memory_factorial.txt`):

| | default arenas | `MALLOC_ARENA_MAX=2` |
|---|---|---|
| Baseline, 32 concurrent | 993 MiB | 993 MiB (**setting alone: no effect**) |
| Baseline, 64 concurrent | 1,825 MiB | 1,825 MiB |
| Candidate code bound, 32 concurrent | 545 MiB (**code alone**) | **129 MiB** (both) |
| Candidate code bound, 64 concurrent | 513 MiB | **161 MiB** (both) |

**Original F04 observations**, preserved (`scrypt_memory_matrix.txt`, same workload and environment):

- baseline: 993 MiB at 32 concurrent with default arenas;
- candidate with two arenas: 161 MiB at both 32 and 64 concurrent.

Repeat runs vary by about ±40 MiB; for example, the candidate with two arenas at 32 concurrent measured 161 MiB first and 129 MiB later.

**Interpretation.**

- The code bound is what caps simultaneous allocation.
- `MALLOC_ARENA_MAX=2` has no effect without the bound. With the bound, it stops glibc from keeping a freed 32 MiB buffer in each of up to 8 × cores arenas.
- Both are required for the bounded figure.

**Scope.** These are figures for a single process. With N processes, memory scales by N.

## Not claimed

- Production readiness.
- TLS correctness.
- Container hardening. There is no container runtime here, and the Docker storage blocker remains open.
- Backup security.
- Anything about the genuine Compellio laboratory.

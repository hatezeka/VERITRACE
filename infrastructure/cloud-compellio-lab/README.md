# VERITRACE isolated cloud Compellio laboratory

CLAUDE.CORE.COMPELLIO.01 · support infrastructure, **non-canonical**. The canonical laboratory remains [`infrastructure/compellio/`](../compellio/), and this directory does not modify it.

This directory runs the **genuine, digest-locked** Compellio Registry (DCAP.Web), Foundry Anvil and BCBCTI images in an isolated Docker Compose project. It then runs bounded synthetic checks and writes reproducible evidence. No mocks are used: BCBCTI runs with `RegistryApi__Mock=false` against the lab Registry, and the Registry writes to the lab's own chain 31337.

## Layout

| Path | Purpose |
|---|---|
| `compose.yaml` | Project `vt-cloudlab-c01`. Internal network `lab` (no egress, no host ports). Dedicated volumes `chain-data`, `registry-data`, `bcbcti-data`. Hardening: `cap_drop: ALL`, `no-new-privileges`, memory, CPU and PID limits, `restart: "no"`, `pull_policy: never` |
| `artifact-inventory.json` | Pinned images, rebuild inputs, sources and fixture hashes |
| `rebuild/*.Dockerfile` | Independent source-to-image rebuilds with SLSA-named base digests |
| `scripts/lab.sh` | Lifecycle: `preflight`, `up`, `integrated`, `evaluate`, `cast`, `chain-stop`/`chain-start`, `snapshot-cti`, `leak-scan`, `status`, `logs`, `down`, `destroy --yes` |
| `scripts/run_c01.sh` | Complete C01 sequence (order-dependent) |
| `scripts/vtlab.py` | Stdlib recorder (exact byte hashes), JSON-RPC chain reads, independent RFC 8785 implementation |
| `scripts/c01_registry.py` | C01-R01, C01-J17, C01-JCS, C01-R09 (+ `limits`), C01-R04, C01-R11 (`r11`, `r11-after`) |
| `scripts/c01_bcbcti.py` | C01-CTI-DISC, C01-T01X, C01-CTI-VER, C01-CTI-NEG, C01-CTI-STATUS, C01-CTI-PAGE, C01-CTI-OBJ, C01-CTI-BIND (`bind`) |
| `scripts/verify_artifacts.py` | Host-side C01-CTI-ARTIFACT check over a read-only copy of the BCBCTI volume |
| `scripts/c01_isolation.py`, `topology.py` | C01-NET egress and reachability probes. Topology record that never reads container environments |
| `scripts/c01_cti_envmode.py` | C01-CTI-ENV: non-writing error probes under Production or Development |
| `scripts/c01_restart.py` | C01-RST same-state restart comparison |
| `scripts/port_publication_probe.sh` | C01-PORT: canonical "internal network + loopback publish" pattern on a throwaway project |
| `scripts/rebuild_compare.sh`, `compare_runs.py` | Provenance rebuild comparison. Cross-run reproducibility comparison |
| `fixtures/` | JCS vectors (copy, same hash) and exact P04.01 transport bytes for the checksum replay |

## Prerequisites

- Docker Engine with Compose v2, linux/amd64, about 3 GiB free memory and 5 GB disk. `python3` (stdlib only) on the host.
- The four runtime images pulled **by digest** (see `artifact-inventory.json`), for example `docker pull ghcr.io/compellio/dcap-web@sha256:3784b77c…`. Compose never pulls (`pull_policy: never`).
- Network for image pulls only: `ghcr.io`, `pkg-containers.githubusercontent.com` (GHCR blobs) and `docker.io`. The rebuild comparison also needs `github.com`, `mcr.microsoft.com` and `api.nuget.org`. The lab itself has no egress.

## Run

```bash
export VT_LAB_STATE_DIR=/some/path/outside/the/repository   # holds secret.env (mode 600) and evidence/
infrastructure/cloud-compellio-lab/scripts/run_c01.sh
```

Single steps: `scripts/lab.sh up`, then `scripts/lab.sh evaluate c01_registry.py main --signer <address>`, and so on (see `run_c01.sh`). `VT_LAB_ENV_COMPARE=1` adds the Development-mode error probe. `VT_LAB_PROJECT=<name>` runs a separate project instance on the same host, which was used for the reproducibility re-run.

Provenance comparison (needs build network access):

```bash
infrastructure/cloud-compellio-lab/scripts/rebuild_compare.sh /some/work/dir
```

## Signer key handling

`lab.sh` generates a fresh key with `cast wallet new` inside a `--network none` container and writes it only to `$VT_LAB_STATE_DIR/secret.env` (mode 600). It funds the key through `anvil_setBalance` on the lab chain only, and only when the balance is zero. The key is not one of Anvil's published development keys. `topology.py` never reads container environments. `lab.sh leak-scan` fails if the key appears anywhere in the evidence directory.

## Safe shutdown

```bash
scripts/lab.sh down             # stop and remove this project's containers and network; keep volumes
scripts/lab.sh destroy --yes    # additionally remove this project's three volumes and secret.env
```

Both commands act only on Compose project `vt-cloudlab-c01` (or `$VT_LAB_PROJECT`). Neither prunes, touches other projects or removes images. The evidence directory is never deleted.

## Scope and limits

- **Not run here:** T02 interruption and W01 shared writer (protocol only: `docs/cloud/core-support/compellio/P04_INTERRUPTION_AND_WRITER_PROPOSED_PROTOCOL.md`), concurrent writes, the root-scalar Registry hypothesis, external scans, and the Asset Explorer (no official image).
- `ASPNETCORE_ENVIRONMENT`: the Registry uses Development, as the canonical lab does. BCBCTI defaults to **Production**, matching the native P04.02.0x runtime (`VT_LAB_BCBCTI_ENVIRONMENT` overrides it).
- Cloud results cover the selected linux/amd64 images on Docker Engine 29.9.3. They do not discharge Windows-host obligations (Docker Desktop, WSL, Windows port publication).

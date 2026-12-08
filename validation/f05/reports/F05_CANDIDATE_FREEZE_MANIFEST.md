# F05 candidate freeze manifest

## 1. Final integrated candidate: **PENDING (does not exist)**

On 8 December 2026 the published repository contains no integrated candidate to freeze. Four component
branches each fork independently from MEC04.02 (`b70c1af`), and no branch integrates them:

| Component | Published at | Product tree | Integration state |
|---|---|---|---|
| MEC04.02 (baseline) | `claude/hopeful-ramanujan-wxxgeb@b70c1af` | `dfb7b9c4…` | Base of all branches |
| MEC04.03 (negative-verifier correction) | **Not published** | n/a | MEC05's handoff orders it **first** |
| MEC05 (forensics, provenance, custody; vendors Engine G) | `feature/veritrace-mec05-forensics-provenance-custody@ce48938`, qualified commit `8b6b5c1` | `8e0b1d30…` | Not merged |
| F04-INT-01 (security hardening patch, `ec9b6225…`) | `feature/veritrace-security-hardening@8dd8114` | `645fd3c4…` once applied to `b70c1af` (reproduced here) | `git apply --check` **fails** on MEC05 (`api.py`); manual merge required |
| F02 (AI services) | `feature/veritrace-f02-ai-integration@fa9b4ca` | `a4fdd4fb…` | Not merged. Library only; **no API routes, migration or operations yet** |
| F03 (product frontend) | `feature/veritrace-f03-product-frontend@69f62c7` | `7649e479…` | Not merged; built on the MEC04.02 API |
| SOC-CTI.01 | **Not published** | n/a | |
| MEC06 | **Not published** | n/a | Must not start before the MEC05+F04 integration |

**Gate:** the final F05 execution (P34/P36/P37/P38 on the release candidate) stays **PENDING** until Master
Engineering publishes one integration commit that contains every applicable component above and passes its own
integrated regression. The freeze tool `f05/freeze.py` classifies a tree as `FINAL_INTEGRATED_CANDIDATE` only
when every component marker is present. It must then be run on that commit unchanged.

## 2. Pre-freeze candidates evaluated in this session

None of these is the release candidate. Each was frozen by commit and product tree before execution, and it was
evaluated only as itself; moving branch heads were never treated as one candidate.

### 2.1 Run A3: MEC05 qualified tree (primary pre-freeze evaluation)

| Field | Value |
|---|---|
| Commit | `8b6b5c1a954a167aba0dce967a119eb0f5e4fccf` ("MEC05: reports, evidence, integration handoff and developer decision register", 2026-12-08T01:19:46+01:00) |
| Product tree | `8e0b1d30f4c337f2517955dfb2d3954c28a2ac37`. This **matches** the MEC05 master handoff. The publication head `ce48938` carries the same product tree. |
| Root tree | `083d354233cb3c02d32b20df60882772649e16c4` |
| Export | `git archive`, SHA-256 `c1d83400d14fb75b35027b6197e42d5c9634c498e0b63420954cef196ef8a901` |
| Migrations | 0001 `8e049118…`, 0002 `0e4e89b8…`, 0003 `d4a56ee5…`, 0004 `ab04bec1…`, 0005 `57f5aa1c…`, 0006 `b0dc5e0a…`. The head is 0006, which matches the handoff (`b0dc5e0a…3360`). |
| Imported third-party runtime packages | cryptography 50.0.1, pydantic 2.13.5, starlette 1.7.0, uvicorn 0.54.0. `rfc8785` is **not installed**; the candidate uses its own substitute serializer. The candidate's `requirements.lock` pins match the installed versions, but the lock is **not hash-pinned**. |
| Database | PostgreSQL **16.15** (Ubuntu 16.15-0ubuntu0.24.04.1), isolated loopback cluster with SCRAM authentication. The candidate's three-role model is used. |
| Configuration | `isolated-laboratory` profile; API on 127.0.0.1:8780; upstream `VERITRACE_UPSTREAM_KIND=TEST_DOUBLE` (labelled double on 26061/28546, chain 31337) with pinned genesis, code and creation-code hashes. Secrets are redacted in the JSON manifest. |
| Environment | Ubuntu 24.04.5 LTS, kernel 6.18, x86_64, 2 vCPU, 8 GiB; Python 3.13.18; Node 22.23.5. An ephemeral cloud workspace, **not** the developer's Windows laboratory. |
| Published regression on this exact tree | **502 passed, 0 failed, 0 skipped** (217 s). This reproduces the handoff's count independently. |
| Machine-readable manifest | `runs/A3-mec05-8b6b5c1/candidate-freeze-manifest.json` |

### 2.2 Run B3: MEC04.02 + F04-INT-01 (targeted security cross-check)

| Field | Value |
|---|---|
| Base commit | `b70c1af0ba56bfada13df6faade7bfa9e3a850ef` |
| Patch | `F04-INT-01_product_hardening.patch`, SHA-256 `ec9b6225c894660d95697f103476f2af850fcbb29d764ba9a6082da443db63b0`. `git apply --check` is CLEAN. |
| Resulting product tree | `645fd3c4ab9010e516e1a8c1a5f939c4bf9b6f45`. This **matches** the F04 handoff, reproduced independently. |
| Scope | BB-02, BB-04, BB-05, BB-12, BB-16, the security probes and the F04 suite. It shows whether the F04 corrections hold, independently of the integration. |
| Machine-readable manifest | `runs/B3-mec0402-f04int01/candidate-freeze-manifest.json` |

## 3. How to freeze the final candidate

1. Master Engineering publishes the integration commit.
2. Run `python3 -m f05.freeze --repo . --commit <C> --tree-root <export> --label final`. The result must report
   `FINAL_INTEGRATED_CANDIDATE`, and it must show migrations 0001–0005 byte-identical to `b70c1af`, 0006 equal
   to MEC05, and any later migration numbered 0007 or above.
3. Record the PostgreSQL server version (16.16 or later is required; see DEF-F05-11), the redacted runtime
   configuration and a hash-pinned dependency lock.
4. Run `python3 -m f05 run …` on that commit with no `--only` filter. This draws a new holdout seed.

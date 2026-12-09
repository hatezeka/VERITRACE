# Codex Local work order: unblock the genuine-evidence phases (9 December 2026 CET)

Claude Cloud cannot reach the genuine Compellio Registry, Anvil, BCBCTI or Asset Explorer. These tasks need
the Windows workstation laboratory. Each one opens specific phases for the cloud work; do them in order and stop
on any stop rule. Report every output in the evidence folder named per task, then commit only that folder.

| Task | Opens | Needs developer authorization | Time |
|---|---|---|---|
| C1 Genuine product run on the integrated build | P04, P22, P23, P24, P40 (D-05) | **Yes: one workflow TAR (AUTH-01)** | 45 min |
| C2 Asset Explorer and raw-route captures of the C1 TAR | P40 video, report §1 | No (read-only) | 15 min |
| C3 Record the demo video | P40 (D-04) | Yes, if it writes a new TAR | 60 min |
| C4 Read-only BCBCTI observation through the product | P28, BB-14, CR-12 | No (read-only) | 30 min |
| C5 PostgreSQL ≥ 16.16 in the laboratory | P35, DEF-F05-11, CR-10 | Yes (package update) | 20 min |
| C6 Optional: Etherlink Shadownet testnet run | P04 live-network evidence | **Yes: new wallet, faucet funds, 1–3 TARs** | 45 min |

Do **not** start Docker storage maintenance before the deadline; it stays DEFERRED.

## C1 — genuine product run on the integrated build

Branch `feature/veritrace-phase-completion` (or `feature/veritrace-competition-finalization`). The integrated
build has migrations 0001–0012, while the MEC04.02 laboratory database is at 0005. **Do not migrate or delete
that database.** Use a new laboratory directory against the same genuine Registry and Anvil.

```bash
# 0. Preserve the old laboratory: stop only its API and PostgreSQL (data stays on disk)
OLD=/var/tmp/veritrace-lab            # your existing LAB_DIR
pkill -f "veritrace serve"; LAB_DIR=$OLD product/scripts/lab-postgres.sh stop
pgrep -fa "DCAP.Web|anvil" | tee /tmp/c1_upstream_before.txt      # Registry and Anvil must keep running

# 1. New laboratory directory with the same genuine pins
git fetch origin && git checkout feature/veritrace-phase-completion && git pull --ff-only
export LAB_DIR=/var/tmp/veritrace-competition && mkdir -p $LAB_DIR
cp $OLD/upstream.env $LAB_DIR/upstream.env
grep -q '^VERITRACE_BATCH_ANCHORING=false$' $LAB_DIR/upstream.env || echo 'VERITRACE_BATCH_ANCHORING=false' >> $LAB_DIR/upstream.env
grep -E '^VERITRACE_(UPSTREAM_KIND|GENESIS_HASH|EXPECTED_TAR_CODE_SHA256|EXPECTED_CREATION_CODE_SHA256|CREATION_CODE_LENGTH)=' $LAB_DIR/upstream.env
#    expect all five lines; UPSTREAM_KIND=GENUINE_LAB

# 2. Fresh product database (the Registry and chain are NOT touched), then readiness
cd product && sudo -E scripts/lab-up.sh fresh          # no --double
curl -s -H 'Host: 127.0.0.1' http://127.0.0.1:8780/health/ready | python3 -m json.tool

# 3. The single authorized run (stops by itself unless readiness is genuine and pinned)
VERITRACE_GENUINE_WRITE_AUTHORIZATION="<developer name>, <date>, AUTH-01: one workflow TAR" \
  sudo -E scripts/competition_genuine_run.sh
pgrep -fa "DCAP.Web|anvil" | tee /tmp/c1_upstream_after.txt     # same PIDs as before
```

**Stop rules:** any `[STOP]` line in the preflight; e2e exit ≠ 0; `verify-commitment` ≠ `VERIFIED`/exit 0;
Registry or Anvil restarted. Never retry a write; report the outputs instead.

**Deliver:** commit `docs/evidence/COMPETITION_GENUINE/` (README.md, RECORD.json, SHA256SUMS) only. Raw outputs
stay in `$LAB_DIR`.

## C2 — Asset Explorer and raw-route captures (read-only)

Open the C1 TAR ID in the patched Asset Explorer; capture the record and its version list. Capture, in a
terminal, `curl -s http://127.0.0.1:26060/api/v1/TAR/<TAR-ID>` and the chain receipt for the C1 transaction.
Crop any path or credential. Save PNGs under `docs/evidence/COMPETITION_GENUINE/screens/` and add their
SHA-256 to `SHA256SUMS`.

## C3 — demo video

Follow `docs/commercialization/DEMO_STORYBOARD.md`. Shots 4–5 are labelled `GENUINE COMPELLIO REGISTRY · LOCAL
LAB CHAIN` only if they show the C1 run or a newly authorized TAR. The tamper shot (one changed byte → FAILED)
is run on a copy of the downloaded package; it makes no write. Export ≤ 2:00 and upload unlisted. Send the URL
to the developer for the report (D-04).

## C4 — BCBCTI through the product, read-only

The product has no BCBCTI write path by design (`veritrace_soc/bcbcti.py` uses a GET-only transport). With the
native BCBCTI from P04.02.02 still running, read back the existing STIX TARs through the product client:
status (`/api/status/<id>`), collection manifest with `x_bcbcti_registry_tar_id`, and the artifact check.
Record HTTP status, content type and response SHA-256 for each in `docs/evidence/C4_BCBCTI_READ/`. **No POST.**
This gives the genuine read path for P28 and the authorized read-only observation path that F05 CR-12 asks for.

## C5 — PostgreSQL 16.16 or later

Upgrade the WSL `postgresql-16` package to ≥ 16.16 (security release, CVE-2026-120154). Restart only the
laboratory clusters, then record `SHOW server_version` for the C1 laboratory in
`docs/evidence/C5_POSTGRES/version.txt`. Do this **after** C1–C3 so the genuine run is not disturbed.

## C6 — optional live testnet (Etherlink Shadownet)

Only with explicit authorization and only after C1–C3. Create a **new** wallet used for nothing else, fund it
from the official faucet, pass the private key through an environment variable or a Git-ignored `.env` (never
commit it), and set `DCAP__BlockchainUrl=https://node.shadownet.etherlink.com`, `DCAP__BlockchainId=127823` in a
**separate** Registry instance so the local chain 31337 evidence is untouched. Register 1–3 synthetic TARs and
record the explorer links. The product's laboratory confirmation policy is Anvil-only, so this run proves the
Registry on a live network; it does not claim product finality.

## Decisions for the developer (not Codex)

| ID | Decision |
|---|---|
| AUTH-01 | Authorize the one C1 workflow TAR (and any extra TAR for C3) |
| ID-01 | Team or applicant name, members and roles, contact email for the report |
| D-03 | Grant Compellio read access to the private repository |
| P38 | Name an independent human evaluator, and two human adjudicators for EXP-09/EXP-11, who did not build the product |

## What the cloud does meanwhile

On `feature/veritrace-phase-completion`, without genuine services: CR-07 verifier change (done), laboratory
encryption at rest for the vault (P18/SC-06), a general API request quota (SC-10), SOC/incident list and
lifecycle endpoints (P25/P27), and a 40-phase status reconciliation for developer review. Each comes with tests
and a fresh F05 run.

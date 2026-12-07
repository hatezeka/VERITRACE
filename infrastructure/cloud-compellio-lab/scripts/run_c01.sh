#!/usr/bin/env bash
# Run the complete CLAUDE.CORE.COMPELLIO.01 check sequence against a fresh lab instance.
#
#   VT_LAB_STATE_DIR=/path/outside/repo [VT_LAB_PROJECT=vt-cloudlab-c01] scripts/run_c01.sh
#
# Order matters: the restart check compares state produced by the earlier phases, and the
# C01-R11 outage check stops and restarts only this project's chain container before BCBCTI starts.
# Set VT_LAB_ENV_COMPARE=1 to also capture BCBCTI error wire behaviour under Development.
# Nothing here prunes, pulls or touches another Compose project. No T02/W01 interruption is run.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
L=scripts/lab.sh
: "${VT_LAB_STATE_DIR:?set VT_LAB_STATE_DIR to a directory outside the repository}"
export VT_LAB_STATE_DIR
EV="${VT_LAB_EVIDENCE_DIR:-$VT_LAB_STATE_DIR/evidence}"
step() { printf '\n=== %s ===\n' "$*" >&2; }

step preflight;                         $L preflight >/dev/null
step "standalone: chain + registry";    $L up
SIGNER=$(sed -n 's/^VT_LAB_SIGNER_ADDRESS=//p' "$VT_LAB_STATE_DIR/secret.env")
step "C01-R01/J17/JCS/R09/R04";         $L evaluate c01_registry.py main --signer "$SIGNER"
step "C01-R09 declared-length limit";   $L evaluate c01_registry.py limits >/dev/null
step "C01-R11 chain outage";            $L chain-stop
                                        $L evaluate c01_registry.py r11 >/dev/null
                                        $L chain-start >/dev/null
                                        $L evaluate c01_registry.py r11-after --signer "$SIGNER" >/dev/null
step "integrated: bcbcti";              $L integrated
step "C01-CTI-*";                       $L evaluate c01_bcbcti.py --signer "$SIGNER"
step "C01-CTI-BIND";                    $L evaluate c01_bcbcti.py bind --signer "$SIGNER" >/dev/null
step "C01-CTI-ARTIFACT";                SNAP=$(mktemp -d); $L snapshot-cti "$SNAP"
                                        python3 -I scripts/verify_artifacts.py "$SNAP/data" "$EV/C01_BCBCTI_BIND.json" "$EV/C01_CTI_ARTIFACT.json"
                                        rm -rf "$SNAP"
step "C01-NET + topology";              $L evaluate c01_isolation.py >/dev/null
                                        python3 -I scripts/topology.py "$EV/C01_TOPOLOGY.json"
step "C01-CTI-ENV Production";          $L evaluate c01_cti_envmode.py Production >/dev/null
if [[ "${VT_LAB_ENV_COMPARE:-0}" == "1" ]]; then
  step "C01-CTI-ENV Development";       VT_LAB_BCBCTI_ENVIRONMENT=Development $L integrated
                                        $L evaluate c01_cti_envmode.py Development >/dev/null
                                        $L integrated
fi
step "C01-RST same-state restart";      $L evaluate c01_restart.py before
                                        $L down; $L up; $L integrated
                                        $L evaluate c01_restart.py after >/dev/null
step "C01-PORT canonical pattern";      scripts/port_publication_probe.sh "$EV/C01_PORT_PUBLICATION.json" >/dev/null
step "leak scan";                       $L leak-scan
(cd "$EV" && find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name PREFLIGHT.json | sort | xargs sha256sum > SHA256SUMS)
step "done: evidence in $EV (lab left running; use scripts/lab.sh down)"

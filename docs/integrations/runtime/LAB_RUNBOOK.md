# Registry and BCBCTI lab runbook

## Offline and host checks

Run `powershell -NoProfile -File infrastructure/compellio/scripts/Inspect-Lab.ps1 -Lab Registry -Action Validate` and repeat with `-Lab BCBCTI`. Preflight checks the branch, context and capacity. The Status action reads project-scoped service state once the Engine and approved environment are available. Probe reads the lab RPC chain ID with a five-second timeout.

Before a deployment request, confirm host RAM and disk capacity, Engine and WSL guest readiness, read-only Docker inventory, Windows listener and exclusion checks, selected images and exact digest provenance and the approved local-only signer. Inspect the resolved effective configuration in memory or with redaction. Confirm loopback bindings, private project network, named volumes, no external resources, startup dependencies, persistence and acceptable health checks. The templates deliberately rely on bounded host probes rather than assuming tools exist in upstream image layers.

## Authorized startup and transition

Use the explicit project, file and env paths from the repository root. The future standalone command is:

```powershell
docker compose --project-name veritrace-registry-lab --env-file infrastructure/compellio/config/.env --file infrastructure/compellio/registry-lab/compose.yaml up -d --no-build --pull never --wait --wait-timeout 90
```

The future integrated command uses the same flags, project `veritrace-bcbcti-lab` and file `infrastructure/compellio/bcbcti-lab/compose.yaml`. Run either only after approval and confirmation that the locked images are already local. Inventory each project's container, image and volume labels and verify observed bindings. Use bounded HTTP probes for Swagger and TAXII discovery, and RPC probes for client version, chain ID, block number, account and local balance without exporting credentials. Check Explorer proxy routing and data read-through independently of its HTML page. Accept only observable service health; Compose wait without a container healthcheck checks process state.

Before transitioning, save sanitized timing, health, digests, listeners, volumes, and relevant startup events. Run the same standalone Compose prefix with `stop --timeout 30`. Confirm its services stopped and ports were released. Use the matching prefix to stop the integrated stack after verification. Dedicated volumes survive stop and simulated recreation when retained. Record-level persistence requires P04 evidence. Capture any native profile initialization as an upstream side effect separately from custom tests.

## OpenAPI and runtime evidence

Discover the exact Swagger JSON location from the version's UI or startup configuration. Capture only successful JSON with retrieval UTC, endpoint, status, content type, runtime/image identity, API version and SHA-256 under project evidence. Compare methods, parameters, auth, schemas and status codes against EXTERNAL_API_CONTRACTS.json, preserving both records. Capture read-only RPC results and endpoint checks, not private keys or unsanitized environment dumps. No runtime files were created in this blocked attempt.

## P03.08 Windows-native standalone lab

The approved native lab runs the exact Registry source pin with the final .NET 8 patch and a separate official Anvil. Run from the workspace root. Check the 5 GiB physical RAM and 30 GiB free SSD floors. The tool paths are pinned and all writable native state is under `.cache\veritrace-p0307`. [Native report and runtime evidence](../../reports/P03.08_ENGINEERING_REPORT.md)

```powershell
$python = '.\.venv\Scripts\python.exe'
$nativeLab = 'infrastructure\compellio\native-lab'
& $python -B "$nativeLab\lab.py" resources
```

For a newly authorized intake, run the following sequence from the same shell. Each stage must complete before the next. The lock in `native-lab` replays the approved resolved package set without placing a lock in the upstream checkout.

```powershell
& $python -B "$nativeLab\prepare.py" acquire
if ($LASTEXITCODE -ne 0) { throw 'Archive acquisition failed' }
& $python -B "$nativeLab\prepare.py" attest
if ($LASTEXITCODE -ne 0) { throw 'Foundry attestation verification failed' }
& $python -B "$nativeLab\prepare.py" extract
if ($LASTEXITCODE -ne 0) { throw 'Tool extraction failed' }
& $python -B "$nativeLab\build.py" verify-tools
if ($LASTEXITCODE -ne 0) { throw 'Executable intake verification failed' }
& $python -B "$nativeLab\build.py" source
if ($LASTEXITCODE -ne 0) { throw 'Registry source verification failed' }
& $python -B "$nativeLab\build.py" build
if ($LASTEXITCODE -ne 0) { throw 'Registry build failed' }
```

Use `start` to create a fresh disposable local chain and Registry state directory, `health` for read-only RPC and HTTP checks, and `stop` for graceful owned-process shutdown. `start` rejects occupied ports and duplicate live processes. `stop` requires each recorded process identity and a private, verified console before signaling. A later `start` creates a new genesis and retains previous run data.

```powershell
& $python -B "$nativeLab\lab.py" start
& $python -B "$nativeLab\lab.py" health
# Use only when the native lab should stop.
& $python -B "$nativeLab\lab.py" stop
```

Registry and Anvil bind to `127.0.0.1:26060` and `127.0.0.1:28545` respectively. The .NET 8 exception applies only to this isolated standalone lab. Registry-originated chain access remains a required P04 observation.


## P03.09 integrated native lab

Start this runbook from the workspace root with the authorized P03.08 Registry and Anvil already serving. The integrated manager checks the preserved genesis. It owns only BCBCTI and Explorer. It uses the approved 5 GiB physical RAM and 30 GiB SSD floors and retains separate stores under `.cache\veritrace-p0309`.

```powershell
$python = '.\.venv\Scripts\python.exe'
$nativeLab = 'infrastructure\compellio\native-lab'
& $python -B "$nativeLab\lab.py" health
& $python -B "$nativeLab\integrated_build.py" resources
```

Run each authorized preparation command in sequence after the prior exit code is 0. Explorer `prepare` creates a new patched copy. For an existing copy, rerun `lock` or `build` as appropriate. The checked-in locks reproduce this run's audited package graph.

```powershell
& $python -B "$nativeLab\integrated_build.py" sdk10
& $python -B "$nativeLab\integrated_build.py" bcbcti-source
& $python -B "$nativeLab\integrated_build.py" bcbcti-build
& $python -B "$nativeLab\integrated_build.py" node
& $python -B "$nativeLab\integrated_build.py" explorer-source
& $python -B "$nativeLab\explorer_build.py" prepare
& $python -B "$nativeLab\explorer_build.py" lock
& $python -B "$nativeLab\explorer_build.py" build
```

BCBCTI binds `127.0.0.1:18080`, Explorer binds `127.0.0.1:15100` and both target the existing Registry port `26060`. Keep Anvil and Registry active during native health and read-only checks. Capture fresh health after any controlled restart. Each BCBCTI startup uses a new disposable directory and preserves previous directories.

```powershell
& $python -B "$nativeLab\integrated.py" start-bcbcti
& $python -B "$nativeLab\integrated.py" start-explorer
& $python -B "$nativeLab\integrated.py" browser
& $python -B "$nativeLab\integrated.py" health
# Use only when the two P03.09 services should stop.
& $python -B "$nativeLab\integrated.py" stop
```

`stop-explorer` signals only the recorded Explorer process. `stop` signals Explorer and then BCBCTI. Both require the process identity and a private console. Registry-to-Anvil and BCBCTI-to-Registry write-path proof and the literal container obligations remain gated. [P03.09 engineering report](../../reports/P03.09_ENGINEERING_REPORT.md)
+## Reconstruct the compatibility-patched BCBCTI source

The P04.02.01 executable uses the compatibility diff and locked package graph from the pinned BCBCTI commit. The P03.09 original BCBCTI build command produces the original source variant. For a separately authorized clean build, prepare the pinned SDK and BCBCTI source with the preceding runbook. Use the project Python environment, previously verified with Python 3.12.16. [Patch](../../evidence/P04.02.01/BCBCTI_COMPATIBILITY_PATCH.diff) · [Build and assembly checksums](../../evidence/P04.02.01/BUILD.json) · [Source replay](../../evidence/P04.02.02/PATCH_REPLAY.json)

Run from the workspace root. The source replay copies only the verified original source files and uses an isolated new directory. It applies the retained diff, copies the dependency lock and checks all 148 expected source and lock digests. The output directory can be used as the source for a new locked build.

~~~powershell
@'
from pathlib import Path
import json
import sys
import uuid

sys.path.insert(0, str(Path("infrastructure/compellio/native-lab").resolve()))
import p0401
import p040201_build as patched
from p040202_readonly import source_replay
from prepare import lab_path

run_id = uuid.uuid4()
historical = Path("docs/evidence/P04.02.01")
build = json.loads((historical / "BUILD.json").read_bytes())
working_evidence = Path(".cache/veritrace-p040202") / ("reconstruction-" + run_id.hex)
working_evidence.mkdir(parents=True)
p0401.EVIDENCE = working_evidence
print(json.dumps(source_replay(run_id, build)))
target = lab_path(patched.SOURCE)
if target.exists():
    raise SystemExit("Existing compatibility source detected. Keep it and use a fresh workspace for publish.")
target.parent.mkdir(parents=True, exist_ok=True)
replay = lab_path(Path(".cache/veritrace-p040202") / ("patch-replay-" + run_id.hex[:8]))
replay.rename(target)
(working_evidence / "ORIGINAL_SOURCE.json").write_bytes((historical / "ORIGINAL_SOURCE.json").read_bytes())
patched.EVIDENCE = working_evidence
patched.publish()
'@ | & $python -B -
~~~

Use the compatibility build only in an isolated lab with prior authorization. Select the published BCBCTI.dll, configure the ASP.NET Core production loopback listener and point it at the approved, already running native Registry. Select a new FileSystem data directory. Run the process in a dedicated operator console so Ctrl+C controls that process. For the existing managed lab follow its recorded process ownership and approval procedure.

~~~powershell
$env:DOTNET_ROOT = (Resolve-Path '.cache/veritrace-p0309/sdk10').Path
$env:ASPNETCORE_URLS = 'http://127.0.0.1:18080'
$env:ASPNETCORE_ENVIRONMENT = 'Production'
$env:DOTNET_ENVIRONMENT = 'Production'
$env:RegistryApi__ServiceUrl = 'http://127.0.0.1:26060/'
$env:RegistryApi__Mock = 'false'
$env:BCBCTI__Storage__Provider = 'FileSystem'
$env:BCBCTI__Storage__FileSystem__BasePath = Join-Path (Get-Location).Path ('.cache/veritrace-p040201/new-state-' + [Guid]::NewGuid())
$env:BCBCTI__Storage__FileSystem__PublicBaseUrl = 'http://127.0.0.1:18080/'
$env:BCBCTI__Storage__FileSystem__ServeLoopbackArtifacts = 'true'
$env:BCBCTI__Ingestion__MaxConcurrentIngestions = '1'
$env:BCBCTI__Ingestion__ReconciliationFrequency = '00:00:05'
& "$env:DOTNET_ROOT/dotnet.exe" '.cache/veritrace-p040201/publish/BCBCTI.dll'
~~~

For read-only validation, verify GET /taxii2 and the configured collection and check the dedicated listener, Registry API and native Anvil identity. Use the separate authorized P04 protocol for any submission. The tested patch scope, functional defects and exact-image limitations remain documented. [Native status](../../reports/P04.02.02_ENGINEERING_REPORT.md)

# D02 Target Adapter Contract (prototype; not an approved interface)

This contract specifies how the D02 harness talks to a target under test. It is a **D02 PROTOTYPE** harness contract.
It approves no shared production interface. IF-28 to IF-32 remain logical contracts whose wire schemas are
unapproved.

## 1. Worker protocol (JSON lines over stdio)

The evaluator starts the worker as `python -I -c <boot> --target module:Class [--extra-path P] [--no-network]`.
The worker writes protocol messages to a duplicate of fd 1. `sys.stdout` is redirected to stderr, so stray target
prints cannot corrupt the channel; the NoisyStdout self-test confirms this.

| Direction | Message | Meaning |
|---|---|---|
| worker → evaluator | `{"type":"ready","target":id}` | Worker loaded within `startupTimeoutS`; otherwise the target is UNAVAILABLE |
| evaluator → worker | `{"type":"begin_case","meta":{"stateDir":dir,"resume":bool}}` | New target instance; `resume=true` after a restart with the same `stateDir` |
| worker → evaluator | `{"type":"ack"}` or `{"type":"error",...}` | Setup result (failure → TARGET_ERROR, case halted) |
| evaluator → worker | `{"type":"request","request":{scenario,case,step,op,payload,meta}}` | One public step. Only these six keys are allowed (guarded). |
| worker → evaluator | `{"type":"dep_call","service","op","payload"}` | Target calls an external dependency; the evaluator answers |
| evaluator → worker | `{"type":"dep_result","result":{...}}` | Answer from a labelled test double (or, later, an authorized genuine proxy) |
| worker → evaluator | `{"type":"response","response":{...}}` | Target output (must be a JSON object) |
| worker → evaluator | `{"type":"error","errorClass":"TARGET_EXCEPTION"|"RESOURCE_LIMIT","exception":name}` | Exception class only. No messages or stack traces cross the boundary. |
| evaluator → worker | `{"type":"shutdown"}` | Clean stop |

### Observation statuses produced by the adapter

| Status | Cause | Case verdict |
|---|---|---|
| OK | Response received | Scored by the scenario checker |
| TIMEOUT | No response within the per-request timeout; the worker process group is killed | CASE_TIMEOUT |
| RESOURCE_LIMIT | MemoryError, response > `maxResponseBytes`, or exit by SIGXCPU/SIGKILL/SIGSEGV | CASE_RESOURCE_LIMIT |
| TARGET_ERROR | Exception, non-zero exit, abort, closed pipe or setup failure | CASE_TARGET_ERROR |
| PROTOCOL_VIOLATION | Garbled or unknown message | CASE_TARGET_ERROR |
| UNAVAILABLE | Target could not be opened | CASE_NOT_EXECUTED / TARGET_UNAVAILABLE |
| LEAK_BLOCKED | The evaluator's own request failed the guard | CASE_EVALUATOR_ERROR |

After any non-OK observation the remaining steps of that case are recorded as NOT_EXECUTED. A fresh worker is spawned
for the next case. The self-test checks recovery for every guard.

### Restart semantics (BB-10, BB-11)

The `restart_target` environment step SIGKILLs the worker process group, spawns a new worker, and sends
`begin_case(resume=true)` with the **same evaluator-owned `stateDir`**. Test doubles live in the evaluator, so they
survive restarts. That is how duplicate external submissions are counted.

## 2. Custom drivers

**BB-16 CleanInstallDriver** handles installation:
- The target is an artifact directory with a `project.json` descriptor (`installFiles`, `requiredConfig`, `lock`,
  `lockSha256`, `declaredTreeSha256`, `requiresPython`).
- The evaluator creates `python -m venv --without-pip` in a temporary directory and copies only the declared files.
- It then drives a stdio lifecycle: `config_error | ready → health → probe → shutdown`.

**BB-18 BoundedLoadDriver** handles load and recovery:
- The target is a service process with pipelined `work` requests answered by `id`, plus `stats`, `status` and `shutdown`.
- The evaluator samples `<stateDir>/running/` (concurrency), `/proc/<pid>/status` (VmHWM) and `<stateDir>/effects.log` (exactly-once effects).

## 3. Product target slots (all TARGET_UNAVAILABLE in D02)

| Slot | Kind | Reason recorded |
|---|---|---|
| Integrated VERITRACE deployment | INTEGRATED_DEPLOYMENT | No integrated product exists (P10/P34 not reached) |
| Approved local API | LOCAL_API | No approved public/local API wire schema |
| Genuine Compellio Registry | GENUINE_REGISTRY | No authorized sandbox/credentials; contacting real services is out of scope |
| Genuine BCBCTI | GENUINE_BCBCTI | IF-31/BCBCTI wire contract unapproved; no authorized access |

`ExternalCommandAdapter` exists for a future authorized external command target. It raises `PermissionError` unless
`authorized=True` is passed explicitly. D02 never passes it.

## 4. Adapter obligations for a future product target

1. Map each scenario operation (`CONTRACT.operations` in each `scenarios/bbNN.py`) to the approved product interface.
   This needs the approved wire schema, which is pending. Unmapped required operations must return
   `{"result":"UNSUPPORTED_OPERATION"}`, which becomes CASE_UNSUPPORTED (a failure). They must never be silently skipped.
2. Route every external dependency through `dep_call` or an evaluator-controlled proxy. Genuine services need explicit
   authorization and credentials scoped to the evaluator.
3. Return only externally observable outputs. Never return internal state the black-box scenario does not define.
4. Run the product under an OS-level sandbox. The D02 worker limits are not a security boundary.

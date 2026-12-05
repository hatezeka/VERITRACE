# Registry concurrency and recovery

Guide p.1 requires sequential registration. The pin exposes read-modify-rewrite index behavior with on-chain calls between reads and writes. The visible implementation does not establish atomic file/chain writes, global locking or client idempotency. Nonce coordination across replicas sharing a wallet remains unresolved. Serialize create and update conservatively across one Registry persistence instance and signer. Independent BCBCTI writes bypass a VERITRACE-only worker. Assign a shared admission boundary or use independently scoped instances, separate persistence and separate wallets where approved. Resume shared writes only after integration validation. [Write path](https://github.com/compellio/DCAP.Web/blob/341ddd7a9b171c89b0411ce63199cb0b41623379/RestApi/Models/V1/TAR.cs#L44-L98) · [Compose concurrency setting](https://github.com/compellio/bcbcti/blob/0670c345a2ebb01cdeb5ce041bb587f8a0d63871/docs/examples/docker-compose.dcap.yaml#L8-L17)

**Proposed internal states.** queued → leased → submitted → verified or rejected. Ambiguous outcomes enter reconciliation, and unresolved items enter manual review. Commit intent and job to a durable transactional outbox; retain payload digest, operation ID, lease, expected version and receipt/TAR/chain observations. Recover leases on restart. Reconcile before replay. Admit a retry only after establishing non-execution or a safe read-only retry.

| Failure | Source boundary / duplication risk | Internal outcome and recovery | Future case |
|---|---|---|---|
| Invalid JSON or wrong media | Validation exists; exact wire error unresolved | Reject and log sanitized correlation; repair input | R09 |
| Invalid ID, unknown record/version | Controller lookup can return 404; version parser can return 400 | Stop mutation; verify exact ID and version | R09, X03 |
| Invalid profile | Enforcement unresolved | Hold and validate profile/bootstrap separately | R09 |
| Chain unavailable, insufficient funds, deployment failure | Deploy path handles exceptions; file may already exist | Reconcile chain and storage; pause signer queue | R11 |
| RPC/HTTP timeout or revert | Exact wire mapping unresolved; update response alone is insufficient | Mark indeterminate, inspect receipt and expected commitment; avoid blind replay | R11, R13 |
| Storage failure or partial persistence | Separate payload/index operations and chain effects | Hold and compare index, payload and chain; controlled recovery | R11, R12 |
| Duplicate write or overlap | Fresh receipt per request; no verified idempotency | Deduplicate intent locally, serialize and reconcile; audit ambiguous effects | R10, X01 |

Record attempt timing, logs and receipt/checkpoint evidence without private payloads. [API actions](https://github.com/compellio/DCAP.Web/blob/341ddd7a9b171c89b0411ce63199cb0b41623379/RestApi/Controllers/V1/TARController.cs#L28-L259)
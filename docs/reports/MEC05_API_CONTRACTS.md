# MEC05 API contracts (`api_version: mec05.v1`)

These routes are served by the existing Starlette product API. They use the existing conventions:

- a bearer session is required;
- the tenant is resolved by the server;
- the canonical role-capability matrix is checked before any data access;
- reads and writes run under PostgreSQL row-level security;
- a resource that does not exist and a resource the caller may not see both return the same `404`.

Every JSON response carries `api_version` and, where a document is returned, a `schema` identifier. The MEC04.02
routes are unchanged. `GET /api/v1/audit` gains optional parameters only (see the last section).

## Common rules

| Concern | Rule |
|---|---|
| Authentication | `Authorization: Bearer <token>`. Missing, expired or revoked sessions get `401`. |
| Authorization | The operation name maps to a canonical capability and its matrix verbs (`permissions.py`).
Collection operations return `403`; resource operations return `404` (no discovery). |
| Idempotency | `Idempotency-Key` (1–128 characters) is required on examination creation and custody proposals. The key is scoped to the tenant. The same key with the same request returns `200` and `replayed: true`. The same key with a different request returns `409`. |
| Optimistic concurrency | Examination transitions carry `expected_revision`. Custody proposals carry `expected_predecessor_id`. A stale value returns `409`. |
| Errors | `{"error": {"code", "message", "correlation_id", "detail"?}}`. Codes: `BAD_REQUEST` (400), `UNAUTHENTICATED` (401), `FORBIDDEN` (403), `NOT_FOUND` (404), `CONFLICT` / `CUSTODY_CONFLICT` / `STATE_NOT_READY` (409), `PROVENANCE_REJECTED` (422, `detail.reason` is the Engine G reason, `detail.witness` the cycle path), `PAYLOAD_TOO_LARGE` (413). |
| Audit | Every mutation appends to the tenant hash-chained audit. A refused mutation is committed as `DENIED` or `CONFLICT` in a separate transaction, so the denial survives the rollback. |
| Bounds | JSON bodies are at most 16 KiB. Derived artifacts are at most 16 MiB. Lists return at most 200 items. Traversal budgets are capped (depth 64, nodes 5,000, fan-out 500). |

## Digital forensics (IF-11; CAP-09-01, CAP-09-02)

| Method and path | Operation (grant) | Body or query | Result |
|---|---|---|---|
| `POST /api/v1/forensics/examinations` | `forensic.prepare` (ACT-FORENSIC `prepare`) | `{title, purpose}` + `Idempotency-Key` | `201` examination (`PROPOSED`); the creator is the first assigned examiner |
| `GET /api/v1/forensics/examinations` | `forensic.read` | — | the caller's assigned examinations; review and audit roles see all in the tenant |
| `GET /api/v1/forensics/examinations/{id}` | `forensic.read` + access boundary | — | scope with fixed digests, runs, findings, derived artifacts, timelines, lifecycle history |
| `POST …/{id}/assignments` | `forensic.prepare` + assigned | `{username}` or `{username, revoke: true}` | updated detail; the last examiner cannot be revoked |
| `POST …/{id}/evidence` | `forensic.prepare` + assigned | `{evidence_id}` | associates the exact version; the SHA-256 is fixed at association |
| `POST …/{id}/transitions` | `forensic.prepare`, or `forensic.review` for `REVIEWED` | `{to_status, expected_revision, reason?}` | M09 lifecycle; the reviewer must not be an examiner; a note of at least 10 characters is required |
| `POST …/{id}/runs` | `forensic.prepare` + assigned + `RUNNING` | `{}` or `{reproduce_run_id}` | `201` immutable run with tool observations and `REPRODUCED` / `NOT_REPRODUCED` |
| `GET …/{id}/runs/{run_id}` | `forensic.read` | — | run detail (`basis: TOOL_OBSERVATION` on every observation) |
| `POST …/{id}/findings` | `forensic.prepare` + assigned | `{statement, uncertainty, supporting_refs[], interval_ms?, supersedes?}` | `201` finding with `basis: EXAMINER_ASSERTION`, `support_status: DECLARED` and `verification: NOT_VERIFIED…` |
| `POST …/{id}/derived?parents=EVIDENCE:<id>,DERIVED:<id>&transformation=&tool_name=&tool_version=&purpose=&media_type=` | `forensic.prepare` + assigned | raw bytes | `201` derived artifact (own identity, digest and lineage) |
| `GET /api/v1/forensics/derived/{id}/content` | `forensic.read` + access boundary | — | exact bytes, `X-Content-SHA256` (verified on read) |
| `GET …/{id}/timeline` | `forensic.timeline_read` | — | computed preview (`veritrace.forensic-timeline/v1`) |
| `POST …/{id}/timeline` | `forensic.adjudicate` + assigned | — | `201` published revision with `content_sha256` |
| `GET …/{id}/export` | `forensic.read` | — | `veritrace.forensic-examination-export/v1` plus `export_sha256` (RFC 8785 JCS); no original bytes |
| `GET …/{id}/history` | `forensic.read` | — | audit entries for the examination, its runs, findings and artifacts |

Supporting references are `observation:<uuid>`, `evidence:<uuid>`, `derived:<uuid>` or `run:<uuid>`. Each must
belong to the same examination.

## Provenance (IF-12; CAP-10-01, CAP-10-02)

| Method and path | Operation | Body or query | Result |
|---|---|---|---|
| `GET /api/v1/provenance/lookup?type=EVIDENCE\|DERIVED\|CUSTODY_ACTION\|ACTIVITY\|AGENT&key=` | `provenance.read` | — | node view |
| `GET /api/v1/provenance/nodes/{id}/graph` | `provenance.read` | `direction=forward\|reverse`, `edge_types=a,b`, `max_depth`, `max_nodes`, `max_fanout` | `veritrace.provenance-projection/v1` (below) |
| `POST /api/v1/provenance/edges` | `provenance.append` | `{edge_type, source_node_id, target_node_id, evidence_node_id?, confidence_basis?, event_interval_ms?}` | `201` `{edge_id, disposition, reason, conflict_ids}`; `200` for `DUPLICATE`; `422` with the Engine G reason. `custody_successor` returns `400`: it is appended only by M11 |
| `POST /api/v1/provenance/edges/{id}/disputes` | `provenance.append` | `{reason}` | `201` conflict |
| `GET /api/v1/provenance/conflicts[?ref=edge:<id>]` | `provenance.read` | — | conflicts with their current review status |
| `POST /api/v1/provenance/conflicts/{id}/reviews` | `provenance.append` | `{decision: UNDER_REVIEW\|RESOLVED\|REOPENED, reason}` | `201`; the principal who raised the conflict cannot resolve it |
| `GET /api/v1/provenance/consistency` | `provenance.read` | — | Engine G snapshot check: `status`, `violations`, `incomplete_provenance` |

The projection contains:

- `nodes` with `type`, `key`, `version`, `digest`, `interval_ms`, `availability` (observed at projection time) and `depth`;
- `edges` with `support_status` (Engine G precedence, with persisted unresolved conflicts shown as `CONFLICTED`), `causal`, `confidence_basis` and `asserting_actor`;
- `completeness` (`COMPLETE` or `PARTIAL`), `truncated[]` (`DEPTH`, `FANOUT`, `NODE_BUDGET`, `WITHHELD`, `CROSS_SCOPE_HOP`, `HYDRATION_BOUND`), `unavailable[]`, `conflicts[]`, `open_decisions` and `projection_sha256`.

## Chain of custody (IF-13; CAP-11-01)

| Method and path | Operation | Body | Result |
|---|---|---|---|
| `POST /api/v1/evidence/{id}/custody` | `custody.request` | `{kind, reason, expected_predecessor_id?, recipient?, storage_location?, corrects_action_id?}` + `Idempotency-Key` | `201` action in `PROPOSED` |
| `GET /api/v1/evidence/{id}/custody` | `custody.read` | — | `veritrace.custody-timeline/v1`: every action (including rejected and disputed ones), the recorded chain, holders over time, head, conflicts and assurance notes |
| `GET /api/v1/custody/actions` | `custody.read` | — | open (`PROPOSED`, `AUTHORIZED`) actions |
| `GET /api/v1/custody/actions/{id}` | `custody.read` | — | action with its approval |
| `POST …/{id}/decision` | `custody.approve` | `{decision: APPROVED\|DENIED, reason, valid_until?}` | `AUTHORIZED` or `REJECTED`; `403` for the requester or recipient |
| `POST …/{id}/record` | `custody.request` + named executor | — | `RECORDED`, or `409` with the action left `DISPUTED` (stale predecessor, closed chain, integrity failure) or held (expired approval) |
| `POST …/{id}/decline` | `custody.request` + named recipient | `{reason}` | `AUTHORIZED` → `DISPUTED` |
| `POST …/{id}/challenge` | `custody.approve`, not a party to the action | `{reason, supporting_refs?}` | `RECORDED` → `DISPUTED`; the recorded facts and the head remain |

Kinds:

- `ESTABLISH`: no predecessor;
- `TRANSFER`, `EXAMINATION_HANDOVER`, `RETURN`: a recipient is required, and the recipient records the action;
- `STORAGE_ASSIGNMENT`: `storage_location` is required;
- `CLOSE`: no further action is accepted afterwards;
- `CORRECTION`: references a `DISPUTED` action.

## Audit projection (IF-30; CAP-23-01)

`GET /api/v1/audit` accepts optional `action_prefix` (1–64 characters), `outcome`, `resource_id`, `before_seq` and
`limit` (1–200). With any of them, the response adds `next_before_seq`. Without them, the response is byte-for-byte
the MEC04.02 contract.

## Independent verifier

`python -m veritrace_verify custody-check --timeline FILE [--evidence FILE] [--format json] [--out FILE]` checks an
exported custody timeline:

- exit `1` FAILED;
- exit `2` INCONCLUSIVE, the best possible result.

The check never reports VERIFIED: custody records are unsigned application assertions.

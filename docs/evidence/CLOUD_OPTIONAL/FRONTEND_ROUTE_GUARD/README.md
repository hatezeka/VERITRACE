# CLOUD_OPTIONAL / FRONTEND_ROUTE_GUARD: new backend routes bound in the frontend route table

**Found by the VS Code regression on the local merge `39ca3b9`.** Vitest reported 661 of 663 passing. Both
failures are in `inventory.test.ts`, under "route table matches the core API":

- `expected 23 to be 22`;
- `POST /api/v1/registry/profiles/{name}` is not bound.

The cause is in the Cloud work. `ce8298d` added the TAR Profile route to `api.py`, and `40b282a` added five BCBCTI
submission routes to `api_bcbcti.py`, but neither commit added them to the frontend route table. The Cloud
regression ran no frontend gate. The first failing `expect` hid the BCBCTI part.

## Fix (`endpoints.ts`)

- The table now binds all six routes, each with the operation its backend handler checks:
  - `registry.request` for the TAR Profile route;
  - `bcbcti.share.request`, `bcbcti.read`, `bcbcti.share.approve`, `bcbcti.share.execute` and
    `bcbcti.status.execute` for the BCBCTI routes.
- The TAR Profile route sits in the `api.py` block, so `isMec05Route`'s index range stays correct.
- `ROUTE_SOURCES` changes from `api.py` 22 → 23 and from `api_bcbcti.py` 3 → 8.

## Fix (`inventory.test.ts`)

The permission-source list gains `bcbcti_submission.py`, because the new handlers' permission checks live there.
No check was removed or relaxed. The test still requires that every backend route is bound and that every
operation appears in a backend permission check. The routes stay API-only: no console section calls them.

## Evidence

Vitest cannot run in the Cloud workspace: `node_modules` is absent and network installs are off.
`route_guard_check.mjs` replicates the test's route checks against the real files, using the same regexes,
filters, counts, membership and operation-source checks.

| Run | Result |
|---|---|
| `before.txt` (`f5c937a`) | Exit 1. It reproduces both VS Code failures, plus the five unbound BCBCTI routes the first failure hid. |
| `after.txt` | Exit 0: 78 routes on both sides, no failures. |

The TypeScript transpile of both edited files gives 0 syntax diagnostics. Nothing in the frontend maps
`RouteKey` exhaustively.

The authoritative check is Vitest on VS Code's machine.

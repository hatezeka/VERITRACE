# F01 publication record

| Item | Value |
|---|---|
| Authorization | The developer authorized conditional, non-force publication of the qualified F01 package to its own dedicated branch after the publication checks (F01 directive, 8 December 2026). |
| Branch | `feature/veritrace-f01-mathematical-engine`. It is new: `git ls-remote` returned no head before the push. |
| Parent | `abc5b7a4b4e5594502e04742524b4d075ae79ffb` (`research/veritrace-mathematics`, unchanged) |
| Code commit | `beb67c0fba42d1381fa6d4e60a8e7ef99a14a423` |
| Records commit | The direct child of the code commit on this branch. It contains only `docs/cloud/package-f/f01/`. |
| Push mode | A non-force push of a new branch. No other ref was updated. |

## Checks performed before the push

| Check | Result |
|---|---|
| Scope | The changes are limited to `prototypes/mathematical-engines/` (B, E and F in `src/veritrace_math`, K in `c03`, and the new `f01/`) and `docs/cloud/package-f/f01/`. No shared product migration, product file, canonical document, progress or blocker file, or other agent's branch was modified. |
| Clean qualification | All runs were made from a clean detached checkout of `beb67c0` (`worktree_clean: true` in `F01_TEST_RESULTS.json`). The baseline was run from a pristine checkout of `abc5b7a`. |
| Results | F01 163/163. Mutation 25/25 killed. Historical suites as reported, with every failure explained (F01-HT-01, F01-HT-02). |
| Secret scan | The full diff against `abc5b7a` and all records were scanned for private keys, passwords, tokens, API keys and cloud keys. Only Python type annotations (`token: str`) matched. All keys in the tests are synthetic seeds or public RFC and Wycheproof vectors. |
| JSON | All six JSON records parse. |
| External writes | None. No Registry, chain, BCBCTI, cloud or network write was made. The only network operations were Git fetch and push to the F01 branch. |
| Checksums | `SHA256SUMS` covers every other file in this directory. |

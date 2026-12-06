# B02 publication record

| | |
|---|---|
| Authorization | Developer directive CLAUDE.B02.PUBLICATION_AND_CORRECTION |
| Repository | `hatezeka/VERITRACE` (private) |
| Baseline | `28968c9e35f5a7b7231825e94e3bf8bea0950558` |
| Publication branch | `research/veritrace-nlp`, the preferred branch. The fallback `claude/sleepy-johnson-g1b5mg` was not used and still points at the baseline |
| Original research commit | `f69b1ee8d139c56c257dabc931f84555b69e5ffd`, "feat(research): implement B02 cybersecurity NLP reference pipeline" |
| Push mode | Non-force, new remote branch. After the push, remote `refs/heads/research/veritrace-nlp` = local HEAD = `f69b1ee8…` |
| Corrective commit | The commit that adds this file, "perf(research): optimize B02 NLP pipeline without changing extraction semantics", whose parent is `f69b1ee`. A commit cannot record its own SHA; the SHA is reported with the final results and on the remote branch |

## 1. Acceptance-inventory reconciliation (factual correction)
The criterion table in `CLAUDE.B02_ENGINEERING_REPORT.md` §9 has one status per criterion. Counted directly from that table:

| Status | Count | Criteria |
|---|---|---|
| PASS | **25** | B02-01, 02, 03, 05, 06, 07, 08, 09, 10, 11, 12, 14, 15, 16, 17, 19, 20, 21, 22, 23, 25, 27, 28, 29, 30 |
| PARTIAL | **5** | B02-04, 13, 18, 24, 26 |
| FAIL / BLOCKED / NOT_VERIFIED | 0 | — |

**Discrepancy.** The final chat summary of the original B02 run gave "PASS (24)" and "PARTIAL (6)". Its own identifier lists enumerated 25 and 5. The PARTIAL heading said 6, but the list under it had only five entries: B02-04, 13, 18, 24, 26.
- The miscount appeared only in that chat message. No repository file contains it: a search of `docs/cloud/package-b/b02/` for "24 PASS", "6 PARTIAL", "PASS (24" and "PARTIAL (6" found nothing.
- `B02_RESULTS.json` holds experiment results only and carries no acceptance statuses.
- No criterion was promoted or downgraded. The engineering report is preserved unchanged as historical evidence; this section is the correction.

The full criterion-by-criterion inventory, with the evidence for each, is in `CLAUDE.B02_ENGINEERING_REPORT.md` §9 (unchanged). The performance correction changes no criterion status. B02-25 was already PASS, and its evidence is extended by `B02_PERFORMANCE_CORRECTION_RESULTS.json`.

## 2. Pre-publication review of the original snapshot
| Gate | Result |
|---|---|
| Baseline and branch identity | HEAD = `28968c9…`, branch `research/veritrace-nlp`, no commits since baseline before publication |
| Candidate inventory | 48 original B02 files plus 1 added notice file = 49 files, all under `prototypes/artificial-intelligence/b02-nlp/` (41) or `docs/cloud/package-b/b02/` (8). No other path changed (`git diff --cached --name-only`). The empty directories `fixtures/` and `scripts/` are not trackable and were not published |
| Excluded artifacts | `data/` (raw CyNER, ATT&CK and PSL; derived gazetteer), `artifacts/` (perceptron weights), `runs/` (generated outputs, coverage, ledgers), `.hypothesis/`, `__pycache__/`, virtual environments. All are git-ignored, and none was staged |
| Secret scan | Regex scan for API keys, tokens, passwords, private keys and cloud or GitHub tokens: no findings |
| Privacy scan | Email-address scan: only `Bob.Smith@Example.COM`, an RFC 2606 reserved test value. No personal data, user identifiers or local machine paths |
| Third-party text | Every string literal over 70 characters in source and tests was reviewed. All are code, regex, documentation or synthetic fixtures with fictional names and documentation-reserved addresses. No CyNER sentence or ATT&CK description text is embedded. `B02_RESULTS.json` contains aggregate metrics, digests and counts only, and no unit-level corpus text |
| Licence notices | Added `prototypes/artificial-intelligence/b02-nlp/THIRD_PARTY_NOTICES.md`: PSL ICANN TLD list (MPL-2.0) in `resources/icann_tlds.json`; MITRE ATT&CK notice for identifiers and names referenced in code; CyNER status. The TLD file also records its own source URL, SHA-256 and licence |
| Dependency lock | `requirements-dev.lock`: 39 pinned packages, each with `--hash=sha256`. The runtime has no third-party dependencies |
| Test gate (clean candidate) | `git archive f69b1ee` was exported to a clean directory. With the local untracked data linked in: **134 passed** on Python 3.12.3 (fresh hash-locked venv) and **134 passed** on 3.13.18. Without data: 132 passed and 2 skipped. The two data-dependent corpus tests skip by design when the untracked datasets are absent |
| Protected branches after push | `main` and `feature/veritrace-v0-foundation` = `28968c9…`; `research/veritrace-mathematics` = `abc5b7a4…` (Package C); `research/veritrace-ml` = `80025044…` (B01). All unchanged |

## 3. Rights status (not cleared)
- **SD-B02-01 remains open.** The MIT licence of the CyNER repository does not establish redistribution rights for the underlying third-party sentence text. No CyNER text, labels, unit-level derived data, or weights trained on CyNER were published. The perceptron artifact (`d74e014d…`) stays local.
- The ATT&CK-derived gazetteer stays local. The MITRE licence would permit redistribution with notice, but the original B02 decision to keep it untracked is preserved. It can be rebuilt from the pinned bundle.
- No dataset rights are claimed as cleared by this publication.

## 4. Locally preserved, unpublished artifacts
| Artifact | Location (workspace) | Restriction |
|---|---|---|
| CyNER raw files | `b02-nlp/data/raw/cyner/` | SD-B02-01; text rights unresolved |
| ATT&CK 20.1 bundle and licence | `b02-nlp/data/raw/attack/` | Raw dataset; not tracked by policy |
| PSL wheel | `b02-nlp/data/raw/psl/` | Raw download; only the derived TLD list is tracked |
| ATT&CK gazetteer | `b02-nlp/data/derived/attack_gazetteer.json` | Derived dataset; rebuildable |
| Perceptron weights | `b02-nlp/artifacts/perceptron_ner.json` | Trained on CyNER; rights unresolved |
| Run outputs, ledgers, coverage, correction evidence | `b02-nlp/runs/` | Generated outputs; summarised in published JSON documents |

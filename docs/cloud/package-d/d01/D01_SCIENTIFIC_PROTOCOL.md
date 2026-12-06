# D01 scientific protocol: harness for EXP-01 to EXP-12

| Field | Value |
|---|---|
| Directive | CLAUDE.D01 (Package D, P36 preparation) |
| Baseline commit | `28968c9e35f5a7b7231825e94e3bf8bea0950558` |
| Canonical catalog | `docs/research/SCIENTIFIC_EXPERIMENT_CATALOG.json`, SHA-256 `d7a2d081978a67c398ffde8480af3a96196c906e7c1d7763b5c7e106bba28d37` |
| Requirements register | `docs/requirements/OFFICIAL_REQUIREMENTS_REGISTER.json`, SHA-256 `dc670b8483b81a39901012fdb8eb8e494ca083f87abd49e165d256f38a84c795` |
| Implementation | `prototypes/validation/scientific/` |
| Status | The harness is implemented and validated. No formal experiment has been executed. |

## 1. Purpose and limits

D01 builds the **measurement instrument** for the twelve canonical experiments. It shows that the instrument produces correct verdicts on cases with known answers, and that it detects implementations that are wrong on purpose.

D01 does **not** measure VERITRACE. No integrated VERITRACE application, approved backend, genuine Compellio Registry, BCBCTI service, qualified dataset or independent evaluator was available. As a result:

- every `formalStatus` is `BLOCKED` or `NOT_EXECUTED`;
- no P36 or release gate is declared complete;
- no acceptance threshold has been invented. The canonical `pass` text is quoted verbatim, and no numeric value is substituted for it.

## 2. Evidence levels

| Level | Produced here | Meaning |
|---|---|---|
| `SYNTHETIC_HARNESS_VALIDATION` | yes | Generated fixtures; the harness's reference SUT and deliberate faults are scored against sealed expectations. |
| `NEWLY_EXECUTED_REFERENCE_ENGINE_CHECK` | yes | A published Package C engine, extracted read-only at commit `abc5b7a4…`, was run against the D01 oracles. |
| `HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE` | yes (re-check only) | Published B01 or B03 numbers are re-derived for consistency. Nothing is re-measured, and every such entry carries `rerunHere: false`. |
| `ACTUAL_INTEGRATED_PRODUCT_EXPERIMENT` | **no** | Requires the integrated product. Recorded as a `BLOCKED` product target. |
| `INDEPENDENT_EVALUATOR_EXECUTION` | **no** | Requires a separate evaluator (see the evaluator guide). |
| `BLOCKED_EXPERIMENT` / `UNEXECUTED_EXPERIMENT` | yes (status) | Records why formal execution did not take place. |

`reporting.validate_result` rejects any result that claims a level the harness cannot produce.

## 3. Pipeline (identical for every experiment)

1. **Validate the configuration.** The seed must be explicit. Limits must be bounded. Thresholds are accepted only with an `approvedSource`, and none exists yet. A formal request without its prerequisites is reported as `BLOCKED` with reasons.
2. **Generate fixtures** deterministically from the seed and stratify them by category.
3. **Seal the expected answers** before any system under test (SUT) runs:
   - a salted SHA-256 commitment covers the canonical answer set;
   - the answer-field guard rejects any input that carries answer-bearing field names (verdict, label, gold, expected, …);
   - the opened-holdout register rejects any of the six previously opened dataset digests.
4. **Oracle self-check.** The independent oracle must reproduce known answers (RFC vectors, generator truth, brute force) before it is used for scoring.
5. **Run each target in an isolated worker.** A target is the reference SUT, a deliberate fault, a Package C engine or a product target. Each worker runs with `RLIMIT_AS`, `RLIMIT_CPU`, a new session and a wall-clock timeout. Results stream back as JSON lines. Timeouts and crashes are recorded per case and are never dropped.
6. **Reveal and score.** The commitment is verified first. Then outputs are compared per case with the oracle, and the metrics are computed with the definitions in `D01_METRIC_DEFINITIONS.md`.
7. **Classify** (§4).
8. **Write the manifest.** It records the source commit, a dirty-tree flag, the implementation digest, configuration and dataset digests, the expected-answer digest, the seal salt, dependency versions, runtime and seed. A volatile-free `resultDigest` covers all of these.

## 4. Classification rules

**Harness `PASS` requires all of the following:**

- the oracle self-check passes;
- the reference SUT has 0 mismatches and exit code 0;
- every deliberate fault is detected;
- no extra check returns `FAIL`.

If any condition fails, the harness status is `FAIL`. **A runner that works is never enough for `PASS`.** Mutation testing confirms this: a mutant that marks every fault as detected, and a mutant that forces `PASS`, are both killed.

**Engine checks** are reported separately as `agreement` `PASS` or `FAIL`, with a mismatch sample. A disagreement is a finding about the engine or the specification. It is never silently resolved.

**Formal status:**

- `BLOCKED` when a product target is required but unavailable;
- otherwise `NOT_EXECUTED`;
- never `PASS` from this harness.

## 5. Per-experiment design

| ID | Canonical title | Oracle (independent of the SUT) | Comparator / baseline | Deliberate faults |
|---|---|---|---|---|
| EXP-01 | Original Evidence Content Integrity | hashlib SHA-256 + FIPS 180-2 known-answer vectors | independent digest computed at fixture generation (sealed) | 4: `length-only`, `prefix-only`, `newline-normalising`, `accept-all` |
| EXP-02 | Metadata Integrity | own RFC 8785 JCS + SHA-256; Registry rederivation of `getChecksum` contract | alternate serializers (Python sorted JSON, stored text) as negative controls | 4: `python-sorted-json`, `stored-text-hash`, `duplicate-last-wins`, `case-insensitive-values` |
| EXP-03 | Digital Signature Verification | `cryptography` Ed25519 (no hand-written primitives) + trust/domain/validity rules | hash-only comparator (integrity without origin) | 4: `signature-implies-trust`, `envelope-declared-domain`, `ignore-revocation`, `any-trusted-key` |
| EXP-04 | Merkle Proof Verification | RFC 9162 MTH / inclusion / consistency; independent root rebuild from all leaves | Package C engine E; historical Package A disposition differences (12/96) preserved, not equated | 5: `naive-index-bits`, `missing-root-valid`, `first-trusted-root-wins`, `ignore-resource-bound`, `consistency-skip-first-root` |
| EXP-05 | Missing Evidence Detection | batch derivation from generator ground truth (`oracles.gaps`) vs streaming reference detector | fixed grace (canonical: adaptive vs fixed grace) | 5: `missing-heartbeat-ignored`, `no-reopen-on-late-arrival`, `claims-unobservable`, `deadline-off-by-one`, `ignores-epoch-authentication` |
| EXP-06 | Registry Reliability | **labelled mock Registry** (`MOCK_REGISTRY_HARNESS_ONLY_NOT_COMPELLIO_BEHAVIOUR`) with one-at-a-time and uncertainty rules | single-shot offline state comparator | 4: `blind-retry-after-ambiguity`, `ambiguity-treated-as-failure`, `parallel-registrations`, `latest-only-history` |
| EXP-07 | Evidence Provenance and Chain of Custody | Tarjan cycles, BFS ancestry, topological-DP path counts, custody sequences; shared classification code checked against generator truth | flat ledger (canonical); not implemented by the harness | 5: `correlation-cycles-forbidden`, `ignores-tenant-scope`, `declared-equals-verified`, `ignores-missing-custody`, `truncation-reported-complete` |
| EXP-08 | SOC/SIEM Detection | exhaustive brute-force rule evaluator (`HARNESS-RULES-D01-v1`) | single-event rules (canonical) | 6: `off-by-one-threshold`, `arrival-order-dependent`, `duplicates-counted`, `cross-tenant-join`, `missing-context-as-negative`, `unavailable-source-as-negative` |
| EXP-09 | CTI Quality and Correlation | normaliser, freshness/conflict state machine, STIX checks, JCS digest; reserved addresses only | exact raw-string match (canonical) | 8: `no-refang`, `syndicated-double-count`, `expired-accepted`, `conflict-majority-vote`, `stix-first-version-wins`, `digest-hex-only`, `enrichment-unavailable-as-clean`, `exact-match-ranking` |
| EXP-10 | Machine Learning Evaluation | exact `Fraction` brute-force scoring; inverse-transform abstention reachability | robust counts and logistic regression (canonical); B01 published abstention policies v1/v2 re-checked historically | 8: `auc-ties-as-loss`, `ap-interpolated`, `ece-unweighted`, `undefined-as-zero`, `threshold-strict`, `reachability-ignores-bounds`, `v1-band-for-v2`, `cohort-pooled` |
| EXP-11 | NLP and LLM Evaluation | three separate scorers: NLP spans/relations, retrieval, RAG claim support and injection | regex and lexical/extractive (canonical); historical B03.01 ratios re-checked | 9: `span-ignores-type`, `negation-ignored`, `relations-undirected`, `recall-denominator-k`, `ndcg-no-discount`, `acl-not-checked`, `citation-implies-support`, `injection-not-scanned`, `abstention-not-credited` |
| EXP-12 | Performance and Resource Efficiency | independent per-item deadline table cross-checked with the simulator ledger | fixed size and fixed time (canonical) vs EDF | 5 + limit enforcement: `ignores-service-time`, `trusts-reported-status`, `allows-overlapping-writes`, `deadline-off-by-one`, `p95-nearest-rank` |

**Keeping ML, NLP and LLM separate (ARCH-02).**

- EXP-10 scores ML models only.
- EXP-11 has separate scorers, inputs and metrics for NLP extraction, retrieval and LLM/RAG answering.
- No model is trained, loaded or executed anywhere in D01.

## 6. Stopping and failure handling

- Per-case timeouts and worker crashes are recorded as case errors and count as mismatches.
- A worker that exceeds its limits produces `RESOURCE_LIMIT_OR_CRASH` or `TIMEOUT`. The EXP-12 `limit-enforcement` check demonstrates both.
- Missing prerequisites produce `BLOCKED` with reasons. Examples are a missing Package C commit and a missing product target. Missing prerequisites never produce `PASS`.

## 7. Preregistration status

There is no approved preregistration, no approved threshold and no qualified dataset.

The harness accepts a formal configuration only when all of the following are present:

- `approvedSource` thresholds;
- a qualified dataset digest that is not in the opened-holdout register;
- an available product target;
- an evaluator identity.

`configs/examples/EXP-05.formal-request.json` demonstrates that the harness returns `BLOCKED` with three reasons when these are absent.

The open scientific decisions are listed in `CLAUDE.D01_ENGINEERING_REPORT.md` §7.

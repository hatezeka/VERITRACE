# Innovation functional contracts

The six mechanisms preserve P05 mathematical designs and planned comparisons. Each accepts scoped, versioned evidence and emits attributable outcomes. Experimental results, comparative superiority and novelty claims require later evidence. The [capability register](PRODUCT_CAPABILITY_REGISTER.json) carries the functional scope and exact implementation owners. [P05 innovation research](../research/INNOVATION_RESEARCH.md) · [P06 comparator findings](../market/INNOVATION_DIFFERENTIATION.md)

## IN-01 Multi-dimensional Cyber Trust Intelligence Engine

| Contract element | Specified behavior |
| --- | --- |
| Problem and objective | Reviewers have evidence checks, incomplete streams, CTI assertions and model outputs with incompatible meanings. Evaluate their scoped trust state and explain the basis of each dimension. |
| P05 foundation and processing | M04S and L04 provide calibration and evidence/AI risk context. M21 computes T = (I, A, C, R, Q, U) under typed per-dimension rules. Preserve exact version, optional valid estimate/interval, time/scope, method, evidence and reason. A separate RISK assessment can use likelihood and severity under approved methodology. |
| Inputs, dependencies and output | M07/M22 local and external deterministic checks, M14 source expectations, M16 CTI quality and source attribution, M18 features/model, M19 extracted spans and M20 explanations under access controls. Exact historical Registry/BCBCTI observations are required only when that external proof applies. Return the vector and separate proof gate, conflict and risk records. |
| Business, uncertainty, failure and security | Deterministic invalid/mismatched proof cannot be compensated. Unknown, unavailable, indeterminate and conflicting are distinct. Preserve role and tenant scope and immutable input refs. Heuristic scores and LLM explanations cannot modify claims of integrity. |
| Baseline and evidence | Compare policy-only decisions against the vector in paired, labeled cases. Use EXP-03/09/10 and BB-04/14/17, explicit false accepts, conflicts surfaced and independent decision agreement, with EXP-05/11 input behavior where applicable. The sealed oracle, exact policy/version, component outcomes and blind reviewer records are required. |
| Allocation and value | CAP-21-01 and CAP-21-02 in P32; P36 and P38 validate. Hypothesis is reduced reviewer ambiguity and fewer erroneous acceptance decisions at matched evidence coverage. |

[Product trust contract](TRUST_ENGINE_PRODUCT_SPECIFICATION.md) · [P05 trust model](../research/TRUST_INTELLIGENCE_MATHEMATICAL_MODEL.md)

## IN-02 Evidence Provenance Graph

| Contract element | Specified behavior |
| --- | --- |
| Problem and objective | An authorized reviewer needs to reconstruct how particular evidence versions, custodians and findings relate even when clocks and sources disagree. |
| P05 foundation and processing | F01, F03 and O05. Maintain G=(V,E) with immutable tenant-qualified node IDs. Edge tuple binds source, type, target, event interval, receipt time, evidence reference, asserting actor and confidence basis. Prevent cycles in causal/derivation and custody relations with atomic graph validation. Bounded traversals may follow correlations with visited IDs. |
| Inputs, dependencies and output | M06/M08/M09 evidence and derivatives, M11 custody, M01 actor, M14 observation bounds and M22 or M12 verification/anchor references. Store versioned causal/attribution edges with supporting evidence, and documented conflicts and truncated paths. External verification links stay typed pending until separately observed. |
| Business, uncertainty, failure and security | Prefer causal DAG for derived inputs, allow separate observations to disagree, require consistent same-tenant scope in both endpoints and all traversal hops. Unobservable intervals/paths remain unknown. Use bounded depth/fan-out/cursor. Concurrent invalid edges fail with evidence. |
| Baseline and evidence | Compare typed graph paths with a simple event ledger using labeled CEIB cases at matched scope. EXP-07 and BB-09, with BB-12 isolation review. Record correct reconstruction, wrong or missing links, conflict flags, known absent labels and query latency under a preregistered budget. |
| Allocation and value | CAP-10-01 and CAP-10-02 in P20 with M11 P21 and related M09/22. Run independent reconstruction in P36/P38. Hypothesis is faster, more attributable incident/custody reconstruction. |

[Provenance model](../research/EVIDENCE_PROVENANCE_GRAPH_MODEL.md) · [Evidence lifecycle](EVIDENCE_LIFECYCLE_SPECIFICATION.md)

## IN-03 Missing Evidence Detection

| Contract element | Specified behavior |
| --- | --- |
| Problem and objective | Delayed, dropped, duplicate and reordered events can be confused with evidence loss. Emit a bounded observable assessment with reason and scope. |
| P05 foundation and processing | O04 and O05. Maintain authenticated epoch and contiguous high-water mark h plus sparse accepted indices above h for explicit sequence contracts. Given observed j, pending holes are expected in that sequence scope only. Apply W = min(W_max, max(W_min, Q_q(delay) + clock_margin)) estimated from scoped historical validation with censoring recorded. No universal window. Also monitor time, volume (e.g. median/MAD with protected zero case), declared cross-source matches and authenticated heartbeat envelopes. |
| Inputs, dependencies and output | M05 source/stream and epoch, M06 accepted and conflicted intake, approved monitor profile, receipt/clock intervals, allowances, liveness and supporting observations. Return pending, delayed-resolved, confirmed-observable, reopened or unknown with exact ranges, initial sighting, policy and evidence. No external vendor assumption establishes source completeness. |
| Business, uncertainty, failure and security | Missing heartbeat signals relevant health. It does not itself prove missing event bytes. Same key/digest duplicate; changed digest creates dispute. Pause on unqualified health/clock/epoch and preserve unknowns. Reopen confirmed gaps on matching late arrival and count any premature confirmation. Bound memory without masking dropped scope. |
| Baseline and evidence | EXP-05 and BB-06/07/08. Compare fixed grace and adaptive grace on independent authorized traces containing controlled omissions, out-of-order intervals, replay, outages and delays. Report interval/event precision, recall, late corrections, false confirmations and delay with censoring. |
| Allocation and value | CAP-14-02 and CAP-14-03 at P26 with collector/intake at P14/P15. Validate in P36/P38. Hypothesis is fewer premature alerts at agreed recall and confirmation delay. |

[Observable gap model](../research/MISSING_EVIDENCE_DETECTION_MODEL.md) · [SM-06](STATE_MACHINE_SPECIFICATION.md#sm-06-missing-evidence-assessment)

## IN-04 Independent Verification Toolkit

| Contract element | Specified behavior |
| --- | --- |
| Problem and objective | A recipient should reproduce evidence and historical commitment checks without trusting the producer's verdict or account. |
| P05 foundation and processing | H02, H03, H04 and F03. Recompute exact-byte SHA-256 and canonical JCS, verify scoped Ed25519 signing trust, evaluate Merkle inclusion/checkpoint and optional hash-chain continuity/custody statements, and compare exact TAR version and independent on-chain checksum against configured trust policy. |
| Inputs, dependencies and output | M07 byte algorithms, M08 authorized exact bytes/references, M10/M11 attribution and custody records, M23 versioned package, and independent Registry/RPC access with exact P04 version and checksum binding. BCBCTI verification is applied for native CTI scope under P28. Emit local and applicable external per-check result, reason, expected/observed provenance and tool/config identity. |
| Business, uncertainty, failure and security | No backend verdict authority. Independently trust keys, issuer, chain/network and checkpoint and enforce retained scope. Missing/mismatched/version/unavailable states remain distinct. Past successful check cannot be reused silently for a new checkpoint or policy. |
| Baseline and evidence | Compare self-reported application state with separately run CLI and independent reads. EXP-01/03/04/06 and BB-01/02/04/17, plus metadata/custody coverage where applicable. Supply withheld known-valid and wrong-version/invalid/missing/unavailable cases and independently attributable results. |
| Allocation and value | CAP-22-01 through CAP-22-03 P24 with P28 CTI integration. Genuine prerequisites and P36/P38 evidence apply. Hypothesis is reduced recipient verification effort and dependency on the producer account. |

[Independent verifier](INDEPENDENT_VERIFIER_SPECIFICATION.md) · [P05 verification research](../research/INDEPENDENT_VERIFICATION_RESEARCH.md)

## IN-05 Adaptive Merkle Batching

| Contract element | Specified behavior |
| --- | --- |
| Problem and objective | Commit eligible evidence efficiently without hiding hard deadlines, swallowing failure or breaking independent membership checks. |
| P05 foundation and processing | H04 and Q01S. Form deterministic ordered RFC 9162-shaped batches, freeze scope, root, leaf count and proof. For arrival a_i and relative deadline D_i, admit only when the proposed dispatch time t_B and justified service bound s_B give t_B+s_B−a_i ≤ D_i for relevant i. Serialize eligible writes across actual persistence and signer scope. Model sums measured commitment cost and weighted completion/resource cost only under validated coefficients. |
| Inputs, dependencies and output | Eligible local manifest hashes, tenant admission windows, observed and measured Registry timing, capacity and lease state from M12/M24, and M22 proofs. Return sealed batch/proofs and a safe admission intent, age and delay/miss status. Genuine Registry/chain and cross-writer BCBCTI coordination remain external dependencies. |
| Business, uncertainty, failure and security | Root and ordered members immutable after seal. Deadline infeasible or service uncertain yields explicit delayed/degraded state with durable backlog. Stop unsafe admission under resource caps. Do not assume capacity from queue averages or replay unresolved writes. |
| Baseline and evidence | EXP-04/06/12 and BB-10/11/17/18. Compare fixed size and fixed time on paired time-varying arrival/service traces. Record leaves/anchor, CPU/backlog, proof bytes, p50/p95/max commitment time, late/missed work and restart recoveries. Require independent proof rechecks and genuine receipts. |
| Allocation and value | CAP-07-04 in P17 and CAP-12-01/03/04 in P22/P23, M24 load/recovery P37. P36/P38 validate. Hypothesis is fewer payable commitments at matched verified deadline performance. |

[Batch research](../research/ADAPTIVE_MERKLE_BATCHING_MODEL.md) · [External coordination](INTERNAL_INTERFACE_SPECIFICATION.md#genuine-compellio-responsibilities-and-limitations)

## IN-06 Evidence-grounded Explainable AI

| Contract element | Specified behavior |
| --- | --- |
| Problem and objective | Analysts need evidence-linked explanations without unsafe authority, unsupported claims or source leakage. |
| P05 foundation and processing | L01–L04. Measure retrieval separately from generation. Apply tenant and version ACL before ranking and at hydration, then generate typed claims with stable evidence offsets, citation, verification state, uncertainty and abstention. Check source scope/citation and human review. |
| Inputs, dependencies and output | M19 extraction, optional M18 scoped scores, M20 versioned corpus/prompt/model, M08 permitted evidence, M21 context and protected M22 results. Proposed provider and retention policy depend on PD-06/07. Emit reviewable supported or withheld claims, uncertainty, approved fallback and evidence of scope. |
| Business, uncertainty, failure and security | Treat retrieved content as data. Default deny tool/credential use. Enforce scope at output, reject invented cites, and abstain when evidence/permissions/model are insufficient. A human approves consequential use. No privilege, evidence modification or override is offered to inference. |
| Baseline and evidence | EXP-11 with lexical/extractive and constrained retrieval comparators, held-out unknown evidence and adjudicated references. Measure recall@k, support/citation precision and completeness, abstention and bounded access violations. BB-13/15 use approved inert fixtures; BB-12 covers tenant scope. |
| Allocation and value | CAP-20-01 and CAP-20-02 at P31 with P29/P30 distinct ML/NLP, P32 interpretation and P36/P38 evaluation. Hypothesis is fewer unsupported claims and reduced review correction effort. |

[Grounded AI research](../research/LLM_RAG_RESEARCH.md) · [P05 experiments](../research/SCIENTIFIC_EXPERIMENT_CATALOG.json) · [Independent scenarios](../testing/BLACK_BOX_SCENARIO_CATALOG.json)

# Scientific experiments

The twelve identities come from the P05 brief. Phase in each section identifies the P05 design or P04 external dependency. Later implementation assignments require Q08 reconciliation. No experiment was executed. Preregister minimum effects, sample sizes, independent units and stopping rules after pilot work, keeping pilot data out of sealed holdout. Preserve P04 integration experiments as a separate record.

## EXP-01 — Original evidence content integrity

**Question and hypothesis.** Can verifier detect changed bytes? Mutations fail; originals pass. Exact invariants, with no statistical null required.

**Variables.** Independent: raw bytes and size. Dependent: verdict and throughput. Controlled: SHA-256 and fixture encoding.

**Setup and execution.** Data: CEIB. Baseline: independent digest comparison. Verify original and altered bytes against oracle. Repeats: All cases on two implementations.

**Acceptance and reporting.** mismatch detection; bytes/s. All expected results. Report failures when invariants or preregistered criteria fail, and insufficient data as inconclusive. Use paired intervals by independent group for quantitative comparator effects where applicable.

**Validity and reproduction.** tiny sample; retain byte hashes and output. Phase: P05.00. Sources [H01].

## EXP-02 — Metadata integrity

**Question and hypothesis.** Does JCS preserve equivalent commitments? Equivalent renders match and mutation fails. Exact invariants, with no statistical null required.

**Variables.** Independent: serialization and mutation. Dependent: bytes digest verdict. Controlled: I-JSON profile.

**Setup and execution.** Data: CEIB and RFC vectors. Baseline: alternate serializer diagnostic. Compare reordered whitespace Unicode and invalid inputs. Repeats: All cases on two implementations.

**Acceptance and reporting.** canonical agreement. No invalid accepted. Report failures when invariants or preregistered criteria fail, and insufficient data as inconclusive. Use paired intervals by independent group for quantitative comparator effects where applicable.

**Validity and reproduction.** Registry may differ; retain exact bytes and outputs. Phase: P04.00. Sources [H02].

## EXP-03 — Digital signatures

**Question and hypothesis.** Do exact bytes bind to trusted origin? Valid trusted signature passes and wrong proofs fail. Exact invariants, with no statistical null required.

**Variables.** Independent: key domain signature trust state. Dependent: verification outcome. Controlled: trust fixture and clock.

**Setup and execution.** Data: CEIB and RFC vectors. Baseline: hash-only comparator. Check valid, wrong-domain, malformed, revoked and unknown cases. Repeats: All fixture classes.

**Acceptance and reporting.** exact verdict and latency. No invalid or untrusted signature accepted. Report failures when invariants or preregistered criteria fail, and insufficient data as inconclusive. Use paired intervals by independent group for quantitative comparator effects where applicable.

**Validity and reproduction.** policy time ambiguity; retain trust bundle and vectors. Phase: P05.00. Sources [H03, H05, H06].

## EXP-04 — Merkle proofs

**Question and hypothesis.** Are root, index and size bound? Valid inclusion/consistency pass; invalid proof fails. Exact invariants, with no statistical null required.

**Variables.** Independent: tree shape and path. Dependent: verdict proof size. Controlled: tree profile.

**Setup and execution.** Data: CEIB known trees. Baseline: independent root rebuild. Check empty, odd and single trees, wrong index/size and mutated sibling. Repeats: All vector classes.

**Acceptance and reporting.** acceptance proof size. Exact oracle agreement. Report failures when invariants or preregistered criteria fail, and insufficient data as inconclusive. Use paired intervals by independent group for quantitative comparator effects where applicable.

**Validity and reproduction.** correlated builders; archive independent vectors. Phase: P05.00. Sources [H04].

## EXP-05 — Missing evidence detection

**Question and hypothesis.** Does adaptive grace reduce false confirmation at comparable recall? Paired improvement over fixed grace. Null for comparison: no improvement over the stated baseline at matched controls.

**Variables.** Independent: grace, drops and delays. Dependent: precision recall latency. Controlled: seeds, observation scope and time.

**Setup and execution.** Data: CEIB. Baseline: fixed grace. Replay resets, late arrivals and gaps; score transitions against sealed oracle. Repeats: Paired independent stream seeds.

**Acceptance and reporting.** false confirmation and latency p95. Positive paired benefit inside predeclared latency budget. Report failures when invariants or preregistered criteria fail, and insufficient data as inconclusive. Use paired intervals by independent group for quantitative comparator effects where applicable.

**Validity and reproduction.** censoring; retain traces and labels. Phase: P05.00. Sources [O04, O05].

## EXP-06 — Registry reliability

**Question and hypothesis.** Can serial writes handle uncertain outcomes? No uncontrolled duplicate verified commitment. Exact invariants, with no statistical null required.

**Variables.** Independent: approved interruption or timeout. Dependent: duplicates reconciled outcomes. Controlled: pins and chain.

**Setup and execution.** Data: CEIB intents plus genuine P04 fixtures. Baseline: single-shot offline state comparator. Exercise authorized P04 cases and inspect receipts and historical binding. Repeats: Every preregistered safe case.

**Acceptance and reporting.** duplicates and reconciliation latency. No blind replay and preserve uncertainty. Report failures when invariants or preregistered criteria fail, and insufficient data as inconclusive. Use paired intervals by independent group for quantitative comparator effects where applicable.

**Validity and reproduction.** external idempotency; retain receipts and state. Phase: P04.00. Sources [H02, H04].

## EXP-07 — Provenance and custody

**Question and hypothesis.** Can graph recover paths and show conflicts? Graph passes typed invariants and improves reconstruction. Null for comparison: no improvement over the stated baseline at matched controls.

**Variables.** Independent: edges chronology actor and omissions. Dependent: path accuracy and integrity. Controlled: tenant and input snapshot.

**Setup and execution.** Data: CEIB. Baseline: flat ledger. Test branching custody, authorized cycles and forbidden derivation cycles. Repeats: Every invariant plus independent graph families.

**Acceptance and reporting.** path recall conflict recall. All invariants and declared comparative benefit. Report failures when invariants or preregistered criteria fail, and insufficient data as inconclusive. Use paired intervals by independent group for quantitative comparator effects where applicable.

**Validity and reproduction.** synthetic graph bias; retain oracle and edge evidence. Phase: P05.00. Sources [F01, F03].

## EXP-08 — SOC/SIEM detection

**Question and hypothesis.** Does correlation improve useful detection? Greater precision at same recall. Null for comparison: no improvement over the stated baseline at matched controls.

**Variables.** Independent: rules versus correlation. Dependent: FP/source-hour recall latency. Controlled: rule version prevalence and scope.

**Setup and execution.** Data: CEIB and authorized LANL/CIC. Baseline: single-event rules. Replay same event classes and adjudicate by incident. Repeats: Paired independent incident blocks.

**Acceptance and reporting.** per-category recall alert rate p95. Preregister benefit and latency; disclose failed categories. Report failures when invariants or preregistered criteria fail, and insufficient data as inconclusive. Use paired intervals by independent group for quantitative comparator effects where applicable.

**Validity and reproduction.** labels incomplete; retain rule pins and outcomes. Phase: P05.00. Sources [O01, O02, O03, M05S].

## EXP-09 — CTI quality and correlation

**Question and hypothesis.** Does context improve indicator relevance? Ranking gains and stale duplicate rejection. Null for comparison: no improvement over the stated baseline at matched controls.

**Variables.** Independent: expiry corroboration asset fit. Dependent: precision-at-k conflict categories. Controlled: epoch and source policy.

**Setup and execution.** Data: CEIB and ATT&CK data. Baseline: exact match. Test independent, syndicated, expired and contradictory assertions. Repeats: Paired synthetic groups and sealed holdout.

**Acceptance and reporting.** precision-at-k stale reject. Policy invariants and preregistered ranking gain. Report failures when invariants or preregistered criteria fail, and insufficient data as inconclusive. Use paired intervals by independent group for quantitative comparator effects where applicable.

**Validity and reproduction.** synthetic claims; retain STIX and adjudication manifests. Phase: P04.00. Sources [T01, T02, T03].

## EXP-10 — Machine Learning evaluation

**Question and hypothesis.** Does ML improve screening and calibration? Better discrimination with bounded cost and calibration. Null for comparison: no improvement over the stated baseline at matched controls.

**Variables.** Independent: model, drift and prevalence. Dependent: PR-AUC, Brier, resources. Controlled: chronological split, seeds and feature access.

**Setup and execution.** Data: Loghub/LANL/CEIB gated intake. Baseline: robust counts and logistic. Freeze candidate before sealed holdout; report model/cohort results. Repeats: Paired independent time/group blocks.

**Acceptance and reporting.** PR-AUC Brier latency. Preregister effect and resource bounds. Report failures when invariants or preregistered criteria fail, and insufficient data as inconclusive. Use paired intervals by independent group for quantitative comparator effects where applicable.

**Validity and reproduction.** drift and leakage; retain versions hyperparameters and scores. Phase: P05.00. Sources [M01S, M02S, M04S, M05S].

## EXP-11 — NLP and LLM evaluation

**Question and hypothesis.** Can extraction and grounding improve task quality safely? Better spans and supported claims without canary leakage. Null for comparison: no improvement over the stated baseline at matched controls.

**Variables.** Independent: parser retrieval generation. Dependent: F1, support, abstention. Controlled: ACL and corpus snapshot.

**Setup and execution.** Data: CEIB annotated reports. Baseline: regex and lexical/extractive. Score NLP independently; test supported answers and benign untrusted instructions. Repeats: Independent document families and repeat stochastic runs.

**Acceptance and reporting.** F1 recall@k citations leakage. No observed access/action violations and preregistered benefit. Report failures when invariants or preregistered criteria fail, and insufficient data as inconclusive. Use paired intervals by independent group for quantitative comparator effects where applicable.

**Validity and reproduction.** annotation ambiguity; retain human labels and output hashes. Phase: P05.00. Sources [N01, N02, N03, L01, L02, L03].

## EXP-12 — Performance and resource efficiency

**Question and hypothesis.** Does adaptive batching save commitments within deadlines? Fewer anchors without violating deadlines. Null for comparison: no improvement over the stated baseline at matched controls.

**Variables.** Independent: batching arrival and replay patterns. Dependent: CPU RAM backlog delay cost. Controlled: pinned host identical traces.

**Setup and execution.** Data: CEIB and approved service observations. Baseline: fixed size and time. Replay paired traces, track saturation and recovery. Repeats: Independent paired traces, warm and cold separately.

**Acceptance and reporting.** throughput p95 maximum delay. Hard deadline safety and measured benefit. Report failures when invariants or preregistered criteria fail, and insufficient data as inconclusive. Use paired intervals by independent group for quantitative comparator effects where applicable.

**Validity and reproduction.** host specific; retain seeds timings and telemetry. Phase: P04.00. Sources [H04, Q01S].
"""Render result tables from a run directory into Markdown fragments (no hand transcription of numbers).

    python3 tools/build_tables.py runs/<run> > /tmp/tables.md

Each fragment starts with a ``<!-- TABLE:name -->`` marker; tools/fill_reports.py splices them into the reports.
"""
import collections
import json
import sys
from pathlib import Path

run = Path(sys.argv[1])
S = json.loads((run / "summary.json").read_text())
cases = [json.loads(ln) for ln in (run / "cases.jsonl").read_text().splitlines() if ln.strip()]
perf = json.loads((run / "performance.json").read_text())
rec = json.loads((run / "recovery.json").read_text())
cat = json.loads(Path(__file__).resolve().parents[3].joinpath("docs/testing/BLACK_BOX_SCENARIO_CATALOG.json").read_text())
ecat = json.loads(Path(__file__).resolve().parents[3].joinpath("docs/research/SCIENTIFIC_EXPERIMENT_CATALOG.json").read_text())
scat = json.loads(Path(__file__).resolve().parents[3].joinpath("docs/security/SECURITY_CONTROL_CATALOG.json").read_text())
title = {x["id"]: x["title"] for x in cat["scenarios"]}
etitle = {x["id"]: x for x in ecat["experiments"]}
stitle = {x["id"]: x["title"] for x in scat["controls"]}
out = []


def t(name):
    out.append(f"\n<!-- TABLE:{name} -->\n")


def cnt(sid):
    c = collections.Counter(x["status"] for x in cases if x["scenario"] == sid)
    return c


t("bb")
out.append("| ID | Scenario | Status | Cases (PASS / FAIL / BLOCKED / NOT_VERIFIED) |\n|---|---|---|---|\n")
for sid, v in S["scenarios"].items():
    c = cnt(sid)
    out.append(f"| {sid} | {title[sid]} | **{v['status']}** | {c['PASS']} / {c['FAIL']} / {c['BLOCKED']} / {c['NOT_VERIFIED']} |\n")

t("bb-fail")
out.append("| Scenario | Category | Expected | Observed |\n|---|---|---|---|\n")
for x in cases:
    if x["status"] == "FAIL" and x["scenario"].startswith("BB"):
        m = x.get("mismatches") or {}
        exp = "; ".join(f"{k}={json.dumps(v['expected'])}" for k, v in m.items()) or "-"
        obs = "; ".join(f"{k}={json.dumps(v['observed'])}" for k, v in m.items()) or x.get("reason", "")
        out.append(f"| {x['scenario']} | `{x['category']}` | {exp} | {obs} |\n")

t("bb-blocked")
out.append("| Scenario | Part | Reason |\n|---|---|---|\n")
for x in cases:
    if x["status"] in ("BLOCKED", "NOT_VERIFIED") and x["scenario"].startswith("BB"):
        out.append(f"| {x['scenario']} | `{x['category']}` | {x.get('reason', '')} |\n")

t("exp")
out.append("| ID | Experiment | Hypothesis (preserved) | Status | Cases by evidence class (PASS/FAIL/BLOCKED) |\n|---|---|---|---|---|\n")
for eid, v in S["experiments"].items():
    by = v.get("byEvidenceClass") or {}
    bys = "<br>".join(f"{k.replace('RUNTIME_OBSERVATION_', 'RUNTIME_')}: {d['PASS']}/{d['FAIL']}/{d['BLOCKED']}" for k, d in by.items()) or "-"
    hyp = etitle[eid]["procedure"]
    out.append(f"| {eid} | {etitle[eid]['title']} | {hyp} | **{v['status']}** | {bys} |\n")

t("exp-agreement")
out.append("| Experiment | Comparison | n | Acceptance agreement | Exact-verdict agreement |\n|---|---|---|---|---|\n")
for eid in ("EXP-01", "EXP-02", "EXP-03", "EXP-04"):
    grp = collections.defaultdict(list)
    for x in cases:
        if x["scenario"] == eid and x["status"] in ("PASS", "FAIL"):
            grp[(x["evidenceClass"], x["category"].split("/")[0])].append(x)
    for (ec, kind), xs in sorted(grp.items()):
        ok = sum(x["status"] == "PASS" for x in xs)
        ex = [x["observed"].get("exact_agreement") for x in xs if "exact_agreement" in (x.get("observed") or {})
              and x["observed"].get("oracle_outcome") != "acceptable"]
        acc = sum(1 for x in xs if (x.get("observed") or {}).get("oracle_outcome") == "acceptable")
        exs = f"{sum(1 for e in ex if e)}/{len(ex)}" if ex else "n/a (criterion is exact)"
        if acc:
            exs += f" (+{acc} Wycheproof 'acceptable' vectors, no definite verdict)"
        out.append(f"| {eid} | {kind} ({ec.replace('RUNTIME_OBSERVATION_', 'RUNTIME_')}) | {len(xs)} | {ok}/{len(xs)} | {exs} |\n")

t("sc")
out.append("| ID | Control | Status | Basis |\n|---|---|---|---|\n")
for sid, v in S["controls"].items():
    basis = (v.get('reason') or '').replace('|', '/')
    if sid == "SC-19":  # the stored reason is generic; show what was observed
        o = v.get("observed") or {}
        basis = (f"Package self-approval refused ({o.get('self_approval_status')}), download before approval "
                 f"{o.get('download_before_approval')}, refusal audited: {o.get('denial_audited')}; custody self-approval "
                 f"denial is audited (BB-09). Required: denied and logged.")
    out.append(f"| {sid} | {stitle[sid]} | **{v.get('status')}** | {basis} |\n")

t("perf")
out.append("| Workload | n | Errors | p50 ms | p95 ms | p99 ms | max ms | Throughput (req/s) |\n|---|---|---|---|---|---|---|---|\n")
for k, v in (perf or {}).get("workloads", {}).items():
    out.append(f"| `{k}` | {v['n']} | {v['errors']} | {v['p50_ms']} | {v['p95_ms']} | {v['p99_ms']} | {v['max_ms']} | {v['throughput_rps']} |\n")

t("perf-batch")
b = (perf or {}).get("batching", {})
out.append(f"- Evidence in the bounded intake burst: {b.get('evidence')}; sealed/published: {(perf or {}).get('sealing', {}).get('published')}\n")
out.append(f"- Evidence included in a Merkle batch: {b.get('evidence_in_batch')}; distinct batches: {b.get('distinct_batches_for_burst')}; batch sizes: {b.get('batch_sizes')}\n")
out.append(f"- Publish-to-batch-seal delay (s): {b.get('publish_to_batch_seal_s')}\n")
out.append(f"- API process memory (kB) before: {(perf or {}).get('rss_before_kb')}; after: {(perf or {}).get('rss_after_kb')}\n")

t("recovery")
r = (rec or {}).get("recovery") or {}
for k, v in (r.get("restart") or {}).items():
    out.append(f"- Restart after {k}: {v.get('seconds_to_ready')} s to readiness\n")
br = r.get("backup_restore") or {}
for k in ("backup_seconds", "backup_bytes", "pg_dump_rc", "pg_restore_rc", "restore_seconds_to_ready",
          "app_start_on_restored_state_s", "pre_backup_evidence_exact", "post_backup_evidence_absent",
          "audit_chain_verify_rc", "audit_chain_verify", "method"):
    out.append(f"- `{k}`: {br.get(k)}\n")
at = (rec or {}).get("auditTamper") or {}
out.append(f"- Audit tamper (SC-11): before rc {at.get('before_rc')}, after rc {at.get('after_rc')} - `{at.get('after')}`\n")
bn = (rec or {}).get("backupNegative") or {}
out.append(f"- Truncated backup restore (SC-16 negative): rc {bn.get('truncated_restore_rc')} - `{(bn.get('stderr_tail') or '').strip()}`\n")
bb11 = [x for x in cases if x["scenario"] == "BB-11"]
for x in bb11:
    o = x.get("observed") or {}
    if "restart_to_ready_s" in o:
        out.append(f"- BB-11 crash during dispatch: API ready {o['restart_to_ready_s']} s after restart; pending intent "
                   f"resolved {o.get('intent_resolved_after_restart_s')} s after restart (state {o.get('state')}, reason {o.get('reason')})\n")

t("seal")
sl = S["sealing"]
out.append(f"- Reference commitment: `{sl['referenceCommitment']}`\n- Expectation chain head: `{sl['expectationChainHead']}`\n"
           f"- Holdout seed commitment: `{S['holdout']['seedCommitment']}` (seed not published)\n"
           f"- Cases: {len(cases)} ({dict(collections.Counter(x['status'] for x in cases))})\n")
print("".join(out))

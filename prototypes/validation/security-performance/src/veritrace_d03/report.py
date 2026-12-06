"""Markdown report generated from a run directory's JSON outputs."""
from __future__ import annotations

import json
from pathlib import Path


def _load(out: Path, name: str):
    p = out / name
    return json.loads(p.read_text()) if p.exists() else None


def render(out: Path) -> str:
    cs = _load(out, "controls-summary.json") or {}
    perf = _load(out, "performance.json") or {}
    rec = _load(out, "recovery.json") or {}
    gates = _load(out, "release-gates.json") or {}
    deps = _load(out, "dependencies.json") or {}
    lims = _load(out, "resource-limits.json") or []
    L = ["# D03 run report", "",
         "Harness outcomes are laboratory results against controlled synthetic fixtures. They are not",
         "formal security-control, P35/P37 or release-gate results.", "",
         "## Security controls", "", "| Control | Harness | Oracle self-check | Negative controls | Cases | Faulty detected | Formal |",
         "|---|---|---|---|---|---|---|"]
    for cid, s in sorted(cs.items()):
        L.append(f"| {cid} | {s['harness']} | {s['oracle']} | {s['negatives']} | {s['cases']} | {s['detected']}/{s['faultyVariants']} | {s['formal']} |")
    L += ["", "## Bounded benchmarks (local reference computations)", "",
          "| Benchmark | Exec | Median ops/s | p50 ms | p95 ms | p99 ms | ok/fail/timeout | Peak RSS KiB |", "|---|---|---|---|---|---|---|---|"]
    for b in perf.get("benchmarks", []):
        m = b.get("measurement", {})
        t = m.get("totals", {})
        L.append(f"| {b['id']} | {b['execution']} | {m.get('medianThroughputOpsPerSecond')} | {m.get('medianP50Ms')} | "
                 f"{m.get('medianP95Ms')} | {m.get('medianP99Ms')} | {t.get('succeeded')}/{t.get('failed')}/{t.get('timedOut')} | {m.get('peakRssKiB')} |")
    L += ["", "## Resource limits", ""] + [f"- {r['probe']}: expected {r['expected']}, observed {r['observed']} ({'PASS' if r['pass'] else 'FAIL'})" for r in lims]
    if rec:
        L += ["", f"## Recovery (harness {rec.get('harnessOutcome')}, formal {rec.get('formalStatus')})", ""]
        for s in rec.get("scenarios", []):
            a = s["stateAfterRecovery"]
            L.append(f"- {s['scenario']}: first run {s['firstRun']} ({s['firstRunSignal']}), invariants {'hold' if s['invariantsHold'] else 'VIOLATED'}; "
                     f"duplicates {a['duplicateExternalEffects']}, loss {a['observedDataLossOps']}, unresolved {a['unresolvedPendingOps']}")
        for n in rec.get("negativeControls", []):
            L.append(f"- faulty `{n['variant']}`: {n['outcome']} in {n['detectingScenarios']}")
    if gates:
        L += ["", f"## Release gates (checker validation {gates['checkerValidation']['status']})", "",
              "| Gate | Actual repository assessment | Canonical formal status |", "|---|---|---|"]
        for g, v in gates["actualRepositoryAssessment"].items():
            L.append(f"| {g} | {v['status']} | {gates['formalReleaseGateStatus'][g]} |")
    if deps:
        c = deps["coverage"]
        L += ["", "## Dependencies", "", f"- Unique packages: {deps['uniquePackages']}; advisory-source checked {c['advisorySourceChecked']}, "
              f"unchecked {c['advisorySourceUnchecked']}; OSV {deps['osvStatus']}; {c['statement']}",
              f"- Advisories found: {len(deps['advisoriesFound'])}; live positive control: {deps['positiveControlLive']}"]
    return "\n".join(L) + "\n"


def write(out: Path) -> None:
    (out / "report.md").write_text(render(out))

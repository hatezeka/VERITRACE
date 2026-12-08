#!/usr/bin/env python3
"""Generate the F03 JSON engineering records from recorded evidence.

Inputs (all under docs/cloud/package-f/f03/evidence/): inventory-export.json (from
product/frontend/tools/export-inventory.mjs), test-results/*.json (Playwright JSON reports),
bundle-size.json, plus the canonical story and scenario registers in docs/product/.
Assessments that are judgements (for example a scenario status) are stated next to the evidence they
rest on. Run from the repository root:  python3 docs/cloud/package-f/f03/tools/generate_f03_records.py
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[5]
F03 = ROOT / "docs/cloud/package-f/f03"
EV = F03 / "evidence"
TR = EV / "test-results"
BASELINE = {"branch": "claude/hopeful-ramanujan-wxxgeb", "commit": "b70c1af0ba56bfada13df6faade7bfa9e3a850ef",
            "product_tree": "dfb7b9c4973a6e4ac2344c5374614d3c76848a21", "label": "MEC04.02"}
REFERENCE = {"branch": "feature/veritrace-frontend", "commit": "25e2f4cb1f4e4f5a7f584fdad79c97e4aef4a8e4",
             "tree_prototypes_frontend": "f9b23a5f6677381ee879ae29f6a327fe0208d1f0", "files": 362}
GENERATED_AT = "2026-12-08"


def load(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def pw_results(report: dict) -> list[dict]:
    out = []

    def walk(s, titles):
        for x in s.get("suites", []):
            walk(x, titles + [x.get("title", "")])
        for sp in s.get("specs", []):
            for t in sp["tests"]:
                statuses = [r["status"] for r in t["results"]]
                out.append({"title": " › ".join([*(x for x in titles if x and not x.endswith(".ts") and not x.endswith(".js")), sp["title"]]),
                            "file": sp.get("file"), "project": t.get("projectName"), "status": statuses[-1] if statuses else "skipped",
                            "attempts": len(statuses), "expected": t.get("expectedStatus")})
    for s in report["suites"]:
        walk(s, [s.get("title", "")])
    return out


def counts(rs):
    return dict(Counter(r["status"] for r in rs))


def write(name: str, data) -> None:
    (F03 / name).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


inv = load(EV / "inventory-export.json")
live = pw_results(load(TR / "live-e2e.json"))
reg = pw_results(load(TR / "regression-e2e.json"))
unit = pw_results(load(TR / "unit-tests.json"))
perf = load(TR / "live-perf.json")
bundle = load(EV / "bundle-size.json")
stories = load(ROOT / "docs/product/USER_STORY_REGISTER.json")
stories = stories if isinstance(stories, list) else next(v for v in stories.values() if isinstance(v, list))
scen = load(ROOT / "docs/product/STORY_BEHAVIORAL_SCENARIOS.json")
scen = scen if isinstance(scen, list) else next(v for v in scen.values() if isinstance(v, list))
dash_story = {s["dashboardSectionId"]: s for s in stories if s.get("dashboardSectionId")}
live_by_title = {r["title"].replace("live-console › ", "").replace("live-console accessibility and layout › ", ""): r for r in live}


def live_status(fragment: str) -> str:
    hits = [r for t, r in live_by_title.items() if fragment in t]
    if not hits:
        return "NOT_RUN"
    return "passed" if all(h["status"] == "passed" for h in hits) else ",".join(sorted({h["status"] for h in hits}))


# ------------------------------------------------------------------ dashboard inventory
sections = []
for s in inv["inventory"]:
    st = dash_story[s["id"]]
    sections.append({
        "id": s["id"], "name": s["name"], "slug": s["slug"], "integration": s["integration"],
        "fixture_reference": s["fixtureReference"], "story": st["id"], "story_title": st["title"],
        "authorized_roles_live": "derived from server-issued operations: " + (", ".join(s["visibleWith"]) or "none (not connected)"),
        "canonical_capabilities": s["capabilities"], "connected_routes": s["routes"], "actions": s["actions"],
        "remaining_backend_dependencies": s["dependencies"], "limitation": s["limitation"],
        "required_browser_tests": [{"test": t, "result": live_status(t.split("› ")[-1])} for t in s["tests"]],
    })
write("F03_DASHBOARD_INVENTORY.json", {
    "record": "F03_DASHBOARD_INVENTORY", "generated": GENERATED_AT, "baseline": BASELINE,
    "classification_rule": "LIVE only when every canonical capability the section presents has a connected operation on the qualified backend; one working endpoint never makes a section live. Labels are engineering inventory labels.",
    "counts": inv["counts"], "canonical_section_count": len(sections),
    "comparison_with_previous_published_console": {
        "previous": {"live": 6, "partial": 3, "not_connected": 7, "basis": "MEC03/MEC04 vanilla console: section has any connected MEC04 operation"},
        "f03": inv["counts"], "why_different": "F03 judges each section against its full canonical capability list. DASH-02, DASH-12, DASH-15 and DASH-16 have live operations but also canonical capabilities with no backend (retention/holds, custody audit, identity lifecycle, backup status), so they are PARTIALLY_INTEGRATED, not LIVE.",
    },
    "mec05": {"at_f03_execution": "NOT_PUBLISHED (no remote branch on 2026-12-08 00:15 UTC)", "at_publication": "PUBLISHED at ce489385145c542d5632a876d0c9be9d9988379d (feature/veritrace-mec05-forensics-provenance-custody); 30 routes, api_version mec05.v1",
              "integration": "NOT_INTEGRATED: this package targets the MEC04.02 baseline and calls no MEC05 route. Classifications of DASH-03/04 (and forensics in DASH-02) stay unchanged until the integration in F03_MEC05_INTEGRATION_REQUIREMENTS.md is implemented and qualified."},
    "sections": sections,
})

# ------------------------------------------------------------------ API integration matrix
section_use: dict[str, list[str]] = {}
for s in inv["inventory"]:
    for r in s["routes"]:
        section_use.setdefault(r, []).append(s["id"])
    for a in s["actions"]:
        section_use.setdefault(a["route"], []).append(s["id"])
ERR = {"GET": ["401→session EXPIRED", "403 FORBIDDEN→denied state", "404 NOT_VISIBLE→not-found-in-tenant", "502/503/504/network→≤2 retries then UNAVAILABLE", "contract mismatch→MALFORMED_RESPONSE"],
       "POST": ["401→session EXPIRED", "403/404→refused message", "409 CONFLICT→conflict/quarantine message", "413→payload too large", "transport failure→OUTCOME_UNKNOWN (never retried)", "contract mismatch→MALFORMED_RESPONSE"]}
DECODER = {"auth.login": "LoginResponse", "auth.logout": "204 no body", "auth.me": "Principal", "evidence.list": "EvidenceList", "evidence.submit": "IntakeReceipt (XHR upload, progress)",
           "evidence.detail": "EvidenceDetail", "evidence.content": "binary → SHA-256 checked download", "registry.request": "IntentSummary", "package.request": "PackageDetail",
           "registry.intents": "IntentList", "registry.intent": "IntentDetail", "registry.reconcile": "ReconcileAccepted", "registry.requalify": "Requalification",
           "batch.list": "BatchList", "package.list": "PackageList", "package.detail": "PackageDetail", "package.approve": "PackageDetail",
           "package.download": "binary → SHA-256 checked download", "package.verify": "VerificationRun (report.package.path dropped)", "audit.list": "AuditList",
           "identity.users": "UserList", "system.health": "SystemHealth"}
routes = []
for r in inv["routes"]:
    routes.append({"key": r["key"], "method": r["method"], "path": f"/api/v1{r['path']}", "authorization_operation": r["operation"] or "authenticated session (login: none)",
                   "response_contract": DECODER[r["key"]], "used_by_sections": sorted(set(section_use.get(r["key"], []))) or (["session"] if r["key"].startswith("auth.") else []),
                   "error_outcomes": ERR[r["method"]], "status": "INTEGRATED_LIVE_LABORATORY",
                   "verified_by": ["src/live/domain/inventory.test.ts (route exists in api.py with same method; operation string present)", "e2e/live-console.spec.ts"]})
write("F03_API_INTEGRATION_MATRIX.json", {
    "record": "F03_API_INTEGRATION_MATRIX", "generated": GENERATED_AT, "baseline": BASELINE, "api_version": "v1",
    "actual_api_integration_count": len(routes), "backend_product_routes_total": 22, "unbound_backend_routes": 0,
    "client_rules": ["bearer token in memory only; Authorization header only", "credentials: omit, referrerPolicy: no-referrer, redirect: error, cache: no-store",
                     "GET retried at most twice (network/502/503/504) with backoff; POST never retried", "every response decoded against a declared contract; undeclared fields dropped",
                     "AbortSignal on every request; aborted on logout/expiry", "401 notifies the session store once per token"],
    "health_routes_used": ["GET /health/ready (test boundary guard only; not used by the console)"],
    "mec05_routes": {"status": "NOT_USED", "published_at": "ce489385145c542d5632a876d0c9be9d9988379d", "route_count": 30, "requirements": "F03_MEC05_INTEGRATION_REQUIREMENTS.md"},
    "routes": routes,
})

# ------------------------------------------------------------------ browser test results
write("F03_BROWSER_TEST_RESULTS.json", {
    "record": "F03_BROWSER_TEST_RESULTS", "generated": GENERATED_AT, "browser": perf["browser"], "hardware": perf["hardware"],
    "toolchain": "Playwright 1.63.0 runner with host Google Chrome; session substitutes documented in F03_ENGINEERING_REPORT.md (DEV-F03-1)",
    "live_console": {"command": "cd product/frontend/tools/session && node ../../node_modules/playwright/cli.js test -c playwright.live.config.mjs",
                     "canonical_command": "npm run test:live", "backend": "isolated laboratory, MEC04.02, TEST DOUBLE upstream (guarded)",
                     "unique_tests": len(live), "executions": len(live), "counts": counts(live), "exit_code": 0,
                     "expected_skips": [{"test": r["title"], "reason": "opt-in performance run (MEASURE_PERF=1); executed separately, see F03_PERFORMANCE_RESULTS.json"} for r in live if r["status"] == "skipped"],
                     "controlled_response_tests": [r["title"] for r in live if "controlled" in r["title"]],
                     "corrective_iterations": [
                         {"run": 1, "result": "32 passed, 5 failed", "causes": ["4 test-side defects (case-sensitive string, list filter on absent field, two selectors matching nav items)", "1 product defect: keyboard navigation did not move focus to the new heading for lazy-loaded sections (fixed in LiveShell)"]},
                         {"run": 2, "result": "36 passed, 1 failed", "causes": ["server returns uniform 404 (not 403) for a resource-scoped denial; test corrected to assert denial and no state change"]},
                         {"run": 3, "result": "37 passed"}, {"run": "F03 final (2026-12-08 ~02:00)", "result": "37 passed, 1 skipped (opt-in perf)"},
                         {"run": "publication qualification (2026-12-08 ~07:45, fresh laboratory)", "result": "38 passed, 1 skipped (opt-in perf)", "change": "added 'fixture console is labelled synthetic…' test and authenticity-wording assertions"}],
                     "tests": live},
    "reference_regression_e2e": {"command": "node ../../node_modules/playwright/cli.js test -c playwright.regression.config.mjs", "executions": len(reg), "counts": counts(reg), "exit_code": 0,
                                 "see": "F03_REGRESSION_RESULTS.json"},
    "screenshots": sorted(p.name for p in (EV / "screenshots").glob("*.png")),
})

# ------------------------------------------------------------------ regression
ref_unit = [r for r in unit if r["project"] == "a01-a04-reference"]
f03_unit = [r for r in unit if r["project"] == "f03-live"]
write("F03_REGRESSION_RESULTS.json", {
    "record": "F03_REGRESSION_RESULTS", "generated": GENERATED_AT, "reference": REFERENCE,
    "historical_reported": {"vitest": "18 files, 499 passed", "playwright": "461 passed, 279 skipped, 0 failed (740 executions)", "source": "docs/cloud/package-a/a04/CLAUDE.A04_ENGINEERING_REPORT.md (feature/veritrace-frontend)"},
    "reference_source_preservation": {"files_copied": 362, "unchanged": 357, "modified": {"index.html": "now the live console entry; the prototype entry moved verbatim to fixture.html (+ CSP marker)",
        "src/styles.css": "appended one Cytoscape container rule (F03-FIND-01)", "vite.config.ts": "two entries + loopback API proxy", "playwright.config.ts": "reference suite serves fixture.html at / with the product CSP; ignores live specs",
        "package.json": "description and four scripts; dependencies unchanged (package-lock.json unchanged)", "tsconfig.json": "includes playwright.live.config.ts", "README.md": "F03 section appended"}},
    "unit": {"runner": "Vitest API on the Playwright 1.63 runner via tools/session (build-unit.mjs + shims/vitest.mjs)",
             "reference_dom_free_files": 13, "reference_dom_free_tests": len(ref_unit), "counts": counts(ref_unit),
             "not_runnable_in_session": [{"test": r["title"], "reason": "uses vi.resetModules; the session adapter refuses it instead of faking module isolation"} for r in ref_unit if r["status"] != "passed"],
             "reference_dom_files_not_run": {"files": ["src/app/app.test.tsx", "src/components/ui/components.test.tsx", "src/sections/sections.a02.test.tsx", "src/sections/sections.a03.test.tsx", "src/sections/sections.a04.test.tsx"],
                                             "static_test_count": 129, "historical_share": "499 − 327 = 172 tests incl. each.* expansions", "reason": "jsdom and @testing-library are not installable in this session; NOT_RUN, not failed"},
             "f03_live_tests": {"count": len(f03_unit), "counts": counts(f03_unit)}},
    "e2e": {"executions": len(reg), "counts": counts(reg), "exit_code": 0,
            "excluded_not_run": {"files": ["e2e/a11y.spec.ts", "e2e/a02-a11y.spec.ts", "e2e/a03-a11y.spec.ts", "e2e/a04-a11y.spec.ts"], "executions_static_count": 318, "reason": "@axe-core/playwright not installable"},
            "reconciliation": "422 run here + 318 axe executions = 740 = historical 461 passed + 279 skipped. The 151 executions that ran (non-skipped) equal the historical non-axe passing set; 271 skips are the reference's opt-in screenshot/perf specs (CAPTURE_SCREENSHOTS / MEASURE_PERF).",
            "corrective_iterations": [{"run": 1, "result": "145 passed, 6 failed, 271 skipped", "cause": "F03-FIND-01: under the PRODUCT CSP (style-src 'self') Cytoscape's injected <style> is blocked; the prototype had only been tested with 'unsafe-inline'."},
                                      {"run": "F03 final", "result": "151 passed, 0 failed, 271 skipped", "fix": "rule moved to styles.css + inert marker element; no assertion weakened"},
                                      {"run": "publication qualification", "result": "151 passed, 0 failed, 271 skipped"}]},
    "assertions_weakened": 0,
})

# ------------------------------------------------------------------ performance
write("F03_PERFORMANCE_RESULTS.json", {"record": "F03_PERFORMANCE_RESULTS", "generated": GENERATED_AT, "statement": "Laboratory measurements on one host and one browser. They are not production guarantees and no target was set.",
                                       "command": "MEASURE_PERF=1 node ../../node_modules/playwright/cli.js test -c playwright.live.config.mjs e2e/live-perf.spec.ts", "measurements": perf, "bundle": bundle,
                                       "virtualization": "Not used: every table renders one page (≤50 rows) of a server window bounded at 100–200 items."})

# ------------------------------------------------------------------ security
SEC = [
    ("XSS / unsafe HTML", "No dangerouslySetInnerHTML or innerHTML in src/live; all server and evidence text rendered as React text; status tokens validated as bounded codes.", "PASS", ["untrusted evidence metadata renders only as text", "schemas.test.ts › rejects malformed responses"]),
    ("Malicious evidence previews", "Evidence and packages are never previewed: bytes are offered only as application/octet-stream downloads after an in-browser SHA-256 check; mismatch → not offered.", "PASS", ["original download is an attachment, never rendered", "package lifecycle"]),
    ("Token exposure", "Token in memory only; Authorization header only; never in URL, storage, cookies, DOM or error text; reload signs out.", "PASS", ["session token never appears in URL, storage, cookies or the DOM", "client.test.ts", "session.test.ts"]),
    ("Cross-tenant cached data", "Cache keyed by session epoch; cleared on logout/expiry/tenant change; late responses from an earlier epoch dropped; shell remounts per epoch.", "PASS", ["tenant isolation", "session.test.ts › ScopedCache"]),
    ("Unsafe external links", "Only link leaving the console is the same-origin fixture console (target=_blank rel=noopener noreferrer). No indicator or URL from data is rendered as a link.", "PASS", ["unconnected sections show no data and state the dependency"]),
    ("Unauthorized route access", "Navigation from server-issued operations; direct navigation to an unauthorized section renders a denial and issues no request; server authorizes every call.", "PASS", ["direct navigation to an unauthorized section makes no request", "navigation follows server-issued operations"]),
    ("Unbounded rendering", "Decoders bound arrays (≤500–1000) and strings; tables render ≤50 rows; lineage ≤16 intents with explicit truncation; observations text capped at 200 KB.", "PASS", ["lists.test.ts", "lineage.test.ts", "decode.test.ts"]),
    ("Untrusted AI output", "No AI backend exists; nothing rendered. Contract requirement recorded for F02.", "NOT_APPLICABLE", []),
    ("Malformed API responses", "Rejected as MALFORMED_RESPONSE with path; no partial render, no fallback.", "PASS", ["malformed API responses are rejected", "client.test.ts"]),
    ("Content Security Policy", "Live and fixture consoles run under the product CSP (script-src 'self'; style-src 'self'); no inline script/style; zero CSP violations across the live suite.", "PASS", ["every live test asserts zero console errors/CSP violations"]),
    ("Ambiguous state-changing operations", "POST never retried; OUTCOME_UNKNOWN shown; evidence upload uses a fixed idempotency key per file so a repeat is a replay.", "PASS", ["backend unavailable: bounded GET retries and no automatic POST retry", "evidence submission"]),
    ("Genuine external write boundary", "Commitment request requires a confirmation dialog stating the genuine-write consequence; browser suite refuses to run against a genuine upstream.", "PASS", ["live-helpers.ts assertTestDoubleBoundary"]),
    ("Server filesystem path disclosure", "Verification report package.path dropped by the decoder (never reaches the DOM). Backend still returns it: BR-F03-04.", "PARTIAL", ["schemas.test.ts › drops the server filesystem path", "package lifecycle (no /var/tmp in DOM)"]),
]
write("F03_FRONTEND_SECURITY_RESULTS.json", {
    "record": "F03_FRONTEND_SECURITY_RESULTS", "generated": GENERATED_AT, "statement": "Frontend controls complement and never replace server-side authorization, RLS and validation. Independent security assessment (F04) has not reviewed this frontend.",
    "controls": [{"threat": t, "control": c, "status": s, "evidence": e} for t, c, s, e in SEC],
    "findings": [
        {"id": "F03-FIND-01", "severity": "MEDIUM (availability/integrity of the provenance view)", "status": "FIXED", "summary": "A02 Cytoscape graph injected inline <style>, blocked by the product CSP; 6 reference checks failed only under the product CSP.", "fix": "rule in styles.css + inert marker element"},
        {"id": "F03-FIND-02", "severity": "LOW", "status": "MITIGATED_IN_FRONTEND / BACKEND_REQUIREMENT", "summary": "POST /packages/{id}/verify returns report.package.path (server filesystem path).", "requirement": "BR-F03-04"},
        {"id": "F03-FIND-03", "severity": "INFO", "status": "DOCUMENTED", "summary": "Resource-scoped denials return uniform 404; the console shows the server's message for actions, so users may read 'not found' for a denied approval.", "requirement": "BR-F03-07"},
        {"id": "F03-FIND-04", "severity": "LOW", "status": "FIXED", "summary": "Keyboard navigation did not move focus to the heading of lazily loaded sections.", "fix": "LiveShell waits (bounded) for the new heading"},
    ],
    "dependency_security": {
        "status": "NOT_VERIFIED (partial manual review only)",
        "npm_audit": "NOT_RUN: package registry unreachable from the session",
        "lockfile": {"path": "product/frontend/package-lock.json", "changed_by_f03": False, "direct_runtime": {"react": "19.3.1", "react-dom": "19.3.1", "cytoscape": "3.35.0", "lucide-react": "1.88.0", "recharts": "3.11.3"}, "build": {"vite": "8.4.1", "@vitejs/plugin-react": "6.3.1", "@tailwindcss/vite": "4.3.5", "typescript": "6.0.3", "vitest": "5.1.2", "@playwright/test": "1.63.0"}},
        "manual_advisory_review": [
            {"package": "vite@8.4.1", "sources": ["https://osv.dev/GHSA-rq7h-c2jc-7f22", "https://osv.dev/GHSA-vfpm-58rq-9qcg", "https://github.com/advisories/GHSA-fx2h-pf6j-xcff", "https://osv.dev/GHSA-p9ff-h696-f583"], "result": "8.4.1 is outside every affected range found (latest ranges end at 8.3.2); dev-server-only issues; F03 binds dev/preview to 127.0.0.1."},
            {"package": "react / react-dom 19.3.1", "sources": ["https://react.dev/blog/2025/12/11/denial-of-service-and-source-code-exposure-in-react-server-components"], "result": "Advisories found concern react-server-dom-* (React Server Components), which VERITRACE does not use."},
        ],
        "not_reviewed": "All transitive packages, cytoscape, recharts, lucide-react, testing and build plugins. F04 dependency-security qualification remains required.",
    },
})

# ------------------------------------------------------------------ accessibility
write("F03_ACCESSIBILITY_RESULTS.json", {
    "record": "F03_ACCESSIBILITY_RESULTS", "generated": GENERATED_AT,
    "statement": "Automated, targeted checks only. No axe-core run (not installable) and no manual screen-reader or independent audit. Not an accessibility certification.",
    "checks": [
        {"check": "Keyboard: skip link, nav activation, heading focus after navigation", "result": live_status("keyboard: skip link")},
        {"check": "Dialog focus trap, Escape closes, focus returns to opener", "result": live_status("keyboard: skip link")},
        {"check": "Exactly one h1; all controls have accessible names; tables captioned; status labels have text; no img without alt (8 sections)", "result": live_status("semantics: one h1")},
        {"check": "Text contrast ≥ 4.5:1 (≥ 3:1 large) against effective background, computed on 5 sections", "result": live_status("contrast: rendered text")},
        {"check": "Reflow: no page-level horizontal overflow at 1440, 834, 390 and 320 CSS px; mobile navigation dialog", "result": live_status("responsive: no page-level horizontal overflow")},
        {"check": "Verification state never conveyed by colour alone (TonePill icon + text; data-assurance-class)", "result": "PASS (by construction; asserted via text in registry/verification tests)"},
        {"check": "Chart alternatives", "result": "NOT_APPLICABLE in live console (counts are tables); reference TrendChart table view preserved"},
        {"check": "Reference axe suites (318 executions)", "result": "NOT_RUN (@axe-core/playwright unavailable)"},
        {"check": "Reference DOM a11y unit tests", "result": "NOT_RUN (jsdom unavailable)"},
    ],
    "outstanding": ["axe WCAG 2.2 AA run on live and fixture consoles", "manual screen-reader pass (NVDA/VoiceOver)", "independent accessibility evaluation (P38)"],
})

# ------------------------------------------------------------------ requirement traceability + acceptance
def scen_status(dash: str, cat: str) -> tuple[str, str]:
    integ = next(s["integration"] for s in inv["inventory"] if s["id"] == dash)
    if integ == "BACKEND_UNAVAILABLE":
        return "BLOCKED", "No published backend; the section displays no data (verified: unconnected sections test)."
    live_ok = integ in ("LIVE_LABORATORY", "LIVE_GENUINE")
    if cat == "A":
        return ("PASS" if live_ok else "PARTIAL"), ("Navigate, filter, detail and permitted actions verified against the laboratory API (TEST DOUBLE)." if live_ok else "Implemented for the connected operations; canonical capabilities without a backend are labelled, not shown.")
    if cat == "G":
        direct = {"DASH-02": "malformed response", "DASH-09": "controlled 401", "DASH-10": "backend unavailable", "DASH-12": "loading state"}
        return ("PASS", f"Exercised directly: {direct[dash]}.") if dash in direct else ("PARTIAL", "Shared LiveView states (loading/empty/error/unavailable) exercised on DASH-02/09/10/12, not individually on this section.")
    if cat == "C":
        return "PASS", "Navigation derives from server-issued operations (6 roles); direct navigation without grant renders denial with no request; server re-authorizes (MEC04.02)."
    if cat == "D":
        if dash == "DASH-02":
            return "PASS", "Cross-tenant evidence identifier returns the not-visible state; no tenant-A identifier appears after tenant switch."
        if dash in ("DASH-01", "DASH-03"):
            return "PARTIAL", "Uses the same tenant-scoped evidence data verified on DASH-02; not separately exercised."
        return "NOT_VERIFIED", "Server RLS/uniform-404 verified by backend tests; not exercised in the browser for this section."
    return "NOT_VERIFIED", ""


acc_scen = []
for dash, st in sorted(dash_story.items()):
    for sid in st["preliminaryScenarioIds"]:
        sc = next(x for x in scen if x["id"] == sid)
        cat = sid.rsplit("-", 1)[-1]
        status, basis = scen_status(dash, cat)
        acc_scen.append({"scenario": sid, "story": st["id"], "section": dash, "category": cat, "title": sc["title"], "status": status, "qualification": "controlled-fixture/laboratory (TEST DOUBLE)" if status == "PASS" else None, "basis": basis})

REQS = {"OFF-01": ("PARTIAL", "Working console over the integrated laboratory product; genuine Compellio evidence is not available in this session."),
        "ARCH-02": ("PARTIAL", "Cryptography and digital-forensics integrity views are live (laboratory); SOC/SIEM, CTI and AI have no backend."),
        "ARCH-03": ("PARTIAL", "Sections for M01–M03, M08, M10 (lineage), M12, M22, M23, M24 connected; M04, M09, M11, M13–M21 not."),
        "SEC-02": ("PASS", "Test-double, genuine, legacy and inconclusive boundaries preserved in every view; fixture console separated by bundle; browser suite guarded against genuine upstream.")}
write("F03_REQUIREMENT_TRACEABILITY.json", {
    "record": "F03_REQUIREMENT_TRACEABILITY", "generated": GENERATED_AT, "phase": "P33", "interface": "IF-31 Dashboard authorized projection",
    "requirements": [{"id": k, "frontend_status": v[0], "basis": v[1], "stories": sorted(s["id"] for s in dash_story.values() if k in s["relatedRequirementIds"])} for k, v in REQS.items()],
    "stories": [{"story": s["id"], "section": d, "title": s["title"], "interface": s["interfaceIds"], "requirements": s["relatedRequirementIds"], "scenarios": s["preliminaryScenarioIds"],
                 "implementation": next(x["integration"] for x in inv["inventory"] if x["id"] == d),
                 "code": [f"product/frontend/src/live/sections/{n}.tsx" for n in {"DASH-01": ["CommandLive"], "DASH-02": ["EvidenceLive"], "DASH-03": ["ProvenanceLive"], "DASH-09": ["RegistryLive"], "DASH-10": ["VerificationLive"], "DASH-11": ["ReportsLive", "VerificationLive"], "DASH-12": ["AuditLive"], "DASH-15": ["UsersLive"], "DASH-16": ["HealthLive"]}.get(d, ["UnconnectedSection"])]}
                for d, s in sorted(dash_story.items())],
})
c = Counter(x["status"] for x in acc_scen)
F03_CRIT = [
    ("Reuse A01–A04 rather than rebuild", "PASS", "357/362 files unchanged; design system and components reused by the live console"),
    ("Typed, versioned API client with runtime validation", "PASS", "22/22 routes; 75 unit tests"),
    ("Authentication, logout, expiry, revocation", "PASS", "live tests: sign-in failure, logout revokes server-side, controlled 401"),
    ("Authorization-aware navigation; server authoritative", "PASS", "6-role navigation matrix; no request on unauthorized navigation"),
    ("Tenant cache clearing", "PASS", "tenant isolation test; ScopedCache tests"),
    ("Assurance dimensions never collapsed; simulated ≠ genuine", "PASS", "assurance.test.ts; 'simulated commitments are never shown as genuine'"),
    ("Original INVALID preserved; requalification linked separately", "PASS", "requalification browser test + API cross-check"),
    ("Evidence safe download and no rendering", "PASS", "download tests with SHA-256 check"),
    ("Fixture and live modes explicitly separated", "PASS", "separate entries; bundle reachability check: 0 fixture modules in live"),
    ("All 16 sections present with evidence-backed classification", "PASS", "F03_DASHBOARD_INVENTORY.json"),
    ("Digital forensics, provenance graph, custody connected to MEC05", "BLOCKED", "MEC05 was unpublished during implementation; published at ce489385 afterwards and not yet integrated (requirements prepared)"),
    ("SOC/SIEM, CTI, AI, Trust Intelligence live components", "BLOCKED", "no backends; reference fixture views only"),
    ("Canonical Vite build, tsc of all TSX, ESLint", "NOT_VERIFIED", "packages not installable; session substitutes run instead"),
    ("Original A01–A04 regression (runnable subset)", "PASS", "e2e 151/151 non-skipped; unit 326/327 (1 not runnable)"),
    ("Accessibility (automated targeted)", "PARTIAL", "targeted checks pass; axe and manual audit outstanding"),
    ("Dependency security", "NOT_VERIFIED", "npm audit unavailable; spot review only"),
    ("Zero genuine external writes", "PASS", "TEST DOUBLE only; guard in browser suite"),
    ("Browser checksum agreement distinguished from authenticity", "PASS", "download messages state checksum agreement is not authenticity; asserted in two live tests"),
    ("No synthetic data shown when live endpoints fail; fixture console unmistakable", "PASS", "unavailable test asserts no table and no mock banner; fixture test asserts banner, title and zero product API calls"),
    ("MEC05 frontend integration requirements prepared from published contracts", "PASS", "F03_MEC05_INTEGRATION_REQUIREMENTS.md (30 routes, ce489385)"),
]
write("F03_ACCEPTANCE_MATRIX.json", {
    "record": "F03_ACCEPTANCE_MATRIX", "generated": GENERATED_AT, "baseline": BASELINE,
    "levels": ["Reference UI", "Implemented frontend", "Integrated frontend", "Controlled-fixture qualification", "Genuine runtime qualification", "Independent evaluation", "Formal phase acceptance"],
    "level_status": {"Reference UI": "PRESENT (A01–A04, 16 sections)", "Implemented frontend": "PRESENT (live console, 16 sections)", "Integrated frontend": "PARTIAL (2 live, 7 partial, 7 backend unavailable)",
                     "Controlled-fixture qualification": "PASS for runnable suites (laboratory TEST DOUBLE + controlled responses)", "Genuine runtime qualification": "NOT_VERIFIED (no genuine upstream in session)",
                     "Independent evaluation": "NOT_VERIFIED (P38)", "Formal phase acceptance": "NOT_PASSED"},
    "p33_acceptance_status": "NOT_PASSED — P33 requires sixteen accessible, independently testable dashboard capabilities; 7 sections have no backend and no independent evaluation exists.",
    "scenario_counts": dict(c), "scenario_total": len(acc_scen),
    "scenario_fulfilment_ratio_pass_only": round(c.get("PASS", 0) / len(acc_scen), 4),
    "targets": {"acceptance_criteria_fulfilment": ">= 99% (NOT MET)", "mandatory_criteria": "100% (NOT MET)", "unresolved_critical_security_defects": "0 known in frontend; F04 review outstanding"},
    "requirements": [{"id": k, "status": v[0], "basis": v[1]} for k, v in REQS.items()],
    "interface": {"id": "IF-31", "status": "PARTIAL", "basis": "Consumed through MEC04.02 laboratory routes; no canonical IF-31 projection endpoint exists."},
    "f03_criteria": [{"criterion": a, "status": b, "evidence": e} for a, b, e in F03_CRIT],
    "f03_criteria_counts": dict(Counter(b for _, b, _ in F03_CRIT)),
    "scenarios": acc_scen,
})
print(json.dumps({"scenarios": dict(c), "f03_criteria": dict(Counter(b for _, b, _ in F03_CRIT)), "live": counts(live), "reg": counts(reg), "unit_ref": counts(ref_unit), "unit_f03": counts(f03_unit)}))

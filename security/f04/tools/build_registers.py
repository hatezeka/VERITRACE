"""F04 vulnerability register, remediation results and SC01-SC20 control matrix (curated from recorded evidence)."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "docs/security/F04"
TS = "2026-12-08T00:00:00Z"
PATCH = "security/f04/patches/F04-INT-01_product_hardening.patch"
SRC_SEARCH = "Web search results retrieved 2026-12-08 (GitHub Advisory Database/OSV pages, GitLab Advisory Database, vendor advisories); no automated scanner"

FINDINGS = [
    # ---------------------------------------------------------------- application findings (F04 original)
    {"id": "F04-APP-01", "type": "APPLICATION", "title": "Login throttle bypass under concurrency (check-then-record race)",
     "component": "product/src/veritrace/identity.py IdentityService.login/_Throttle", "version": "b70c1af",
     "advisory": None, "severity": "MEDIUM", "severity_rationale": "Pre-authentication credential-guessing control bypass; "
     "exposure limited by the loopback-only profile (config validator) and 12-character minimum passwords.",
     "code_path": "POST /api/v1/auth/login -> login() -> _Throttle.check() ... verify_password() ... _Throttle.fail()",
     "reachability": "CONFIRMED_REACHABLE", "evidence": "probes_baseline_b70c1af.json P5: 20 concurrent wrong passwords, max_failures=5 -> 20 evaluated (401), 0 refused",
     "exposure": "Any client that can reach the API port (loopback in the laboratory profile).",
     "compensating_controls": ["loopback bind", "uniform 401", "scrypt cost"],
     "remediation": "Atomic in-flight accounting (acquire/release) under the same lock", "status": "REMEDIATED_IN_CANDIDATE",
     "after": "probes_candidate.json P5: 5 evaluated, 15 refused (429)", "owner": "Master Engineering (integration)",
     "scope": "Per process: N processes allow up to N x login_max_failures per window. Measured with one uvicorn process; no distributed guarantee claimed."},
    {"id": "F04-APP-02", "type": "APPLICATION", "title": "Unbounded failed-login state (memory growth per unknown username)",
     "component": "identity.py _Throttle.failures", "version": "b70c1af", "advisory": None, "severity": "LOW",
     "code_path": "login() -> _Throttle.fail(key) for every distinct (tenant, username)",
     "reachability": "CONFIRMED_REACHABLE", "evidence": "P6: 40 distinct unknown usernames -> 40 keys retained; no eviction path existed",
     "exposure": "Pre-authentication; growth rate bounded by scrypt cost.", "compensating_controls": ["scrypt cost per attempt"],
     "remediation": "Fixed-size SHA-256 keys, window pruning, LRU cap 65,536", "status": "REMEDIATED_IN_CANDIDATE",
     "after": "test_throttle_state_is_bounded_and_expires (1,000 keys -> 100 at cap 100)",
     "residual": "With lockout_seconds configured far above the default, live keys could be evicted after 65,536 distinct keys within one window.",
     "owner": "Master Engineering"},
    {"id": "F04-APP-03", "type": "APPLICATION", "title": "Unbounded concurrent scrypt memory on unauthenticated login",
     "component": "identity.py verify_password (n=2^15, r=8: 32 MiB each, GIL released)", "version": "b70c1af", "advisory": None,
     "severity": "MEDIUM", "code_path": "POST /api/v1/auth/login -> run_in_threadpool (40 tokens) -> verify_password",
     "reachability": "CONFIRMED_REACHABLE", "evidence": "scrypt_memory_matrix.txt: baseline +993 MiB at 32 concurrent verifications",
     "exposure": "Pre-authentication denial of service.", "compensating_controls": ["loopback bind"],
     "remediation": "Application bound of 4 concurrent verifications (429 after 10 s) + deployment MALLOC_ARENA_MAX=2",
     "status": "REMEDIATED_IN_CANDIDATE_PARTIAL_DEPLOYMENT_SETTING_REQUIRED",
     "after": "factorial (scrypt_memory_factorial.txt): MALLOC_ARENA_MAX=2 alone 993/1825 MiB (no effect); code bound alone 545/513 MiB; "
              "both 129/161 MiB at 32/64 concurrent. Original observations preserved: baseline 993 MiB at 32 (default arenas); "
              "candidate 161 MiB at 32 and 64 with two arenas (scrypt_memory_matrix.txt). Run-to-run variation about +/-40 MiB.",
     "scope": "Bounds are per process (module semaphore and per-instance throttle); no distributed guarantee.",
     "owner": "Master Engineering (code) / M24 operations (environment)"},
    {"id": "F04-APP-04", "type": "APPLICATION", "title": "Duplicate JSON member names accepted (last wins)",
     "component": "api.py json_body (json.loads)", "version": "b70c1af", "advisory": None, "severity": "LOW",
     "code_path": "json_body() for /auth/login and /registry/intents/{id}/requalifications",
     "reachability": "CONFIRMED_REACHABLE", "evidence": "P2: {\"tenant\":\"t-bravo\",\"tenant\":\"t-alpha\",...} authenticated to t-alpha (200)",
     "exposure": "Parser-differential risk with any inspecting proxy or WAF.", "compensating_controls": [],
     "remediation": "strictjson.loads_object (duplicates, non-finite, oversize integers, BOM, invalid UTF-8, lone surrogates, depth 32)",
     "status": "REMEDIATED_IN_CANDIDATE", "after": "candidate P2: 400 DUPLICATE_KEY", "owner": "Master Engineering"},
    {"id": "F04-APP-05", "type": "APPLICATION", "title": "JSON endpoints accept any media type (text/plain)",
     "component": "api.py json_body", "version": "b70c1af", "advisory": None, "severity": "LOW",
     "code_path": "json_body() ignores Content-Type", "reachability": "CONFIRMED_REACHABLE",
     "evidence": "P3: text/plain login accepted (200)", "exposure": "CORS-simple cross-origin POSTs reach JSON handlers; bearer "
     "tokens (no cookies) limit impact.", "compensating_controls": ["bearer-only auth", "Host allow-list"],
     "remediation": "415 unless application/json (charset utf-8 only)", "status": "REMEDIATED_IN_CANDIDATE",
     "after": "candidate P3: 415 UNSUPPORTED_MEDIA_TYPE; UI walkthrough 20/20", "owner": "Master Engineering"},
    {"id": "F04-VLT-01", "type": "APPLICATION", "title": "Vault reads follow symbolic links and block on a planted FIFO",
     "component": "storage.py read_verified/_hash_file (Path.read_bytes / open)", "version": "b70c1af", "advisory": None,
     "severity": "LOW", "code_path": "GET /evidence/{id}/content -> ObjectStore.read_verified; worker seal -> verify",
     "reachability": "REACHABLE_ONLY_WITH_LOCAL_WRITE_TO_VAULT", "evidence": "fifo_read_probe.txt: baseline blocked until killed (exit 124); "
     "symlink read: test_vault_read_refuses_a_planted_symlink fails on baseline",
     "exposure": "Requires write access to the 0700 vault directory (service account).", "compensating_controls": ["0700 vault", "SHA-256 read-back"],
     "remediation": "O_NOFOLLOW|O_NONBLOCK open, S_ISREG check, then blocking", "status": "REMEDIATED_IN_CANDIDATE",
     "after": "candidate refuses at once (StorageIntegrityError)", "owner": "Master Engineering"},
    {"id": "F04-VLT-02", "type": "HARDENING", "title": "Staging file created with default mode before chmod 0600",
     "component": "storage.py StagingWriter", "version": "b70c1af", "advisory": None, "severity": "INFORMATIONAL",
     "reachability": "NOT_EXPLOITABLE_OBSERVED", "evidence": "baseline also passes test_staging_file_is_created_0600_and_never_through_a_symlink "
     "(0700 directory and O_EXCL semantics already protected it)", "remediation": "os.open(O_EXCL|O_NOFOLLOW, 0o600)",
     "status": "HARDENED_IN_CANDIDATE", "owner": "Master Engineering"},
    {"id": "F04-GW-01", "type": "APPLICATION", "title": "Registry envelope JSON parsed last-wins (duplicate keys)",
     "component": "registry/gateway.py json.loads at lines 225, 326, 422, 521, 600", "version": "b70c1af", "advisory": None,
     "severity": "LOW", "code_path": "Registry write/read responses -> json.loads(ex.body)",
     "reachability": "NOT_VERIFIED", "evidence": "Static inspection only. The exact-byte raw routes (text/plain, MEC04.02) are compared as bytes and unaffected.",
     "remediation": "Use strictjson for upstream envelopes (recommended; not changed: gateway is under concurrent MEC05 work)",
     "status": "OPEN_RECOMMENDATION", "owner": "Master Engineering (MEC05)"},
    # ---------------------------------------------------------------- dependency / component findings
    {"id": "F04-DEP-01", "type": "DEPENDENCY", "title": "PostgreSQL 16.15: 52 CVEs fixed in 16.16 incl. RLS bypass via INSERT ... ON CONFLICT",
     "component": "PostgreSQL server (laboratory cluster binaries 16.15-0ubuntu0.24.04.1)", "version": "16.15",
     "advisory": {"ids": ["CVE-2026-120154 (confirmed relevant)", "CVE-2026-116311 (not applicable: no RESTRICTIVE policy)",
                          "other CVEs of the 2026-11-12 release set (not individually assessed against VERITRACE)"],
                  "minimum_fixed_version_pg16": "16.16 (fix published 2026-11-12)",
                  "official_sources": ["https://www.postgresql.org/support/security/CVE-2026-120154/",
                                       "https://www.postgresql.org/docs/release/16.16/",
                                       "https://www.postgresql.org/about/news/postgresql-187-1712-1616-1520-1425-and-19-rc-2-released-3442/",
                                       "https://www.postgresql.org/support/security/CVE-2026-116311/"]},
     "distinctions": {
         "confirmed_vulnerable_version": "YES: laboratory cluster 16.15 (< 16.16)",
         "confirmed_reachable_via_application_database_role": "YES on 16.15 with raw SQL as veritrace_app (primary-key ON CONFLICT path; tenant-key path closed)",
         "confirmed_reachable_via_public_product_api": "NO: no route accepts SQL or ON CONFLICT predicates; all product SQL fixed and parameterized",
         "cvss": "CVE-2026-120154: 4.3 (CVSS v3.1, PostgreSQL project)",
         "project_operational_risk": "HIGH as a defence-in-depth gap: FORCE RLS is the database tenant boundary relied on if the application tier is compromised",
         "remediated_by_f04_application_corrections": "NO"},
     "upgrade_handoff": "docs/security/F04/F04_CODEX_LOCAL_POSTGRESQL_UPGRADE_HANDOFF.md (no upgrade authorized in F04.PUBLICATION)",
     "severity": "HIGH", "severity_rationale": "Project-specific operational risk (defence-in-depth gap in the tenant boundary); the CVSS of CVE-2026-120154 itself is 4.3.",
     "code_path": "Runtime role holds INSERT+UPDATE+SELECT on work, ext_bind, session and others (ON CONFLICT DO UPDATE used in worker.py, evidence.py, gateway.py)",
     "reachability": "CONFIRMED_WITH_RAW_SQL_ONLY",
     "evidence": "test_record_cve_2026_120154_exposure on 16.15: primary-key conflict with an alpha-stamped row evaluated a predicate on a "
                 "hidden bravo row (22012 vs 42501). Tenant-key conflict path closed. CVE-2026-116311 not applicable (no RESTRICTIVE policy, "
                 "no policy names veritrace_app). plperl/pltcl/dblink not installed; runtime role has no CREATE/TEMP.",
     "exposure": "Requires SQL execution as veritrace_app (credential theft or SQL injection). No product route accepts user SQL or "
                 "ON CONFLICT predicates; all product SQL is parameterized.",
     "compensating_controls": ["parameterized fixed SQL", "runtime credentials outside the repository", "no TEMP/CREATE", "plpgsql only"],
     "remediation": "Upgrade PostgreSQL to >= 16.16 in every environment", "status": "BLOCKED_IN_WORKSPACE",
     "blocker": "Package network unavailable (no apt/pip); environment owners must upgrade", "owner": "Developer / M24 operations / Codex Local"},
    {"id": "F04-DEP-02", "type": "DEPENDENCY", "title": "OpenSSL 4.0.2 statically linked in cryptography 50.0.1 wheel",
     "component": "cryptography 50.0.1 (bundled OpenSSL 4.0.2, 25 Aug 2026)", "version": "50.0.1",
     "advisory": {"ids": ["CVE-2026-84783 (Use-After-Free in X.509 extension cache under concurrent use; 4.0 -> 4.0.3)",
                          "10 Nov / 17 Nov / 24 Nov 2026 OpenSSL Low-severity set (4.0 -> 4.0.4)"],
                  "sources": ["openssl-announce 29 Sep 2026", "openssl-library.org vulnerabilities-3.5 / 10, 17, 24 Nov 2026 advisories"]},
     "severity": "MEDIUM", "code_path": "Product uses only Ed25519 sign/verify and raw public-key serialization",
     "reachability": "NOT_REACHABLE_FROM_PRODUCT_CODE", "evidence": "grep: no x509/pkcs7/pkcs12/ssl/TLS/QUIC/AES-GCM-SIV use in product src, lab or scripts",
     "compensating_controls": ["no X.509 or TLS through cryptography"], "remediation": "Adopt the locked target cryptography 51.0.1 "
     "(D03 records bundled OpenSSL 4.1.1) after verified install; F04 did not install it", "status": "BLOCKED_IN_WORKSPACE",
     "blocker": "Package network unavailable", "owner": "Master Engineering / F01"},
    {"id": "F04-DEP-03", "type": "DEPENDENCY", "title": "System OpenSSL 3.5.9 (Python ssl module) predates 3.5.10 fixes",
     "component": "Python 3.13.18 ssl module -> OpenSSL 3.5.9", "version": "3.5.9",
     "advisory": {"ids": ["OpenSSL 10/17/24 Nov 2026 Low-severity advisories (3.5 -> 3.5.10)"]}, "severity": "LOW",
     "reachability": "NOT_REACHABLE_FROM_PRODUCT_CODE", "evidence": "No ssl import; Registry/RPC transport is loopback HTTP",
     "remediation": "Environment OS update", "status": "OPEN_ENVIRONMENT", "owner": "M24 operations"},
    {"id": "F04-DEP-04", "type": "DEPENDENCY", "title": "Unused runtime dependencies widen the attack surface (PyJWT, python-multipart)",
     "component": "product/requirements.lock", "version": "PyJWT 2.15.0, python-multipart 0.0.32", "advisory": {
         "ids": ["PyJWT: CVE-2026-48522..48526 (fixed 2.13.0), CVE-2026-102265/102273 (2.14.0), CVE-2026-101918 (2.15.0)",
                 "python-multipart: CVE-2026-53537/53539 (fixed 0.0.30), CVE-2026-24486 (0.0.22), CVE-2026-53540 and CVE-2026-42561 "
                 "(fixed version not established by F04)"]},
     "severity": "LOW", "reachability": "NOT_REACHABLE_FROM_PRODUCT_CODE",
     "evidence": "grep: no jwt import, no request.form()/multipart use; installed versions are at or above every fixed version F04 established",
     "remediation": "Remove both from the runtime lock (keep only if a future route needs them)", "status": "OPEN_RECOMMENDATION",
     "owner": "Master Engineering"},
    {"id": "F04-DEP-05", "type": "DEPENDENCY", "title": "diskcache 5.6.3 pickle deserialization (B03 runtime)",
     "component": "B03 runtime-llm.lock @ 8f69be1a (transitive via llama-cpp-python 0.3.38)", "version": "5.6.3",
     "advisory": {"ids": ["CVE-2025-69872", "GHSA-w8v5-vhqr-4h9v", "PYSEC-2026-2447"], "fixed_in": "none listed"},
     "severity": "MEDIUM", "reachability": "NOT_REACHABLE_AS_RECORDED_STATIC",
     "evidence": "B03 launch commands (68 B03 files scanned) start llama_cpp.server without --cache; no diskcache or LlamaDiskCache "
                 "reference outside the lock. Runtime default not verified by F04 (no B03 environment access).",
     "remediation": "B03 owner: confirm cache disabled at runtime or private cache directory; new runtime identity if removed. "
                    "Frozen B03 candidates untouched.", "status": "OPEN_CARRIED_FROM_D03_REACHABILITY_NARROWED", "owner": "F02/B03"},
    {"id": "F04-DEP-06", "type": "SUPPLY_CHAIN", "title": "Product lock is not hash-pinned; duplicate shadowed distributions present",
     "component": "product/requirements.lock; workspace site-packages", "version": "b70c1af", "advisory": None, "severity": "LOW",
     "reachability": "PROVENANCE_LIMITATION", "evidence": "F04_DEPENDENCY_INVENTORY.json: 0/9 product pins hashed; research/D locks 100% hashed; "
     "system cryptography 41.0.7, PyJWT 2.7.0, click 8.1.6, packaging 24.0, idna 3.19 shadowed under dist-packages",
     "remediation": "Hash-pinned lock (--require-hashes) resolved from PyPI; isolated venv (no system site-packages)",
     "status": "OPEN_RECOMMENDATION", "owner": "Master Engineering"},
    {"id": "F04-DEP-07", "type": "SUPPLY_CHAIN", "title": "Container image provenance: one image without digest, none deployment-approved",
     "component": "infrastructure/compellio/config/image-lock.json", "version": "P03.00", "advisory": None, "severity": "LOW",
     "reachability": "PROVENANCE_LIMITATION", "evidence": "compellio/dcap-asset-explorer:latest digest null (UNVERIFIED_CANDIDATE); others "
     "OCI_LABEL_ONLY or attestation-unverified; deploymentApproved=false for all 6", "status": "OPEN_CARRIED", "owner": "Developer / Codex Local"},
]

ASSESSMENT = {
    "PRODUCT_PYTHON_RUNTIME": {"identities": 21, "method": SRC_SEARCH + "; per-package range comparison against installed versions",
                               "advisories_affecting_installed_versions": 0,
                               "packages_with_advisories_reviewed": ["starlette", "python-multipart", "h11", "cryptography", "pyjwt"],
                               "no_advisory_found_by_search": ["uvicorn", "pydantic", "pydantic-core", "anyio", "idna", "annotated-types",
                                                               "typing-extensions", "typing-inspection", "click", "cffi", "pycparser",
                                                               "pytest", "pluggy", "iniconfig", "packaging", "pygments"],
                               "caveat": "Search-based, not a database query: absence of a result is not proof of absence."},
    "NATIVE": {"PostgreSQL 16.15": "F04-DEP-01", "OpenSSL 4.0.2 (wheel)": "F04-DEP-02", "OpenSSL 3.5.9 (system)": "F04-DEP-03",
               "Python 3.13.18": "NOT_ASSESSED", "Node 22.23.5 (tests only)": "NOT_ASSESSED"},
    "RESEARCH_AND_AI_PYPI": {"identities": 85, "status": "NOT_RE_ASSESSED_BY_F04",
                             "preserved": "D03 (2026-12-06): PyPI JSON route 85/85, 1 finding (diskcache) -> F04-DEP-05"},
    "NPM": {"identities": 562, "status": "NOT_ASSESSED", "reason": "npm advisory API unreachable from this workspace; no scanner",
            "preserved": "Package A npm audit 0/196 (A04); Explorer audited build (P03.09)"},
    "NUGET": {"identities": 69, "status": "NOT_ASSESSED", "reason": "NuGet/GitHub advisory APIs unreachable from this workspace"},
    "CONTAINERS": {"images": 6, "status": "NOT_ASSESSED", "reason": "no image scanner and no Docker daemon"},
    "COMPELLIO_ANVIL_DOTNET": {"status": "NOT_RE_ASSESSED", "carried": ".NET 8 laboratory exception and supported-runtime migration (P03.08)"},
    "MODELS": {"status": "IDENTITY_PINNED_BY_B03", "note": "GGUF loaders are a deserialization surface; vendored llama.cpp advisories "
               "(13 recorded by B03) not individually re-verified"},
}


def main() -> None:
    sev = {}
    for f in FINDINGS:
        if f["type"] in ("APPLICATION", "DEPENDENCY"):
            sev[f["severity"]] = sev.get(f["severity"], 0) + 1
    reg = {
        "schema": "veritrace.f04.vulnerability-register/v1", "generated_at": TS,
        "scanners": {"automated": "NONE AVAILABLE (pip-audit, osv-scanner, trivy, npm audit, dotnet list --vulnerable not installed; "
                                  "package network refused)",
                     "shell_routes_attempted": {"pypi.org JSON": "connection refused by egress proxy",
                                                "api.osv.dev": "connection refused by egress proxy",
                                                "api.github.com advisories": "403 (session bound to repository scope)"},
                     "used": SRC_SEARCH, "assessed_at": "2026-12-08 (Europe/Berlin)"},
        "assessment_coverage": ASSESSMENT,
        "severity_counts_application_and_dependency": sev,
        "confirmed_reachable": [f["id"] for f in FINDINGS if f["reachability"].startswith("CONFIRMED")],
        "historical_findings_revisited": [
            {"id": "SEC-MEC03-01", "status": "REMAINS_FIXED", "evidence": "test_every_security_definer_function_is_pinned_and_schema_qualified "
             "(public_exec False for every SECURITY DEFINER function); product test_definer_functions_are_not_public"},
            {"id": "DEF-PUB-01", "status": "REMAINS_FIXED (migration 0004)", "evidence": "product test_admin_cli_commands_using_the_lookup_now_work"},
            {"id": "PUB-01", "status": "REMAINS_FIXED", "evidence": "product test_test_double_boundary.py (9 tests) in 315/315"},
            {"id": "D03 B03 diskcache CVE-2025-69872", "status": "OPEN", "now": "F04-DEP-05"},
            {"id": "D03 OpenSSL in cryptography wheel (C01-17/D01-30/D02-37 PARTIAL)", "status": "OPEN", "now": "F04-DEP-02"},
            {"id": "MEC04.01 producer does not check vt.keyref state when signing", "status": "OPEN", "now": "SC-07 handoff item"},
            {"id": "P04.03L D-REG-01..05 (upstream Registry integrity, unauthenticated writes)", "status": "OPEN_UPSTREAM",
             "note": "Gateway compensating controls preserved (no redispatch, independent chain reads); D-3 decision pending"},
        ],
        "findings": FINDINGS,
    }
    (OUT / "F04_VULNERABILITY_REGISTER.json").write_text(json.dumps(reg, indent=2) + "\n")

    rem = {
        "schema": "veritrace.f04.remediation-results/v1", "generated_at": TS,
        "integration_patch": {"path": PATCH, "base": "b70c1af0ba56bfada13df6faade7bfa9e3a850ef",
                              "files": ["product/src/veritrace/api.py", "product/src/veritrace/errors.py",
                                        "product/src/veritrace/identity.py", "product/src/veritrace/storage.py",
                                        "product/src/veritrace/strictjson.py (new)"],
                              "applies_cleanly_to_base": True, "reproduces_tested_candidate_byte_for_byte": True,
                              "status": "PREPARED_NOT_INTEGRATED (Master Engineering owns integration)"},
        "remediations": [
            {"finding": f["id"], "status": f["status"], "change": f.get("remediation"), "before": f.get("evidence"),
             "after": f.get("after"), "verifying_tests": {
                 "F04-APP-01": ["test_concurrent_guessing_cannot_exceed_the_failure_limit", "test_throttle_inflight_counts_against_limit"],
                 "F04-APP-02": ["test_throttle_state_is_bounded_and_expires", "test_throttle_key_is_unambiguous_and_fixed_size"],
                 "F04-APP-03": ["test_password_verification_concurrency_is_bounded", "test_password_slot_exhaustion_is_refused_not_queued_forever"],
                 "F04-APP-04": ["test_strictjson_rejects_ambiguous_and_invalid_inputs", "test_http_duplicate_keys_rejected",
                                "test_http_nonfinite_and_deep_bodies_are_400_not_500"],
                 "F04-APP-05": ["test_strictjson_media_type_rule", "test_http_non_json_media_type_rejected",
                                "test_requalification_body_requires_json_media_type"],
                 "F04-VLT-01": ["test_vault_read_refuses_a_planted_symlink", "test_vault_read_refuses_a_non_regular_file"],
                 "F04-VLT-02": ["test_staging_file_is_created_0600_and_never_through_a_symlink"]}.get(f["id"], []),
             "regression_obligation": "315 original tests, E2E 42, recovery 14, UI 20 re-run on the candidate"}
            for f in FINDINGS if f["status"].startswith(("REMEDIATED", "HARDENED"))],
        "not_remediated": [{"finding": f["id"], "status": f["status"], "reason": f.get("blocker") or f.get("remediation"),
                            "owner": f["owner"]} for f in FINDINGS if not f["status"].startswith(("REMEDIATED", "HARDENED"))],
        "behaviour_changes_for_clients": [
            "JSON endpoints return 415 for non-application/json bodies (the console already sends application/json).",
            "Duplicate keys, NaN/Infinity, >20-digit integers, BOM, invalid UTF-8, lone surrogates, depth > 32 -> 400 with detail.reason.",
            "Concurrent login attempts beyond the failure limit receive 429 instead of 401.",
            "A login that waits more than 10 s for a password-verification slot receives 429."],
        "dependency_upgrades_performed": "NONE (package network unavailable; no blind upgrades)",
        "frozen_ai_candidates_and_holdouts": "UNTOUCHED (no B01/B02/B03 file, lock, dataset or environment modified)",
    }
    (OUT / "F04_REMEDIATION_RESULTS.json").write_text(json.dumps(rem, indent=2) + "\n")

    E = "docs/evidence/F04/"
    T = "security/f04/tests/"
    P = "product/tests/ (315/315 at baseline and candidate)"

    def c(i, title, base, cand, evidence, kind, unresolved=None, owner=None):
        return {"id": i, "title": title, "baseline_status": base, "candidate_status": cand, "evidence_kind": kind,
                "evidence": evidence, "unresolved_requirement": unresolved, "required_owner": owner}
    controls = [
        c("SC-01", "TLS and Transport Security", "PARTIAL", "PARTIAL",
          [f"{P} test_host_header_enforced", E + "deploy_runtime_check.txt (foreign Host 421)", "config.py loopback validator",
           "security/f04/deploy/reverse-proxy-tls.nginx.conf (static candidate)"], "RUNTIME+STATIC",
          "No TLS listener exists; the TLS reverse-proxy candidate was not loaded (nginx unavailable). PostgreSQL and Registry links are plaintext loopback.",
          "M24 operations / P34"),
        c("SC-02", "Identity and Authentication", "PARTIAL", "PASS",
          [f"{P} test_wrong_password_uniform_and_throttled, test_login_resolve_logout_and_revocation, test_suspension_invalidates_existing_sessions",
           T + "test_f04_api_auth.py (throttle, sessions, revocation)", E + "probes_*.json P5"], "RUNTIME",
          "Laboratory identity profile only; production IdP, MFA and password policy remain product decisions (outside F04).", "Product / P12"),
        c("SC-03", "Role-Based Access Control", "PASS", "PASS",
          [f"{P} test_operations_follow_matrix, test_role_capability_snapshot_matches_canonical_matrix, test_http_requalification_authority"],
          "RUNTIME", None, None),
        c("SC-04", "Multi-Tenant Isolation", "PARTIAL", "PARTIAL",
          [f"{P} test_cross_tenant_reads_are_not_visible, test_rls_hides_other_tenants_and_fails_closed",
           T + "test_f04_db_qualification.py (all insertable tables, pool context)", T + "test_f04_ai_guard.py (retrieval)"], "RUNTIME",
          "PostgreSQL 16.15 RLS side channel with raw SQL (F04-DEP-01) until >= 16.16; M20 retrieval guard is a tested component, not integrated.",
          "M24 operations (upgrade); F02/B03 (M20 integration)"),
        c("SC-05", "PostgreSQL Row-Level Security", "PARTIAL", "PARTIAL",
          [T + "test_every_vt_table_forces_rls_and_every_policy_is_tenant_bound", T + "test_runtime_role_attributes_are_least_privilege",
           T + "test_record_cve_2026_120154_exposure"], "RUNTIME",
          "Server version 16.15 is affected by CVE-2026-120154 (observed). Upgrade to >= 16.16.", "Developer / M24 operations"),
        c("SC-06", "Encryption at Rest", "BLOCKED", "BLOCKED",
          [T + "test_envelope_candidate_round_trip_and_binding (candidate only)", "storage.py: 'Encryption at rest is NOT implemented'"],
          "UNIT (candidate component)", "PD-04 key custody, rotation and revocation policy unapproved; candidate not wired into the product.",
          "Developer (PD-04) then Master Engineering"),
        c("SC-07", "Cryptographic Key Management", "PARTIAL", "PARTIAL",
          [f"{P} test_signer_key_lifecycle_and_purpose_fail_closed, test_trust_scoped_to_another_tenant_cannot_authorize_the_signer"],
          "RUNTIME (prior MEC04 tests re-run)", "PD-04 open: validity periods, trusted signing time, revocation lifecycle; producer does not "
          "check vt.keyref state when signing (MEC04.01 open item).", "Developer (PD-04), F01, Master Engineering"),
        c("SC-08", "Secrets Management", "PARTIAL", "PARTIAL",
          [E + "secret_scan.json (0 real secrets after triage)", "config.py redacted()", E + "deploy_runtime_check.txt (env file 0600)"],
          "STATIC+RUNTIME", "No secret manager; laboratory secrets in 0600 files; pattern scan is not a full secret scanner.",
          "M24 operations / P34"),
        c("SC-09", "Input Validation", "PARTIAL", "PASS",
          [T + "test_f04_api_auth.py strict JSON and media type", f"{P} JCS/commitment strictness tests", E + "probes_*.json P2-P4"],
          "RUNTIME", None, None),
        c("SC-10", "Rate Limiting", "FAIL", "PARTIAL",
          [E + "probes_*.json P5/P7", E + "scrypt_memory_matrix.txt", T + "test_concurrent_guessing_cannot_exceed_the_failure_limit"],
          "RUNTIME", "Only login is limited; no per-tenant or per-scope API quotas in the product; proxy limits are an unexecuted candidate; "
          "full memory bound needs MALLOC_ARENA_MAX in deployment.", "Master Engineering / M24 operations"),
        c("SC-11", "Security Audit Logging", "PASS", "PASS",
          [f"{P} test_audit_chain_is_intact, test_audit_is_append_only_even_for_owner, test_requalification_is_audited_in_causal_order",
           E + "recovery_candidate_steps.jsonl R7"], "RUNTIME", None, None),
        c("SC-12", "Replay Protection", "PASS", "PASS",
          [f"{P} test_ingest_exact_bytes_replay_and_conflict, test_interrupted_dispatch_is_reconciled_not_replayed, "
           "test_parallel_requalifications_produce_one_record"], "RUNTIME", None, None),
        c("SC-13", "Dependency Security Scanning", "PARTIAL", "PARTIAL",
          ["docs/security/F04/F04_DEPENDENCY_INVENTORY.json", "docs/security/F04/F04_SBOM_*.cdx.json (byte-reproducible)",
           "docs/security/F04/F04_VULNERABILITY_REGISTER.json"], "STATIC",
          "No automated scanner or advisory database reachable; npm (562), NuGet (69) and images (6) not assessed; product lock not hash-pinned.",
          "Master Engineering / environment with advisory access"),
        c("SC-14", "Container Hardening", "BLOCKED", "BLOCKED",
          [E + "deploy_systemd_analyze.txt (non-container unit, exposure 1.1)", E + "deploy_runtime_check.txt"],
          "STATIC+RUNTIME (non-container)", "No container runtime in this workspace; Docker storage blocker open; no image deployment-approved.",
          "Developer / M24 operations"),
        c("SC-15", "Prompt Injection Protection", "NOT_VERIFIED", "PARTIAL",
          [T + "test_f04_ai_guard.py (10 tests, synthetic corpus)", E + "mutation_results_final.json M24-M31"], "UNIT",
          "Components are not integrated into M20/B03; detection is heuristic; injection is not eliminated.", "F02 / B03"),
        c("SC-16", "Backup and Disaster Recovery", "NOT_VERIFIED", "NOT_VERIFIED",
          [E + "recovery_candidate_steps.jsonl (restart recovery 14/14, not backup/restore)"], "RUNTIME (restart only)",
          "No consistent backup and isolated restore exercised; P03.05 backup prerequisites open.", "Developer / P37"),
        c("SC-17", "Key Rotation and Revocation", "BLOCKED", "BLOCKED", ["docs/progress/BLOCKERS.md PD-04"], "POLICY",
          "PD-04 unapproved.", "Developer"),
        c("SC-18", "Evidence Retention Policies", "BLOCKED", "BLOCKED", ["storage.py: objects never modified or deleted"], "STATIC",
          "No approved retention schedule or legal-hold policy to qualify against.", "Developer / Product"),
        c("SC-19", "Separation of Duties", "PASS", "PASS", [f"{P} test_package_separation_of_duties"], "RUNTIME", None, None),
        c("SC-20", "Security Regression Testing", "PARTIAL", "PARTIAL",
          [E + "f04_tests_baseline.txt (12 failures on baseline)", E + "mutation_results_final.json (35/36 killed)"], "RUNTIME",
          "Gates are local harnesses; no CI gate enforces them on every change.", "Master Engineering / P35"),
    ]
    count = lambda k: {s: sum(1 for x in controls if x[k] == s) for s in ("PASS", "PARTIAL", "FAIL", "BLOCKED", "NOT_VERIFIED")}
    matrix = {
        "schema": "veritrace.f04.security-control-matrix/v1", "generated_at": TS,
        "catalog": "docs/security/SECURITY_CONTROL_CATALOG.json (SC-01..SC-20, identities and denominator preserved)",
        "denominator": len(controls), "baseline": "b70c1af (published MEC04.02)", "candidate": "b70c1af + " + PATCH,
        "rules": ["Static inspection is never counted as runtime acceptance.",
                  "TEST DOUBLE evidence qualifies product logic only, never genuine Compellio behaviour.",
                  "Candidate statuses apply only after Master Engineering integrates the patch.",
                  "P35 is NOT formally complete: canonical prerequisites (genuine runtime, P34 deployment, PD-04) are open."],
        "counts": {"baseline": count("baseline_status"), "candidate": count("candidate_status")},
        "status_meaning": {"baseline_status": "Published product b70c1af = the current product status (no F04 correction is integrated or deployed).",
                           "candidate_status": "Patched candidate in an isolated checkout. NOT integrated, NOT deployed; becomes product status "
                                               "only after Master Engineering integrates and re-qualifies F04-INT-01."},
        "p35_formal_status": "NOT_PASSED",
        "controls": controls,
    }
    assert matrix["counts"]["candidate"] and sum(matrix["counts"]["candidate"].values()) == 20
    (OUT / "F04_SECURITY_CONTROL_MATRIX.json").write_text(json.dumps(matrix, indent=2) + "\n")
    print(json.dumps({"severity": sev, "matrix": matrix["counts"], "reachable": reg["confirmed_reachable"]}))


if __name__ == "__main__":
    main()

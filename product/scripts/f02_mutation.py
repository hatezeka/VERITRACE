"""Targeted mutation testing of F02 safety invariants (killed = the F02 suite fails on the mutant).

Each mutant removes or inverts one security- or correctness-relevant rule. The runner copies ``src`` and
``tests/f02`` into a scratch tree, applies one textual mutation, runs the suite and records killed/survived.
Usage: PYTHONPATH= python3 scripts/f02_mutation.py --json ../docs/cloud/package-f/f02/F02_MUTATION_RESULTS.json
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MUTANTS = [
    ("M01", "contracts.py", '"integrityOverride": False,', '"integrityOverride": True,', "envelope integrity override"),
    ("M02", "contracts.py", 'if blocked and not hr["required"]:', 'if False:', "V-09 review on integrity failure"),
    ("M03", "contracts.py", 'if any(s.get("evidenceId") in blocked for s in spans):', 'if False:', "V-09 fact citing failed evidence"),
    ("M04", "contracts.py", 'if disc == "LLM" and (val is not None or sem != "NONE"):', 'if False:', "V-07 LLM numeric confidence"),
    ("M05", "contracts.py", 'if key not in inputs:', 'if False:', "V-06 span outside inputs"),
    ("M06", "contracts.py", 'byte_ok = b[byte_start:byte_end].decode("utf-8", "strict") == quote', 'byte_ok = True',
     "byte-offset verification"),
    ("M07", "authz.py", "    if resource_tenant != ctx.tenant_id:\n        raise NotVisible()", "    pass", "tenant guard"),
    ("M08", "authz.py", "    if requested_by == reviewer:", "    if False:", "separation of duties"),
    ("M09", "authz.py", 'if ctx.granted_evidence_ids is not None and evidence_id not in ctx.granted_evidence_ids:',
     'if False:', "evidence grant check"),
    ("M10", "jobs.py", 'if new_state not in SM12_TRANSITIONS.get(self.state, frozenset()):', 'if False:', "SM-12 guard"),
    ("M11", "ml/artifact.py", 'go_left = X32[idx, feat[nd]].astype(np.float64) <= thr[nd]',
     'go_left = X32[idx, feat[nd]].astype(np.float64) < thr[nd]', "tree threshold comparison"),
    ("M12", "ml/artifact.py", 'if not isinstance(expected_sha256, str) or digest != expected_sha256:', 'if False:',
     "artifact digest check"),
    ("M13", "ml/engine.py", 'if _sha(mbytes) != expected_manifest_sha256:', 'if False:', "bundle manifest digest"),
    ("M14", "ml/service.py", '            u.pop("integrity_outcome", None)\n', '', "caller integrity claim stripped"),
    ("M15", "ml/service.py", 'authz.require_distinct_reviewer(m.submitted_by, ctx.principal_id)', 'pass',
     "model promotion separation"),
    ("M16", "ml/train.py", "    if cross:\n        raise CandidateHeld", "    if False:\n        raise CandidateHeld",
     "duplicate replay guard"),
    ("M17", "nlp/service.py", 'if digest is None or digest != evidence.get("sha256"):', 'if False:', "NLP input digest"),
    ("M18", "nlp/assertions.py", 'a["attribution"] = "THIRD_PARTY_REPORTED"', 'pass', "supplement rule S-2"),
    ("M19", "nlp/assertions.py", 'if a.get("certainty") == "STATED":', 'if True:', "supplement monotonicity"),
    ("M20", "nlp/service.py", 'return any(ip.version == n.version and ip in n for n in _DOC_NETS)',
     'return False', "documentation-range annotation"),
    ("M21", "rag/service.py", 'if hashlib.sha256(content).hexdigest() != evidence.get("sha256"):', 'if False:',
     "RAG admission digest"),
    ("M22", "rag/service.py", '            if c.get("tenantId") != ctx.tenant_id:\n                continue\n', '',
     "foreign protected checks filtered"),
    ("M23", "rag/service.py", 'producer = "EXTRACTIVE_FALLBACK_NOT_LLM" if runtime == "EXTRACTIVE_FALLBACK_NOT_LLM" else "MODEL"',
     'producer = "MODEL"', "extractive output mislabelled as model output"),
    ("M27", "contracts.py", 'if prod == "MODEL" and runtime not in ("GENUINE_MODEL", "TEST_FIXTURE"):', 'if False:',
     "V-10 model output without a model"),
    ("M24", "trust_boundary.py", "    if pb != pw:\n        raise NoncompensationViolation",
     "    if False:\n        raise NoncompensationViolation", "noncompensation check"),
    ("M25", "trust_boundary.py", '        if conf.get("value") is not None:\n            return {"status": "REFUSED_BY_BOUNDARY"',
     '        if False:\n            return {"status": "REFUSED_BY_BOUNDARY"', "LLM confidence refusal"),
    ("M26", "projection.py", 'if label != "LIVE_MODEL" and label != "RULE_BASED":', 'if False:', "non-live banner"),
]


def run(mutant, scratch: Path, env: dict) -> dict:
    mid, rel, old, new, desc = mutant
    target = scratch / "src" / "veritrace_ai" / rel
    original = target.read_text()
    if original.count(old) != 1:
        return {"id": mid, "file": rel, "description": desc, "status": "NOT_APPLICABLE", "detail": f"{original.count(old)} matches"}
    target.write_text(original.replace(old, new))
    t0 = time.perf_counter()
    p = subprocess.run([sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", "tests/f02"],
                       cwd=scratch, env=env, capture_output=True, text=True, timeout=900)
    target.write_text(original)
    return {"id": mid, "file": rel, "description": desc, "status": "KILLED" if p.returncode != 0 else "SURVIVED",
            "exitCode": p.returncode, "seconds": round(time.perf_counter() - t0, 2),
            "lastLine": p.stdout.strip().splitlines()[-1] if p.stdout.strip() else ""}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", required=True)
    a = ap.parse_args(argv)
    with tempfile.TemporaryDirectory() as td:
        scratch = Path(td) / "product"
        shutil.copytree(ROOT / "src", scratch / "src", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / "tests" / "f02", scratch / "tests" / "f02", ignore=shutil.ignore_patterns("__pycache__"))
        env = {**os.environ, "PYTHONPATH": str(scratch / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
        base = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/f02"], cwd=scratch,
                              env=env, capture_output=True, text=True)
        if base.returncode != 0:
            print(base.stdout[-2000:])
            raise SystemExit("unmutated suite does not pass; mutation run aborted")
        results = [run(m, scratch, env) for m in MUTANTS]
    applicable = [r for r in results if r["status"] != "NOT_APPLICABLE"]
    killed = sum(r["status"] == "KILLED" for r in applicable)
    out = {"schema": "veritrace.f02.mutation_results.v1", "suite": "product/tests/f02",
           "engineISrcConfigured": bool(os.environ.get("VERITRACE_ENGINE_I_SRC")),
           "mutants": len(MUTANTS), "applicable": len(applicable), "killed": killed,
           "survived": [r["id"] for r in applicable if r["status"] == "SURVIVED"], "results": results}
    Path(a.json).write_text(json.dumps(out, indent=1) + "\n")
    print(f"killed {killed}/{len(applicable)} applicable (of {len(MUTANTS)}); survived: {out['survived']}")
    for r in results:
        if r["status"] != "KILLED":
            print(r)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

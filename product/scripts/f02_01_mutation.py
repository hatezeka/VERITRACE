"""F02.01 targeted mutation testing of the new defensive controls (NLP resource boundary, ML evidence binding,
F04 guard adapter, integration-profile gates). Same method as ``f02_mutation.py`` (which is kept unchanged for the published 27 mutants): copy
``src`` and ``tests/f02`` into a scratch tree, apply one textual mutation that removes or weakens one control, run the
targeted F02.01 test file with a hard timeout, and record KILLED (pytest exit 1) / KILLED_TIMEOUT / SURVIVED /
NOT_APPLICABLE / INVALID_MUTANT (pytest exit 2-5, e.g. a mutant that does not compile; not counted as a kill and
excluded from the denominator). The pinned F04 guard (``src/vt_f04``) is never mutated.

Usage: PYTHONPATH= VERITRACE_ENGINE_I_SRC=... python3 scripts/f02_01_mutation.py --json OUT.json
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
NLP, ML, GUARD = "tests/f02/test_f02_01_nlp_resource.py", "tests/f02/test_f02_01_ml_binding.py", "tests/f02/test_f02_01_ai_guard.py"
PROF = "tests/f02/test_f02_01_profiles.py"  # F02.01.PUBLICATION integration-profile gates
MUTANTS = [
    ("N01", "nlp/service.py", "if len(content) > lim.max_input_bytes:  # R1", "if False:  # R1", "R1 admission in the service", NLP),
    ("N02", "nlp/service.py", "if len(text) > lim.max_decoded_chars:", "if False:", "decoded-text bound", NLP),
    ("N03", "nlp/service.py", "budget.add_part(r)  # R5 / output bound per chunk: abandon before results accumulate", "pass", "per-chunk R5/output accounting", NLP),
    ("N04", "nlp/service.py", "if self.mentions > lim.max_mentions or self.relations > lim.max_relations:", "if False:",
     "R5 mention/relation limit", NLP),
    ("N05", "nlp/service.py", "if self.bytes > self.limits.max_output_bytes:", "if False:", "output bound", NLP),
    ("N06", "nlp/worker.py", "resource.setrlimit(resource.RLIMIT_AS, (lim.max_worker_bytes, lim.max_worker_bytes))", "pass",
     "R4 address-space limit", NLP),
    ("N07", "nlp/worker.py", "elif time.monotonic() - t0 > deadline_s:", "elif False:", "R3 wall-clock kill", NLP),
    ("N08", "nlp/worker.py", 'if not self.enforcement()["enforced"]:', "if False:", "fail closed without OS limits", NLP),
    ("N09", "nlp/worker.py", "if self._tenant.get(tenant_id, 0) >= self.lim.max_tenant_concurrent_jobs:", "if False:",
     "R7 tenant quota", NLP),
    ("N10", "nlp/worker.py", "if self._waiting >= self.lim.max_queue_depth:", "if False:", "R6 bounded queue", NLP),
    ("N11", "nlp/worker.py", "if len(content) > lim.max_input_bytes:  # R1 admission", "if False:  # R1 admission",
     "R1 admission before spawning", NLP),
    ("N12", "nlp/worker.py", 'consistent = (result["tenantId"] == ctx.tenant_id', 'consistent = True or (result["tenantId"] == ctx.tenant_id',
     "worker output re-validation", NLP),
    ("N13", "nlp/worker.py", "shutil.rmtree(work, ignore_errors=True)  # cleanup after", "pass  # cleanup after",
     "working-directory cleanup", NLP),
    ("N14", "ml/binding.py", "if claimed is not None and claimed != digest:", "if False:", "contradictory caller digest", ML),
    ("N15", "ml/binding.py", 'if str(rec.get("tenantId")) != tenant_id:\n            raise NotVisible()', "pass",
     "foreign-tenant vault record", ML),
    ("N16", "ml/binding.py", "if sha256_hex(bytes(content)) != digest:", "if False:", "evidence bytes re-hash", ML),
    ("N17", "ml/binding.py", "if not isinstance(digest, str) or not _HEX64.match(digest):", "if False:", "record digest format", ML),
    ("N18", "ml/service.py", "if evidence_records is not None or self.require_evidence_binding:", "if evidence_records is not None:",
     "mandatory binding", ML),
    ("N19", "ml/binding.py", 'np.asarray(row, dtype="<f8")', 'np.asarray(row, dtype="<f4")', "full-precision feature digest", ML),
    ("N20", "projection.py", '"inputDigest": b["bindingDigest"], "inputDigestKind": "ML_EVIDENCE_BINDING",',
     '"inputDigest": fr["digest"], "inputDigestKind": "ML_EVIDENCE_BINDING",', "feature digest shown as input digest", ML),
    ("N21", "rag/service.py", 'self._G.bound_input(query if isinstance(query, str) else "")', "pass", "GA step 1 bound_input", GUARD),
    ("N22", "rag/guard.py", "self._G.authorize_retrieved(auth.tenant_id, docs)", "pass", "GA step 1 authorize_retrieved", GUARD),
    ("N23", "rag/guard.py", "if rep.withheld or rep.invalid_citations or not rep.accepted:", "if False:", "GA step 3 grounding", GUARD),
    ("N24", "rag/guard.py", 'if relation == "UNSUPPORTED" or', 'if relation == "NEVER" or', "claim-support decision", GUARD),
    ("N25", "rag/guard.py", 'polarity_conflict = bool(_NEG.search(statement)) != bool(_NEG.search(" ".join(quotes)))',
     "polarity_conflict = False", "negation agreement", GUARD),
    ("N26", "rag/guard.py", 'red, kinds = G.redact(f["statement"])', 'red, kinds = f["statement"], []', "GA step 4 redaction", GUARD),
    ("N27", "rag/service.py", 'review_reasons += [f"F04:{r}" for r in guard["reviewReasons"]]', "pass", "GA step 5 review union", GUARD),
    ("N28", "rag/service.py", 'if mode == "MODEL" and self.provider.available()[0] and not ident.simulated:', "if False:",
     "genuine provider refused until step 2", GUARD),
    ("N29", "rag/guard.py", "if digest != GUARD_SHA256:", "if False:", "pinned guard digest", GUARD),
    ("N30", "rag/guard.py", "missing = sorted(a for a in anchors if a not in tokens)", "missing = sorted(a for a in anchors if a not in joined)",
     "whole-token anchor matching", GUARD),
    ("N31", "rag/service.py", "if not isinstance(query, str) or not query.strip() or len(query) > pipe.limits.max_query_chars \\",
     "if False and (not isinstance(query, str)) \\", "explicit invalid-query refusal", GUARD),
    ("N32", "nlp/worker.py", "self._refusals[reason] += 1", "pass", "R8 refusal metric", NLP),
    ("N33", "rag/guard.py", "import importlib\nimport importlib.util\n", "import importlib\n",
     "guard loader import (fresh interpreter)", GUARD),
    ("N34", "rag/guard.py", "if st and not polarity_conflict and any(st in q for q in qs):",
     "if st and any(st in q for q in qs):", "polarity before VERBATIM", GUARD),
    # F02.01.PUBLICATION: mandatory evidence binding for the integrated profile, bounded NLP exposure
    ("N35", "profiles.py", 'if kw.pop("require_evidence_binding", True) is not True:',
     'if False and kw.pop("require_evidence_binding", True) is not True:', "integrated factory keeps binding", PROF),
    ("N36", "profiles.py", "if native.get(\"bindingProfile\") != B.PROFILE_MANDATORY:",
     "if False:", "result gate refuses historical profile", PROF),
    ("N37", "profiles.py", "        if problems:\n            raise ProfileViolation", "        if False:\n            raise ProfileViolation",
     "result gate re-verifies the binding", PROF),
    ("N38", "profiles.py", "if processes > 1 and not r.get(\"multiProcessExposureReady\"):", "if False:",
     "NLP multi-process exposure refused (RL-08)", PROF),
    ("N39", "ml/service.py", "if not isinstance(require_evidence_binding, bool):", "if False:",
     "binding flag must be a bool", PROF),
]


def run(m, scratch: Path, env: dict, timeout: int) -> dict:
    mid, rel, old, new, desc, tests = m
    target = scratch / "src" / "veritrace_ai" / rel
    original = target.read_text()
    rec = {"id": mid, "file": f"product/src/veritrace_ai/{rel}", "description": desc, "tests": tests}
    if original.count(old) != 1:
        return {**rec, "status": "NOT_APPLICABLE", "detail": f"{original.count(old)} matches"}
    target.write_text(original.replace(old, new))
    t0 = time.perf_counter()
    try:
        p = subprocess.run([sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", tests], cwd=scratch,
                           env=env, capture_output=True, text=True, timeout=timeout)
        failing = [l.split(" ")[1] for l in p.stdout.splitlines() if l.startswith("FAILED ")]
        # only pytest exit code 1 (tests failed) is a kill; 2-5 (collection/usage errors) mean the mutant is invalid
        status = {0: "SURVIVED", 1: "KILLED"}.get(p.returncode, "INVALID_MUTANT")
        rec.update(status=status, exitCode=p.returncode, killingTests=failing[:3])
    except subprocess.TimeoutExpired:
        rec.update(status="KILLED_TIMEOUT", exitCode=None)
    finally:
        target.write_text(original)
        subprocess.run(["pkill", "-f", f"{scratch}/src"], capture_output=True)  # leftover workers of a timed-out run
    rec["seconds"] = round(time.perf_counter() - t0, 1)
    print(mid, rec["status"], rec.get("killingTests", ""), flush=True)
    return rec


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", required=True)
    ap.add_argument("--timeout", type=int, default=300)
    a = ap.parse_args(argv)
    with tempfile.TemporaryDirectory() as td:
        scratch = Path(td) / "product"
        shutil.copytree(ROOT / "src", scratch / "src", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / "tests" / "f02", scratch / "tests" / "f02", ignore=shutil.ignore_patterns("__pycache__"))
        env = {**os.environ, "PYTHONPATH": str(scratch / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
        base = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", NLP, ML, GUARD], cwd=scratch,
                              env=env, capture_output=True, text=True)
        if base.returncode != 0:
            print(base.stdout[-2000:])
            raise SystemExit("unmutated suite does not pass; mutation run aborted")
        results = [run(m, scratch, env, a.timeout) for m in MUTANTS]
    applicable = [r for r in results if r["status"] not in ("NOT_APPLICABLE", "INVALID_MUTANT")]
    caught = [r for r in applicable if r["status"] in ("KILLED", "KILLED_TIMEOUT")]
    out = {"schema": "veritrace.f02-01.mutation_results.v1", "mutants": len(MUTANTS), "applicable": len(applicable),
           "killed": sum(r["status"] == "KILLED" for r in applicable),
           "killedTimeout": sum(r["status"] == "KILLED_TIMEOUT" for r in applicable),
           "survived": [r["id"] for r in applicable if r["status"] == "SURVIVED"],
           "notApplicable": [r["id"] for r in results if r["status"] == "NOT_APPLICABLE"],
           "invalidMutants": [r["id"] for r in results if r["status"] == "INVALID_MUTANT"], "results": results}
    Path(a.json).write_text(json.dumps(out, indent=1) + "\n")
    print(f"caught {len(caught)}/{len(applicable)} applicable (of {len(MUTANTS)}); survived {out['survived']}; "
          f"not applicable {out['notApplicable']}; invalid {out['invalidMutants']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

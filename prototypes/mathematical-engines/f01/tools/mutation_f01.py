"""F01 mutation check: every F01 correction must be detected by the F01 suites when it is broken.

Each mutant edits one exact source fragment in a throw-away copy of prototypes/mathematical-engines and runs
the named F01 test modules. A mutant is KILLED when pytest exits non-zero. The source tree is never modified.

Usage: python3 f01/tools/mutation_f01.py [--out results.json]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ENGINES = Path(__file__).resolve().parents[2]

MUTANTS = [
    ("M-B1", "src/veritrace_math/jcs.py", "if exact == exact.to_integral_value():", "if False:",
     "test_f01_engine_b_numeric_admission.py", "F01-NUM-01 integer-value rule removed"),
    ("M-B2", "src/veritrace_math/jcs.py", "        if Decimal(repr(value)) == exact:  # the shortest",
     "        if True:  # the shortest", "test_f01_engine_b_numeric_admission.py", "shortest-rendering test always true"),
    ("M-B3", "src/veritrace_math/jcs.py", "DEFAULT_ADMISSION = ADMISSION_F01", "DEFAULT_ADMISSION = ADMISSION_C01_LEGACY",
     "test_f01_engine_b_numeric_admission.py", "default profile reverted"),
    ("M-B4", "src/veritrace_math/jcs.py", "        if exact != 0:\n            raise UnsupportedValue",
     "        if False:\n            raise UnsupportedValue", "test_f01_engine_b_numeric_admission.py",
     "underflow rejection removed"),
    ("M-E1", "src/veritrace_math/merkle.py", "    if isinstance(value, bool) or not isinstance(value, int):\n        raise ValueError(f\"{name} must be an integer\")",
     "    if not isinstance(value, int):\n        raise ValueError(f\"{name} must be an integer\")",
     "test_f01_engine_e_proof_bounds.py", "bool accepted as size"),
    ("M-E2", "src/veritrace_math/merkle.py", "    if max_len is not None and len(proof) > max_len:",
     "    if False:", "test_f01_engine_e_proof_bounds.py", "proof bound removed"),
    ("M-E3", "src/veritrace_math/merkle.py", "    return (tree_size - 1).bit_length() if tree_size > 0 else 0",
     "    return (tree_size - 1).bit_length() - 1 if tree_size > 1 else 0", "test_f01_engine_e_proof_bounds.py",
     "inclusion bound off by one (too tight)"),
    ("M-E4", "src/veritrace_math/merkle.py", "    if not isinstance(proof, (list, tuple)):", "    if isinstance(proof, (bytes, str)):",
     "test_f01_engine_e_proof_bounds.py", "unordered containers accepted"),
    ("M-E5", "src/veritrace_math/merkle.py", "    if first_root is None or second_root is None:\n        return result(check, Outcome.MISSING",
     "    if False:\n        return result(check, Outcome.MISSING", "test_f01_engine_e_proof_bounds.py",
     "MISSING consistency root reverted"),
    ("M-F1", "src/veritrace_math/signature.py", "    if y >= _P:\n        return False", "    if False:\n        return False",
     "test_f01_crypto_reference.py", "y >= p check removed"),
    ("M-F2", "src/veritrace_math/signature.py", "    if sign and y in (1, _P - 1):", "    if False:",
     "test_f01_crypto_reference.py", "negative-zero x check removed"),
    ("M-F3", "src/veritrace_math/signature.py", "    if not is_canonical_point_encoding(public_key):",
     "    if False:", "test_f01_crypto_reference.py", "public key canonical check skipped"),
    ("M-K1", "c03/src/veritrace_c03/verifier.py", "    if x.policy.trusted_expected_version_index is not None:",
     "    if False:", "test_f01_engine_ck_obligations.py", "F01-K-01 reverted"),
    ("M-K2", "c03/src/veritrace_c03/verifier.py",
     "    if x.policy.require_canonical_manifest_bytes and jcs.canonicalize(p.manifest_bytes) != bytes(p.manifest_bytes):",
     "    if False:", "test_f01_engine_ck_obligations.py", "O2 canonical-bytes rule removed"),
    ("M-K3", "c03/src/veritrace_c03/verifier.py", '        tok = raw_tok.replace("~1", "/").replace("~0", "~")',
     '        tok = raw_tok.replace("~0", "~").replace("~1", "/")', "test_f01_engine_ck_obligations.py",
     "RFC 6901 unescape order wrong"),
    ("M-K4", "f01/src/veritrace_f01/k_obligations.py",
     "        if observed_network_in_trusted_set is False and package_declared_chain_matches_observation is not False:",
     "        if observed_network_in_trusted_set is False:", "test_f01_engine_ck_obligations.py",
     "O4 maps a self-contradiction to UNTRUSTED"),
    ("M-H1", "f01/src/veritrace_f01/h_soc.py", "    if env[\"tenant\"] != authenticated_tenant:", "    if False:",
     "test_f01_engine_h_soc.py", "SOC tenant check removed"),
    ("M-H2", "f01/src/veritrace_f01/h_soc.py", "        if grace is None:\n            return []",
     "        if grace is None:\n            grace = GraceInput({}, \"default\")", "test_f01_engine_h_soc.py",
     "implicit grace default introduced"),
    ("M-J1", "f01/src/veritrace_f01/j_dryrun.py", "        if simulated is not True:", "        if False:",
     "test_f01_engine_j_dryrun.py", "genuine mode allowed"),
    ("M-J2", "f01/src/veritrace_f01/j_dryrun.py", "        if obs.kind == \"MATCHED\":\n            raise GenuineWriteForbidden",
     "        if False:\n            raise GenuineWriteForbidden", "test_f01_engine_j_dryrun.py",
     "MATCHED refusal removed from wrapper"),
    ("M-I1", "f01/src/veritrace_f01/od_i_8.py",
     "    a = T.evaluate_trust(dataclasses.replace(inp, models=()), policy)  # Engine I never sees observations",
     "    a = T.evaluate_trust(dataclasses.replace(inp, models=tuple(_model_assessment(o, synthetic=True) for o in observations)), policy)",
     "test_f01_od_i_8_options.py", "option C feeds observations to Engine I (relabelled)"),
    ("M-I2", "f01/src/veritrace_f01/od_i_8.py", "        if self.tenant_id != snapshot_tenant:", "        if False:",
     "test_f01_od_i_8_options.py", "foreign tenant accepted"),
    ("M-I3", "f01/src/veritrace_f01/od_i_8.py", "        if not resolve(self.result_digest):", "        if False:",
     "test_f01_od_i_8_options.py", "unknown resultDigest accepted"),
    ("M-G1", "f01/src/veritrace_f01/g_hydration.py", "    if edge.edge_type is G.EdgeType.CUSTODY_SUCCESSOR:",
     "    if False:", "test_f01_engine_g_mec05_qualification.py", "rival custody claims not hydrated (H3)"),
    ("M-G2", "f01/src/veritrace_f01/g_hydration.py", "        if first.binding() == edge.binding() or eid == edge.edge_id:",
     "        if eid == edge.edge_id:", "test_f01_engine_g_mec05_qualification.py", "same-binding edges not hydrated (H4)"),
]


def run(out: Path | None) -> dict:
    results = []
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    for mid, rel, old, new, tests, what in MUTANTS:
        with tempfile.TemporaryDirectory(prefix="f01mut-") as tmp:
            dst = Path(tmp) / "engines"
            shutil.copytree(ENGINES, dst, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
            target = dst / rel
            src = target.read_text(encoding="utf-8")
            if src.count(old) != 1:
                results.append({"id": mid, "status": "INVALID_MUTANT", "detail": f"fragment occurs {src.count(old)}x"})
                continue
            target.write_text(src.replace(old, new), encoding="utf-8")
            p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
                                str(dst / "f01" / "tests" / tests)], cwd=dst, capture_output=True, env=env, timeout=1800)
            status = "KILLED" if p.returncode != 0 else "SURVIVED"
            results.append({"id": mid, "file": rel, "mutation": what, "tests": tests, "status": status,
                            "pytest_exit": p.returncode})
            print(mid, status, what, flush=True)
    summary = {"mutants": len(results), "killed": sum(r["status"] == "KILLED" for r in results),
               "survived": [r["id"] for r in results if r["status"] == "SURVIVED"],
               "invalid": [r["id"] for r in results if r["status"] == "INVALID_MUTANT"], "results": results}
    if out:
        out.write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    return summary


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path)
    s = run(ap.parse_args().out)
    print(json.dumps({k: v for k, v in s.items() if k != "results"}))
    sys.exit(0 if not s["survived"] and not s["invalid"] else 1)

"""Bounded performance regression guard (quarter scale of scripts/soc_cti_performance.py). Not SLAs."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_bounded_performance(tmp_path):
    out = tmp_path / "perf.json"
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "soc_cti_performance.py"), str(out), "--scale", "0.25"],
                       capture_output=True, text=True, timeout=600, env={"PYTHONPATH": str(ROOT / "src"),
                                                                        "PATH": "/usr/bin:/bin"})
    rep = json.loads(out.read_text())
    assert r.returncode == 0 and rep["failures"] == {}, rep["checks"]
    assert rep["results"]["pipeline_counts"]["event"] == rep["sizes"]["events"]

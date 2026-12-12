"""Launcher for the unmodified F05 harness (validation/f05, SHA256SUMS verified before the run).

It changes one thing, outside the harness: the JSON writer cli._w receives its object with any dict key that is
None renamed to the string "null". This avoids the known crash in json.dumps(sort_keys=True) when perf.py mixes
None and string state keys (CLOUD_OPTIONAL/REGRESSION/README.md). No measurement, case or score is touched.
"""
import sys
sys.path.insert(0, sys.argv.pop(1))
from f05 import cli  # noqa: E402

def _fix(o):
    if isinstance(o, dict):
        return {("null" if k is None else k): _fix(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_fix(x) for x in o]
    return o

_orig = cli._w
cli._w = lambda p, obj: _orig(p, _fix(obj))
raise SystemExit(cli.main())

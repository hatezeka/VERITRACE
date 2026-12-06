"""Isolated case executor, run as ``python -m veritrace_d01.worker``.

Protocol: one JSON document on stdin ``{"callable": "pkg.mod:function", "cases": [...]}``.
For every case one JSON line is written and flushed to stdout:
``{"caseId", "output" | "error", "elapsedNs"}``; a final ``{"done": true, "maxRssKb"}`` line follows.
Streaming means a parent that kills a hung worker still keeps the finished results.

The callable receives the case ``input`` only. Expected answers never reach this process.
"""
from __future__ import annotations

import importlib
import json
import resource
import sys
import time
import traceback

EXIT_OK = 0
EXIT_BAD_REQUEST = 2
EXIT_IMPORT_FAILURE = 3


def _emit(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, sort_keys=True) + "\n")
    sys.stdout.flush()


def main() -> int:
    try:
        request = json.loads(sys.stdin.read())
        target = request["callable"]
        cases = request["cases"]
        module_name, func_name = target.split(":", 1)
    except Exception as exc:  # noqa: BLE001
        _emit({"fatal": "bad request", "detail": repr(exc)})
        return EXIT_BAD_REQUEST
    try:
        func = getattr(importlib.import_module(module_name), func_name)
    except Exception as exc:  # noqa: BLE001
        _emit({"fatal": "import failure", "detail": repr(exc)})
        return EXIT_IMPORT_FAILURE
    for case in cases:
        start = time.perf_counter_ns()
        try:
            output = func(case["input"])
            rec = {"caseId": case["caseId"], "output": output}
        except MemoryError:
            rec = {"caseId": case["caseId"], "error": {"type": "MemoryError", "message": "memory limit reached"}}
        except Exception as exc:  # noqa: BLE001 - structured capture is the point
            rec = {"caseId": case["caseId"],
                   "error": {"type": type(exc).__name__, "message": str(exc)[:500],
                             "trace": traceback.format_exc(limit=3)[-800:]}}
        rec["elapsedNs"] = time.perf_counter_ns() - start
        _emit(rec)
    _emit({"done": True, "maxRssKb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss})
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())

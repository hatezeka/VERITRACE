"""Worker entry point executed inside the bounded subprocess.

Protocol (stdin JSON): {"kind": "target", "module": str, "variant": str,
"fixture": obj, "cases": [{"id", "op", "args"}]} or {"kind": "bench", ...}
or {"kind": "probe", "probe": str, ...}. Output: JSON on stdout.
Only modules under ``veritrace_d03.targets`` or ``veritrace_d03.benchwork``
may be loaded.
"""
from __future__ import annotations

import importlib
import json
import socket
import sys
import traceback

ALLOWED_PREFIXES = ("veritrace_d03.targets.", "veritrace_d03.benchwork")


def _guard_network(allow_loopback: bool) -> None:
    """Cooperative guard: refuse non-loopback connects (not a security boundary)."""
    real_connect = socket.socket.connect

    def connect(self, address):  # type: ignore[no-untyped-def]
        host = address[0] if isinstance(address, tuple) else address
        if allow_loopback and host in ("127.0.0.1", "::1", "localhost"):
            return real_connect(self, address)
        raise PermissionError(f"D03 worker network guard refused {host!r}")

    socket.socket.connect = connect  # type: ignore[method-assign]


def _run_target(req: dict) -> dict:
    mod_name = req["module"]
    if not mod_name.startswith(ALLOWED_PREFIXES):
        raise PermissionError(f"module {mod_name} not allowed")
    mod = importlib.import_module(mod_name)
    target = mod.make(req["variant"], req.get("fixture"))
    results = []
    for case in req["cases"]:
        try:
            observed = target.handle(case["op"], case.get("args", {}))
        except Exception as exc:  # observed failure is data, not a harness crash
            observed = {"exception": type(exc).__name__, "message": str(exc)[:200]}
        results.append({"id": case["id"], "observed": observed})
    return {"results": results, "label": getattr(mod, "LABEL", None)}


def main() -> None:
    raw = sys.stdin.buffer.read()
    req = json.loads(raw.decode("utf-8"))
    _guard_network(bool(req.get("allow_loopback", False)))
    try:
        if req["kind"] == "target":
            out = _run_target(req)
        elif req["kind"] == "bench":
            from veritrace_d03 import benchwork
            out = benchwork.run(req)
        elif req["kind"] == "probe":
            from veritrace_d03 import benchwork
            out = benchwork.probe(req)
        else:
            raise ValueError("unknown request kind")
    except MemoryError:
        sys.stderr.write("MemoryError\n")
        sys.exit(3)
    except Exception:
        sys.stderr.write(traceback.format_exc()[-1500:])
        sys.exit(2)
    sys.stdout.write(json.dumps(out))
    sys.stdout.flush()


if __name__ == "__main__":
    main()

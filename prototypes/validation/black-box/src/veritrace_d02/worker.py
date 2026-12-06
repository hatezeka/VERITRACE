"""Target-side worker process (evaluator-owned wrapper around a controlled target).

Started by ``adapters.SubprocessTargetAdapter`` in a separate process with a scrubbed environment,
a private working directory and POSIX resource limits. It speaks JSON lines on stdin/stdout:

  evaluator -> worker: begin_case | request | dep_result | shutdown
  worker -> evaluator: ready | ack | response | error | dep_call

The worker receives only target requests and execution metadata. It never receives reference
answers. Limits and the socket guard are *not* a hostile-code sandbox: a malicious target running
as the same OS user could still read evaluator files. See D02_BLACK_BOX_PROTOCOL.md (trust model).
"""
from __future__ import annotations

import importlib
import json
import os
import sys


def _disable_network() -> None:
    import socket  # noqa: PLC0415

    def _refuse(*_a, **_k):
        raise PermissionError("network disabled in D02 fixture worker")

    class _NoSocket(socket.socket):  # type: ignore[misc]
        def __init__(self, *a, **k):  # noqa: D401
            _refuse()

    socket.socket = _NoSocket  # type: ignore[misc]
    socket.create_connection = _refuse  # type: ignore[assignment]
    socket.getaddrinfo = _refuse  # type: ignore[assignment]
    socket.gethostbyname = _refuse  # type: ignore[assignment]


class DependencyClient:
    """Lets a target call an *external* dependency. The call is answered by the evaluator (a
    labelled test double or, in a later authorized run, a genuine service proxy) — never in-process."""

    def __init__(self, out, inp):
        self._out, self._in = out, inp
        self.calls = 0

    def call(self, service: str, op: str, payload: dict) -> dict:
        self.calls += 1
        _send(self._out, {"type": "dep_call", "service": service, "op": op, "payload": payload})
        line = self._in.readline()
        if not line:
            raise SystemExit(0)
        msg = json.loads(line)
        if msg.get("type") != "dep_result":
            raise RuntimeError("protocol: expected dep_result")
        return msg.get("result") or {}


class Context:
    def __init__(self, meta: dict, deps: DependencyClient):
        self.meta = meta
        self.deps = deps
        self.state_dir = meta.get("stateDir")
        self.resume = bool(meta.get("resume"))


def _send(out, msg: dict) -> None:
    out.write(json.dumps(msg, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n")
    out.flush()


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    target_ref = argv[argv.index("--target") + 1]
    for i, a in enumerate(argv):
        if a == "--extra-path":
            sys.path.insert(0, argv[i + 1])
    if "--no-network" in argv:
        _disable_network()
    proto_out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    sys.stdout = sys.stderr  # target prints must not corrupt the protocol channel
    proto_in = sys.stdin
    module_name, cls_name = target_ref.split(":")
    cls = getattr(importlib.import_module(module_name), cls_name)
    deps = DependencyClient(proto_out, proto_in)
    _send(proto_out, {"type": "ready", "target": getattr(cls, "TARGET_ID", cls_name)})
    target = None
    for line in proto_in:
        msg = json.loads(line)
        kind = msg.get("type")
        if kind == "shutdown":
            return 0
        if kind == "begin_case":
            try:
                target = cls(Context(msg.get("meta") or {}, deps))
                _send(proto_out, {"type": "ack"})
            except Exception as exc:  # noqa: BLE001 - reported to evaluator as a target error
                _send(proto_out, {"type": "error", "errorClass": "TARGET_EXCEPTION", "exception": type(exc).__name__})
            continue
        if kind == "request":
            req = msg["request"]
            try:
                if target is None:
                    raise RuntimeError("no case begun")
                resp = target.handle(req["op"], req.get("payload") or {}, req.get("meta") or {})
                if not isinstance(resp, dict):
                    raise TypeError("target response must be an object")
                _send(proto_out, {"type": "response", "response": resp})
            except MemoryError:
                _send(proto_out, {"type": "error", "errorClass": "RESOURCE_LIMIT", "exception": "MemoryError"})
            except Exception as exc:  # noqa: BLE001
                _send(proto_out, {"type": "error", "errorClass": "TARGET_EXCEPTION", "exception": type(exc).__name__})
            continue
        _send(proto_out, {"type": "error", "errorClass": "PROTOCOL", "exception": f"unknown message {kind!r}"})
    return 0


if __name__ == "__main__":  # pragma: no cover - executed in subprocess
    raise SystemExit(main())

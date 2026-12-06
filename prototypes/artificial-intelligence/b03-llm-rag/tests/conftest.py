"""Shared fixtures. Every test runs with outbound network and process spawning blocked.

Loopback sockets are allowed only for the explicit local HTTP test double.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.environ.get("B03_SRC") or str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

_real_connect = socket.socket.connect


def _guarded_connect(self, address):  # type: ignore[no-untyped-def]
    host = address[0] if isinstance(address, tuple) else address
    try:
        if ipaddress.ip_address(host).is_loopback:
            return _real_connect(self, address)
    except ValueError:
        if host == "localhost":
            return _real_connect(self, address)
    raise RuntimeError(f"network access blocked in tests: {host}")


@pytest.fixture(autouse=True)
def _no_network_no_processes(monkeypatch):
    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)

    def _deny(*a, **k):
        raise RuntimeError("process execution blocked in tests")

    monkeypatch.setattr(subprocess, "Popen", _deny)
    monkeypatch.setattr(os, "system", _deny)
    if hasattr(os, "posix_spawn"):
        monkeypatch.setattr(os, "posix_spawn", _deny)
    yield

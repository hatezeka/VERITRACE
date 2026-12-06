"""The CTI harness must never touch the network (extracted indicators are never resolved)."""
import socket

import pytest

from veritrace_d01.experiments import exp09
from veritrace_d01.experiments import registry


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("network access attempted")
    for name in ("socket", "create_connection", "getaddrinfo", "gethostbyname"):
        monkeypatch.setattr(socket, name, refuse)
    yield


def test_cti_generation_and_scoring_offline(no_network):
    exp = registry.get("EXP-09")
    cases = exp.generate(11, {"normalizeCases": 30, "groups": 3, "k": 5})
    for c in cases:
        ok, _ = exp.compare(c, exp09.reference_sut(c.input))
        assert ok
    assert exp.oracle_self_check()


def test_guard_actually_blocks(no_network):
    with pytest.raises(AssertionError, match="network"):
        socket.getaddrinfo("example.com", 80)

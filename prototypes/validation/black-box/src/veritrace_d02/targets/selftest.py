"""Harness self-test targets (HARNESS_SELFTEST). Each misbehaves in one controlled way so the
evaluator's timeout, resource, crash, protocol and network guards can be checked. They never
touch anything outside their own process and temporary working directory."""
from __future__ import annotations

import os
import sys
import time

from .common import Base


class Echo(Base):
    TARGET_ID = "selftest-echo"

    def op_echo(self, p, m):
        return {"echo": p}


class Hang(Base):
    def op_echo(self, p, m):
        time.sleep(3600)


class Spin(Base):
    def op_echo(self, p, m):
        while True:
            pass


class Alloc(Base):
    def op_echo(self, p, m):
        chunks = []
        while True:
            chunks.append(bytearray(64 * 1024 * 1024))


class Huge(Base):
    def op_echo(self, p, m):
        return {"blob": "x" * (2 * 1024 * 1024)}


class Crash(Base):
    def op_echo(self, p, m):
        os.abort()


class Exit(Base):
    def op_echo(self, p, m):
        os._exit(3)


class Raises(Base):
    def op_echo(self, p, m):
        raise ValueError("deliberate")


class NoisyStdout(Base):
    """Prints to stdout; the worker must keep the protocol channel clean."""

    def op_echo(self, p, m):
        print("noise on stdout")
        sys.stdout.flush()
        return {"echo": p}


class NetworkAttempt(Base):
    """Attempts a connection to a TEST-NET-1 documentation address (never routed); must be refused in-process."""

    def op_echo(self, p, m):
        import socket  # noqa: PLC0415

        socket.create_connection(("192.0.2.1", 9), timeout=0.5)
        return {"connected": True}


class BadBeginCase(Base):
    def setup(self):
        raise RuntimeError("deliberate setup failure")

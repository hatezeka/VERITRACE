"""Minimal HTTP client for the product API and the labelled TEST DOUBLE control port (black-box only)."""
from __future__ import annotations

import http.client
import json
import time
from dataclasses import dataclass


@dataclass
class Resp:
    status: int
    body: bytes
    headers: dict
    ms: float

    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return None


class Client:
    def __init__(self, host="127.0.0.1", port=8780, timeout=60):
        self.host, self.port, self.timeout = host, port, timeout

    def raw(self, method: str, path: str, *, token=None, body: bytes | None = None, headers=None) -> Resp:
        h = {"Host": "127.0.0.1"}
        if token:
            h["Authorization"] = "Bearer " + token
        h.update(headers or {})
        t0 = time.perf_counter()
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.request(method, path, body=body, headers=h)
            r = conn.getresponse()
            data = r.read()
            return Resp(r.status, data, {k.lower(): v for k, v in r.getheaders()}, (time.perf_counter() - t0) * 1e3)
        finally:
            conn.close()

    def call(self, method, path, token=None, js=None, headers=None) -> Resp:
        hdr = dict(headers or {})
        body = None
        if js is not None:
            body = json.dumps(js).encode()
            hdr.setdefault("Content-Type", "application/json")
        return self.raw(method, path, token=token, body=body, headers=hdr)

    def login(self, creds: dict, tenant: str, user: str) -> str:
        pw = creds["tenants"][tenant]["principals"][user]["password"]
        r = self.call("POST", "/api/v1/auth/login", js={"tenant": tenant, "username": user, "password": pw})
        if r.status != 200:
            raise RuntimeError(f"login {tenant}/{user} -> {r.status}")
        return r.json()["token"]

    def wait(self, fn, pred, timeout=60.0, interval=0.25):
        t0 = time.monotonic()
        v = fn()
        while not pred(v) and time.monotonic() - t0 < timeout:
            time.sleep(interval)
            v = fn()
        return v


class DoubleControl:
    """The labelled TEST DOUBLE's fault and request-count control port. Never a genuine service."""

    def __init__(self, port=26061):
        self.c = Client(port=port, timeout=10)

    def fault(self, mode: str, sleep: float = 0.0) -> int:
        return self.c.call("POST", "/__double/fault", js={"mode": mode, "sleep": sleep}).status

    def counts(self) -> dict:
        r = self.c.call("GET", "/__double/requests")
        d = r.json() or {}
        return {k: d.get(k) for k in ("tar_posts", "tar_puts", "transactions")}

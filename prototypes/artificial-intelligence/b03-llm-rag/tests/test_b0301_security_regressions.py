"""B03.01 security regressions: D-B03-02 (redirects) and the M09 citation-boundary gap."""
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from helpers import auth, raw_doc, store_of
from veritrace_b03.context import build_context
from veritrace_b03.contracts import AnalysisLimits, CitationStatus
from veritrace_b03.output_schema import CitationRef
from veritrace_b03.providers import (
    GenerationRequest,
    LoopbackHTTPProvider,
    ModelIdentity,
    ProviderError,
    ProviderErrorCode,
    invoke_bounded,
    loopback_opener,
)
from veritrace_b03.retrieval import LexicalRetriever
from veritrace_b03.verification import verify_citation

GENUINE = ModelIdentity("local", "declared-model", "1", "declared", "loopback", "local only", simulated=False, context_limit_chars=10_000)
REQ = GenerationRequest(({"role": "system", "content": "s"}, {"role": "user", "content": "u"}))
REDIRECT_CODES = [301, 302, 303, 307, 308]


def _serve(handler_cls):
    srv = HTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class _Trap(BaseHTTPRequestHandler):
    """A loopback 'destination' that records any request it receives."""

    hits: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        _Trap.hits.append(("GET", self.path))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"data": [{"id": "declared-model"}], "choices": [{"message": {"content": "{}"}}]}).encode())

    def do_POST(self):
        _Trap.hits.append(("POST", self.path))
        self.do_GET()


def _redirector(code: int, location: str):
    class _R(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _redirect(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n:
                self.rfile.read(n)
            self.send_response(code)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = _redirect
        do_POST = _redirect

    return _R


@pytest.mark.parametrize("code", REDIRECT_CODES)
def test_redirect_to_loopback_destination_is_never_followed(code):
    trap = _serve(_Trap)
    _Trap.hits.clear()
    dest = f"http://127.0.0.1:{trap.server_address[1]}/elsewhere"
    red = _serve(_redirector(code, dest))
    try:
        p = LoopbackHTTPProvider(f"http://127.0.0.1:{red.server_address[1]}", GENUINE)
        assert p.available() == (False, "REDIRECT_REFUSED")
        with pytest.raises(ProviderError) as e:
            p._generate(REQ)
        assert e.value.code == ProviderErrorCode.PROVIDER_ERROR and "REDIRECT_REFUSED" in str(e.value)
        assert _Trap.hits == []
    finally:
        red.shutdown()
        trap.shutdown()


@pytest.mark.parametrize("code", REDIRECT_CODES)
def test_redirect_to_external_host_is_never_contacted(code, monkeypatch):
    red = _serve(_redirector(code, "http://198.51.100.9/exfil"))
    attempts: list = []
    guarded = socket.socket.connect

    def spy(self, address):
        attempts.append(address)
        return guarded(self, address)

    monkeypatch.setattr(socket.socket, "connect", spy)
    try:
        p = LoopbackHTTPProvider(f"http://127.0.0.1:{red.server_address[1]}", GENUINE)
        assert p.available() == (False, "REDIRECT_REFUSED")
        with pytest.raises(ProviderError):
            p._generate(REQ)
    finally:
        red.shutdown()
    assert attempts and all(a[0] == "127.0.0.1" for a in attempts)


def test_opener_ignores_environment_proxies_and_refuses_redirects(monkeypatch):
    import urllib.request

    for var in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy"):
        monkeypatch.setenv(var, "http://198.51.100.1:3128")
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    op = loopback_opener()
    proxies = [h for h in op.handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert all(h.proxies == {} for h in proxies)
    assert not any(hasattr(h, "http_open") and isinstance(h, urllib.request.ProxyHandler) for h in op.handlers)
    assert "http" not in getattr(op, "handle_open", {}) or all(not isinstance(h, urllib.request.ProxyHandler) for h in op.handle_open["http"])
    redirects = [h for h in op.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
    assert len(redirects) == 1 and type(redirects[0]) is not urllib.request.HTTPRedirectHandler


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:8080",  # names are refused (no hosts-file resolution)
        "http://127.0.0.1",  # port required
        "http://127.0.0.1:8080/v1",  # path not allowed
        "http://127.0.0.1:8080/?x=1",
        "http://127.0.0.1:8080/#f",
        "http://127.0.0.1:99999",  # invalid port
        "http://0.0.0.0:8080",
        "http://169.254.169.254:80",
    ],
)
def test_strict_loopback_validation(url):
    with pytest.raises(ProviderError):
        LoopbackHTTPProvider(url, GENUINE)


@pytest.mark.parametrize("url", ["http://127.0.0.1:8080", "http://127.0.0.2:1/", "http://[::1]:8080"])
def test_loopback_literals_accepted(url):
    assert LoopbackHTTPProvider(url, GENUINE).base_url.startswith("http://")


class _Odd(BaseHTTPRequestHandler):
    payload = b"[]"

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(_Odd.payload)

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.do_GET()


@pytest.mark.parametrize("payload", [b"[]", b'{"data": 5}', b"not json", b'{"choices": "x"}'])
def test_malformed_responses_are_safe(payload):
    _Odd.payload = payload
    srv = _serve(_Odd)
    try:
        p = LoopbackHTTPProvider(f"http://127.0.0.1:{srv.server_address[1]}", GENUINE)
        assert p.available()[0] is False
        with pytest.raises(ProviderError) as e:
            p._generate(REQ)
        assert e.value.code == ProviderErrorCode.PROVIDER_ERROR
    finally:
        srv.shutdown()


def test_response_read_is_bounded():
    _Odd.payload = json.dumps({"data": [{"id": "declared-model"}], "choices": [{"message": {"content": "x" * 200_000}}]}).encode()
    srv = _serve(_Odd)
    try:
        p = LoopbackHTTPProvider(f"http://127.0.0.1:{srv.server_address[1]}", GENUINE)
        with pytest.raises(ProviderError) as e:  # truncated body cannot parse
            p._generate(GenerationRequest(REQ.messages, max_output_chars=100))
        assert e.value.code == ProviderErrorCode.PROVIDER_ERROR
    finally:
        srv.shutdown()


def test_timeout_against_stalled_loopback_server():
    class _Slow(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"data": [{"id": "declared-model"}]}).encode())

        def do_POST(self):
            import time

            time.sleep(1.0)

    srv = _serve(_Slow)
    try:
        p = LoopbackHTTPProvider(f"http://127.0.0.1:{srv.server_address[1]}", GENUINE)
        with pytest.raises(ProviderError) as e:
            invoke_bounded(p, REQ, 0.2)
        assert e.value.code == ProviderErrorCode.TIMEOUT
    finally:
        srv.shutdown()


# ---- M09: a declared span must agree with the quote (kills the surviving mutant) ----


def _ctx():
    a = auth()
    store = store_of(raw_doc("d1"))
    r = LexicalRetriever(store, AnalysisLimits())
    r.build()
    res = r.search(a, "Which host contacted 192.0.2.7?")
    return a, store, build_context("q", res.hits, a, (), AnalysisLimits())


@pytest.mark.parametrize("delta", [-4, -1, 1, 3])
def test_declared_end_inconsistent_with_quote_is_rejected(delta):
    a, store, ctx = _ctx()
    b = ctx.blocks[0]
    ch = b.hit.chunk
    q = "contacted 192.0.2.7"
    s = ch.text.find(q)
    ok = CitationRef(b.label, ch.chunk_id, ch.document_id, ch.document_version, q, s, s + len(q))
    assert verify_citation(ok, ctx, store, a).status is CitationStatus.VALID
    bad = CitationRef(b.label, ch.chunk_id, ch.document_id, ch.document_version, q, s, s + len(q) + delta)
    assert verify_citation(bad, ctx, store, a).status in (CitationStatus.QUOTE_MISMATCH, CitationStatus.SPAN_OUT_OF_RANGE)

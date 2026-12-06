import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from veritrace_b03.providers import (
    GenerationRequest,
    LoopbackHTTPProvider,
    ModelIdentity,
    ProviderError,
    ProviderErrorCode,
    ScriptedTestProvider,
    UnavailableProvider,
    invoke_bounded,
)

REQ = GenerationRequest(({"role": "system", "content": "s"}, {"role": "user", "content": "u"}))
GENUINE = ModelIdentity("local", "declared-model", "1", "declared", "loopback", "local only", simulated=False, context_limit_chars=10_000)


def test_unavailable_provider():
    with pytest.raises(ProviderError) as e:
        invoke_bounded(UnavailableProvider(), REQ, 1)
    assert e.value.code == ProviderErrorCode.UNAVAILABLE
    assert UnavailableProvider().identity().simulated is False


def test_scripted_provider_is_labelled_simulated_and_records_calls():
    p = ScriptedTestProvider(["one", "two"])
    assert invoke_bounded(p, REQ, 1).text == "one"
    r = invoke_bounded(p, REQ, 1)
    assert r.text == "two" and r.identity.simulated is True
    assert invoke_bounded(p, REQ, 1).text == "two"
    assert len(p.calls) == 3
    assert invoke_bounded(ScriptedTestProvider(lambda req: req.messages[1]["content"]), REQ, 1).text == "u"


def test_timeout():
    with pytest.raises(ProviderError) as e:
        invoke_bounded(ScriptedTestProvider("x", delay_seconds=0.5), REQ, 0.05)
    assert e.value.code == ProviderErrorCode.TIMEOUT


@pytest.mark.parametrize(
    "req,code",
    [
        (GenerationRequest(()), ProviderErrorCode.REQUEST_INVALID),
        (GenerationRequest(({"role": "user", "content": "u"},)), ProviderErrorCode.REQUEST_INVALID),
        (GenerationRequest(({"role": "system", "content": "s"}, {"role": "tool", "content": "x"})), ProviderErrorCode.REQUEST_INVALID),
        (GenerationRequest(({"role": "system", "content": "s", "x": 1},)), ProviderErrorCode.REQUEST_INVALID),
        (GenerationRequest(({"role": "system", "content": "s"},), temperature=5), ProviderErrorCode.REQUEST_INVALID),
        (GenerationRequest(({"role": "system", "content": "s" * 300},)), ProviderErrorCode.CONTEXT_LIMIT),
    ],
)
def test_request_validation(req, code):
    with pytest.raises(ProviderError) as e:
        invoke_bounded(ScriptedTestProvider("x", context_limit_chars=200), req, 1)
    assert e.value.code == code


def test_unsupported_json_mode():
    with pytest.raises(ProviderError) as e:
        invoke_bounded(ScriptedTestProvider("x", supports_json=False), REQ, 1)
    assert e.value.code == ProviderErrorCode.UNSUPPORTED


def test_provider_exceptions_normalized_and_output_bounded():
    with pytest.raises(ProviderError) as e:
        invoke_bounded(ScriptedTestProvider(KeyError("secret-detail")), REQ, 1)
    assert e.value.code == ProviderErrorCode.PROVIDER_ERROR and "secret-detail" not in str(e.value)
    with pytest.raises(ProviderError) as e:
        invoke_bounded(ScriptedTestProvider(ProviderError(ProviderErrorCode.UNAVAILABLE, "down")), REQ, 1)
    assert e.value.code == ProviderErrorCode.UNAVAILABLE
    with pytest.raises(ProviderError) as e:
        invoke_bounded(ScriptedTestProvider("x" * 50), GenerationRequest(REQ.messages, max_output_chars=10), 1)
    assert e.value.code == ProviderErrorCode.OUTPUT_TOO_LARGE
    with pytest.raises(ProviderError) as e:
        invoke_bounded(ScriptedTestProvider(lambda r: 5), REQ, 1)  # type: ignore[arg-type,return-value]
    assert e.value.code == ProviderErrorCode.PROVIDER_ERROR


@pytest.mark.parametrize("url", ["https://127.0.0.1:8080", "http://api.example.com", "http://10.0.0.1", "http://u:p@127.0.0.1", "ftp://localhost"])
def test_loopback_provider_refuses_non_loopback(url):
    with pytest.raises(ProviderError):
        LoopbackHTTPProvider(url, GENUINE)


def test_loopback_provider_refuses_simulated_identity():
    with pytest.raises(ProviderError):
        LoopbackHTTPProvider("http://127.0.0.1:1", ModelIdentity("x", "y", "1", "l", "h", "d", simulated=True, context_limit_chars=1))


class _Handler(BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *a):  # silence
        pass

    def do_GET(self):
        body = json.dumps({"data": [{"id": "declared-model"}]}).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers["Content-Length"])
        req = json.loads(self.rfile.read(n))
        _Handler.seen.append((dict(self.headers), req))
        if req["messages"][1]["content"] == "fail":
            self.send_response(500)
            self.end_headers()
            return
        body = json.dumps({"choices": [{"message": {"content": "{\"ok\": true}"}}]}).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)


def test_loopback_provider_against_local_http_test_double():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        p = LoopbackHTTPProvider(url, GENUINE)
        assert p.available() == (True, "LOOPBACK_ENDPOINT")
        r = invoke_bounded(p, REQ, 5)
        assert r.text == '{"ok": true}'
        headers, req = _Handler.seen[-1]
        assert "Authorization" not in headers and req["model"] == "declared-model" and req["temperature"] == 0.0
        with pytest.raises(ProviderError) as e:
            invoke_bounded(p, GenerationRequest(({"role": "system", "content": "s"}, {"role": "user", "content": "fail"})), 5)
        assert e.value.code == ProviderErrorCode.PROVIDER_ERROR
        other = LoopbackHTTPProvider(url, ModelIdentity("local", "other-model", "1", "l", "h", "d", simulated=False, context_limit_chars=10))
        assert other.available() == (False, "DECLARED_MODEL_NOT_SERVED")
    finally:
        srv.shutdown()
    assert LoopbackHTTPProvider("http://127.0.0.1:9", GENUINE).available()[0] is False

"""B03.01 loopback adapter options (JSON mode, model directive, empty reasoning block)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from veritrace_b03.providers import GenerationRequest, LoopbackHTTPProvider, ModelIdentity, ProviderError, strip_empty_think

GENUINE = ModelIdentity("local", "m", "1", "Apache-2.0", "loopback", "synthetic only", simulated=False, context_limit_chars=10_000,
                        repository="org/repo", revision="abc", file_name="f.gguf", file_sha256="0" * 64, runtime="test")
REQ = GenerationRequest(({"role": "system", "content": "SYS"}, {"role": "user", "content": "U"}))


class _H(BaseHTTPRequestHandler):
    reply = "{}"
    seen: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        _H.seen.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"choices": [{"message": {"content": _H.reply}}]}).encode())


@pytest.fixture()
def server():
    s = HTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_address[1]}"
    s.shutdown()


def test_prompt_mode_directive_and_think_strip(server):
    _H.seen.clear()
    _H.reply = "<think>\n\n</think>\n\n{\"a\": 1}"
    p = LoopbackHTTPProvider(server, GENUINE, json_mode="prompt", system_directive="/no_think", strip_empty_think_block=True)
    assert p._generate(REQ) == '{"a": 1}'
    sent = _H.seen[-1]
    assert "response_format" not in sent
    assert sent["messages"][0]["content"] == "SYS\n/no_think" and sent["messages"][1]["content"] == "U"
    assert REQ.messages[0]["content"] == "SYS"  # request object not mutated
    assert p.adapter_options() == {"jsonMode": "prompt", "systemDirective": "/no_think", "stripEmptyThinkBlock": True}


def test_default_mode_is_original_grammar_behaviour(server):
    _H.seen.clear()
    _H.reply = "<think>\n</think>{}"
    p = LoopbackHTTPProvider(server, GENUINE)
    assert p._generate(REQ) == "<think>\n</think>{}"  # untouched by default
    assert _H.seen[-1]["response_format"] == {"type": "json_object"}


@pytest.mark.parametrize("text,out", [("<think></think>{}", "{}"), ("  <think>\n \n</think>\n{}", "{}"), ("{}", "{}"), ("```json\n{}\n```", "```json\n{}\n```")])
def test_strip_empty_think(text, out):
    assert strip_empty_think(text) == out


@pytest.mark.parametrize("text", ["<think>reasoning</think>{}", "{} <think>", "</think>{}", "<think>\nstep 1\n</think>\n{}"])
def test_non_empty_or_stray_reasoning_refused(text):
    with pytest.raises(ProviderError):
        strip_empty_think(text)


@pytest.mark.parametrize("kw", [{"json_mode": "free"}, {"system_directive": "a\nb"}, {"system_directive": "x" * 65}])
def test_adapter_option_validation(kw):
    with pytest.raises(ProviderError):
        LoopbackHTTPProvider("http://127.0.0.1:1", GENUINE, **kw)


def test_identity_records_pinned_artifact():
    d = GENUINE.to_dict()
    assert d["revision"] == "abc" and d["file_sha256"] == "0" * 64 and d["simulated"] is False

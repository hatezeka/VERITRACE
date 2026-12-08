"""Model provider abstraction (M20 prototype).

No genuine LLM is available or authorized in the B03 environment (PD-06 /
PD-07 unresolved). Three providers exist:

* ``UnavailableProvider`` - the default; always reports MODEL_UNAVAILABLE.
* ``ScriptedTestProvider`` - a deterministic TEST DOUBLE for software and
  failure-path tests only. Its outputs are labelled ``simulated=True`` and
  must never be reported as model performance.
* ``LoopbackHTTPProvider`` - an adapter for an OpenAI-compatible chat
  completion server on the loopback interface (e.g. a future locally hosted,
  licence-verified model). It refuses non-loopback hosts, never follows
  HTTP redirects (D-B03-02) and sends no credentials.

The model never receives tools, credentials or an executor.
"""
from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence


class ProviderErrorCode:
    UNAVAILABLE = "MODEL_UNAVAILABLE"
    TIMEOUT = "MODEL_TIMEOUT"
    REQUEST_INVALID = "MODEL_REQUEST_INVALID"
    CONTEXT_LIMIT = "MODEL_CONTEXT_LIMIT_EXCEEDED"
    UNSUPPORTED = "MODEL_UNSUPPORTED_OPERATION"
    PROVIDER_ERROR = "MODEL_PROVIDER_ERROR"
    OUTPUT_TOO_LARGE = "MODEL_OUTPUT_TOO_LARGE"


class ProviderError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class ModelIdentity:
    provider: str
    model_id: str
    model_version: str
    licence: str
    hosting: str
    data_processing_scope: str
    simulated: bool
    context_limit_chars: int
    supports_json: bool = True
    # B03.01 pinned-artifact fields (empty for test doubles and the unavailable provider)
    repository: str = ""
    revision: str = ""
    file_name: str = ""
    file_sha256: str = ""
    runtime: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class GenerationRequest:
    messages: tuple[dict[str, str], ...]
    max_output_chars: int = 16_000
    temperature: float = 0.0
    seed: int | None = 0
    response_format: str = "json_object"

    def total_chars(self) -> int:
        return sum(len(m["content"]) for m in self.messages)

    def validate(self, identity: ModelIdentity) -> None:
        if not self.messages:
            raise ProviderError(ProviderErrorCode.REQUEST_INVALID, "no messages")
        for m in self.messages:
            if set(m) != {"role", "content"} or m["role"] not in ("system", "user") or not isinstance(m["content"], str):
                raise ProviderError(ProviderErrorCode.REQUEST_INVALID, "message shape")
        if self.messages[0]["role"] != "system":
            raise ProviderError(ProviderErrorCode.REQUEST_INVALID, "first message must be system")
        if not 0.0 <= self.temperature <= 2.0 or self.max_output_chars <= 0:
            raise ProviderError(ProviderErrorCode.REQUEST_INVALID, "parameters")
        if self.response_format == "json_object" and not identity.supports_json:
            raise ProviderError(ProviderErrorCode.UNSUPPORTED, "structured JSON output unsupported")
        if self.total_chars() > identity.context_limit_chars:
            raise ProviderError(ProviderErrorCode.CONTEXT_LIMIT, f"{self.total_chars()} > {identity.context_limit_chars}")

    def parameters(self) -> dict[str, Any]:
        return {
            "maxOutputChars": self.max_output_chars,
            "temperature": self.temperature,
            "seed": self.seed,
            "responseFormat": self.response_format,
        }


@dataclass(frozen=True)
class GenerationResponse:
    text: str
    identity: ModelIdentity
    latency_seconds: float
    metadata: dict[str, Any] = field(default_factory=dict)


class ModelProvider:
    def identity(self) -> ModelIdentity:  # pragma: no cover - interface
        raise NotImplementedError

    def available(self) -> tuple[bool, str]:  # pragma: no cover - interface
        raise NotImplementedError

    def _generate(self, request: GenerationRequest) -> str:  # pragma: no cover - interface
        raise NotImplementedError


def invoke_bounded(provider: ModelProvider, request: GenerationRequest, timeout_seconds: float) -> GenerationResponse:
    """Validate, then run one generation with a wall-clock bound.

    The call runs in a daemon worker thread; on timeout the result is
    discarded (a Python thread cannot be force-killed, which is documented as
    a limitation; real deployments must enforce timeouts at the provider).
    """

    ok, reason = provider.available()
    identity = provider.identity()
    if not ok:
        raise ProviderError(ProviderErrorCode.UNAVAILABLE, reason)
    request.validate(identity)
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["text"] = provider._generate(request)
        except ProviderError as exc:
            box["error"] = exc
        except Exception as exc:  # normalized; never propagate raw provider errors
            box["error"] = ProviderError(ProviderErrorCode.PROVIDER_ERROR, type(exc).__name__)

    t0 = time.perf_counter()
    worker = threading.Thread(target=run, daemon=True, name="b03-model-call")
    worker.start()
    worker.join(timeout_seconds)
    elapsed = time.perf_counter() - t0
    if worker.is_alive():
        raise ProviderError(ProviderErrorCode.TIMEOUT, f">{timeout_seconds}s")
    if "error" in box:
        raise box["error"]
    text = box.get("text")
    if not isinstance(text, str):
        raise ProviderError(ProviderErrorCode.PROVIDER_ERROR, "non-text response")
    if len(text) > request.max_output_chars:
        raise ProviderError(ProviderErrorCode.OUTPUT_TOO_LARGE, f"{len(text)} chars")
    return GenerationResponse(text, identity, elapsed)


class UnavailableProvider(ModelProvider):
    """Default provider: no authorized model exists (PD-06/PD-07 unresolved)."""

    def __init__(self, reason: str = "NO_AUTHORIZED_MODEL_PD06_PD07_UNRESOLVED") -> None:
        self.reason = reason

    def identity(self) -> ModelIdentity:
        return ModelIdentity("none", "none", "none", "n/a", "none", "none", simulated=False, context_limit_chars=0)

    def available(self) -> tuple[bool, str]:
        return False, self.reason

    def _generate(self, request: GenerationRequest) -> str:
        raise ProviderError(ProviderErrorCode.UNAVAILABLE, self.reason)


Script = str | Callable[[GenerationRequest], str] | BaseException


class ScriptedTestProvider(ModelProvider):
    """Deterministic TEST DOUBLE. Not a language model. Outputs are simulated."""

    def __init__(
        self,
        script: Sequence[Script] | Script,
        *,
        delay_seconds: float = 0.0,
        context_limit_chars: int = 200_000,
        supports_json: bool = True,
    ) -> None:
        self._script = list(script) if isinstance(script, (list, tuple)) else [script]
        self.delay_seconds = delay_seconds
        self.calls: list[GenerationRequest] = []
        self._identity = ModelIdentity(
            provider="b03-test-double",
            model_id="scripted-test-provider",
            model_version="1",
            licence="project test code",
            hosting="in-process",
            data_processing_scope="in-process synthetic fixtures only",
            simulated=True,
            context_limit_chars=context_limit_chars,
            supports_json=supports_json,
        )

    def identity(self) -> ModelIdentity:
        return self._identity

    def available(self) -> tuple[bool, str]:
        return True, "TEST_DOUBLE"

    def _generate(self, request: GenerationRequest) -> str:
        self.calls.append(request)
        item = self._script[min(len(self.calls) - 1, len(self._script) - 1)]
        if self.delay_seconds:
            time.sleep(self.delay_seconds)
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            return item(request)
        return item


def _is_loopback(url: str) -> bool:
    """Strict endpoint check: ``http://<loopback IP literal>:<port>`` with no path tricks.

    Host names (including ``localhost``) are refused so that name resolution
    cannot redirect traffic; user info, query strings and fragments are refused.
    """
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "http" or parsed.username or parsed.password or parsed.query or parsed.fragment:
        return False
    if port is None or parsed.path not in ("", "/"):
        return False
    try:
        return ipaddress.ip_address(parsed.hostname or "").is_loopback
    except ValueError:
        return False


class RedirectRefused(Exception):
    """Raised instead of following any HTTP redirect (D-B03-02)."""

    def __init__(self, code: int) -> None:
        super().__init__(f"HTTP {code} redirect refused")
        self.code = code


def loopback_opener():  # type: ignore[no-untyped-def]
    """urllib opener with proxies disabled and every redirect refused.

    ``redirect_request`` is consulted for 301, 302, 303, 307 and 308 before any
    request to the new location is built, so the destination is never contacted.
    """
    import urllib.request

    class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
            raise RedirectRefused(code)

    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _RefuseRedirects())


class LoopbackHTTPProvider(ModelProvider):
    """OpenAI-compatible ``/v1/chat/completions`` adapter restricted to loopback.

    Model identity, licence and hosting must be declared by the operator and
    are recorded verbatim; the adapter cannot verify them. No API key header is
    ever sent. Proxies are bypassed so data cannot leave the host.
    """

    JSON_MODES = ("grammar", "prompt", "schema")  # "schema": B03.01 correction, schema-constrained decoding

    def __init__(
        self,
        base_url: str,
        identity: ModelIdentity,
        *,
        http_timeout: float = 60.0,
        json_mode: str = "grammar",
        system_directive: str = "",
        strip_empty_think_block: bool = False,
    ) -> None:
        if not _is_loopback(base_url):
            raise ProviderError(ProviderErrorCode.REQUEST_INVALID, "only http loopback endpoints are permitted")
        if identity.simulated:
            raise ProviderError(ProviderErrorCode.REQUEST_INVALID, "identity must describe a genuine model")
        if json_mode not in self.JSON_MODES or len(system_directive) > 64 or "\n" in system_directive:
            raise ProviderError(ProviderErrorCode.REQUEST_INVALID, "adapter options")
        self.base_url = base_url.rstrip("/")
        self._identity = identity
        self.http_timeout = http_timeout
        self.json_mode = json_mode
        self.system_directive = system_directive
        self.strip_empty_think_block = strip_empty_think_block

    def adapter_options(self) -> dict[str, Any]:
        return {"jsonMode": self.json_mode, "systemDirective": self.system_directive, "stripEmptyThinkBlock": self.strip_empty_think_block}

    def identity(self) -> ModelIdentity:
        return self._identity

    def _opener(self):  # type: ignore[no-untyped-def]
        return loopback_opener()

    def available(self) -> tuple[bool, str]:
        import urllib.error

        try:
            with self._opener().open(self.base_url + "/v1/models", timeout=2.0) as resp:
                body = json.loads(resp.read(65536).decode("utf-8"))
        except RedirectRefused:
            return False, "REDIRECT_REFUSED"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return False, f"ENDPOINT_UNREACHABLE:{type(exc).__name__}"
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, list):
            return False, "MALFORMED_MODEL_LIST"
        ids = {m.get("id") for m in data if isinstance(m, dict)}
        if self._identity.model_id not in ids:
            return False, "DECLARED_MODEL_NOT_SERVED"
        return True, "LOOPBACK_ENDPOINT"

    def _generate(self, request: GenerationRequest) -> str:
        import urllib.error
        import urllib.request

        messages = [dict(m) for m in request.messages]
        if self.system_directive:
            # Model-control directive appended to the fixed system text (e.g. Qwen3 "/no_think");
            # it is recorded in adapter_options() and never derived from evidence.
            messages[0]["content"] = messages[0]["content"] + "\n" + self.system_directive
        payload: dict[str, Any] = {
            "model": self._identity.model_id,
            "messages": messages,
            "temperature": request.temperature,
            "seed": request.seed,
            "max_tokens": max(1, request.max_output_chars // 3),
        }
        if self.json_mode == "grammar":
            payload["response_format"] = {"type": "json_object"}
        elif self.json_mode == "schema":
            from .output_schema import model_output_json_schema

            # Constrains decoding only; the strict validator still decides acceptance.
            payload["response_format"] = {"type": "json_object", "schema": model_output_json_schema()}
        req = urllib.request.Request(
            self.base_url + "/v1/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener().open(req, timeout=self.http_timeout) as resp:
                raw = resp.read(request.max_output_chars * 4 + 65536)
        except RedirectRefused as exc:
            raise ProviderError(ProviderErrorCode.PROVIDER_ERROR, f"REDIRECT_REFUSED {exc.code}") from None
        except urllib.error.HTTPError as exc:
            raise ProviderError(ProviderErrorCode.PROVIDER_ERROR, f"HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError) as exc:
            raise ProviderError(ProviderErrorCode.UNAVAILABLE, type(exc).__name__) from None
        try:
            body = json.loads(raw.decode("utf-8"))
            content = body["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            raise ProviderError(ProviderErrorCode.PROVIDER_ERROR, "unexpected response envelope") from None
        if not isinstance(content, str):
            raise ProviderError(ProviderErrorCode.PROVIDER_ERROR, "content not text")
        if self.strip_empty_think_block:
            content = strip_empty_think(content)
        return content


_EMPTY_THINK = re.compile(r"\A\s*<think>\s*</think>\s*")


def strip_empty_think(content: str) -> str:
    """Remove a leading *empty* reasoning block; a non-empty one is refused.

    B03 neither requires nor exposes model reasoning. A non-empty block is a
    provider error rather than something to parse around.
    """
    m = _EMPTY_THINK.match(content)
    if m:
        return content[m.end() :]
    if "<think>" in content or "</think>" in content:
        raise ProviderError(ProviderErrorCode.PROVIDER_ERROR, "NON_EMPTY_REASONING_BLOCK_REFUSED")
    return content

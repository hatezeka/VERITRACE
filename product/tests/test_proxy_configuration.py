"""The launcher uses the socket peer as the client address."""

import ast
import os
from pathlib import Path

import uvicorn
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware


def test_launchers_disable_proxy_header_middleware():
    product = Path(__file__).resolve().parents[1]
    launchers = [product / "src/veritrace/cli.py"]
    qualified = os.environ.get("VERITRACE_QUALIFIED_F04_02_LAUNCHER")
    if qualified:
        launchers.append(Path(qualified))

    async def fixture_app(_scope, _receive, _send):
        raise AssertionError("The configuration check does not serve requests")

    for launcher in launchers:
        tree = ast.parse(launcher.read_bytes())
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                 and node.func.value.id == "uvicorn" and node.func.attr in ("Config", "run")]
        assert len(calls) == 1, launcher.name
        options = [ast.literal_eval(kw.value) for kw in calls[0].keywords if kw.arg == "proxy_headers"]
        assert options == [False], launcher.name
        config = uvicorn.Config(fixture_app, proxy_headers=options[0])
        config.load()
        assert not isinstance(config.loaded_app, ProxyHeadersMiddleware), launcher.name

"""Shared stdlib helpers for the VERITRACE cloud Compellio laboratory evaluator.

Runs inside the evaluator container on the internal lab network. No third-party
packages, no proxy, no host ports. Every exchange is appended to a JSONL evidence
file with exact request/response byte hashes so results can be re-derived.
"""
import datetime
import hashlib
import http.client as httpclient
import json
import math
import os
import re
import time
import uuid

EVIDENCE = os.environ.get("VT_EVIDENCE_DIR", "/evidence")
RPC = ("ethereum", 8545)
# Function selectors computed with `cast sig` from the pinned foundry image (see README).
SEL = {"getChecksum": "4c9c2757", "totalVersions": "0644f83a", "owner": "8da5cb5b", "dataUri": "262087af"}
EXCERPT = 1200


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


def sha(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


class Recorder:
    def __init__(self, name, run=None):
        self.run = run or str(uuid.uuid4())
        self.path = os.path.join(EVIDENCE, name)
        self.seq = 0

    def write(self, row):
        self.seq += 1
        row = dict(seq=self.seq, run=self.run, at=now(), **row)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
        return row


def http(rec, label, host, port, method, path, body=None, headers=None, timeout=180, experiment=None):
    """Exact-bytes HTTP exchange; returns dict(status, headers, body bytes, text, ms)."""
    if isinstance(body, str):
        body = body.encode("utf-8")
    hdrs = dict(headers or {})
    conn = httpclient.HTTPConnection(host, port, timeout=timeout)
    t0 = time.monotonic()
    error = None
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        status, rh = resp.status, {k.lower(): v for k, v in resp.getheaders()}
    except Exception as exc:  # transport failure is evidence too
        data, status, rh, error = b"", None, {}, f"{type(exc).__name__}: {exc}"
    finally:
        conn.close()
    ms = round((time.monotonic() - t0) * 1000, 1)
    text = data.decode("utf-8", errors="replace")
    rec.write({"kind": "http", "experiment": experiment, "label": label, "service": f"{host}:{port}",
               "method": method, "path": path, "requestHeaders": hdrs,
               "requestBytes": None if body is None else len(body),
               "requestSha256": None if body is None else sha(body),
               "requestExcerpt": None if body is None else body[:EXCERPT].decode("utf-8", "replace"),
               "status": status, "transportError": error, "responseHeaders": rh,
               "responseBytes": len(data), "responseSha256": sha(data),
               "responseExcerpt": text[:EXCERPT], "elapsedMs": ms})
    return {"status": status, "headers": rh, "body": data, "text": text, "ms": ms, "error": error}


def rpc(rec, label, method, params, experiment=None):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    r = http(rec, label, RPC[0], RPC[1], "POST", "/", payload, {"Content-Type": "application/json"},
             timeout=30, experiment=experiment)
    if r["status"] != 200:
        return {"error": r["error"] or r["status"]}
    return json.loads(r["text"])


def eth_call(rec, label, address, selector, arg=None, experiment=None):
    data = "0x" + SEL[selector] + ("" if arg is None else format(arg, "064x"))
    return rpc(rec, label, "eth_call", [{"to": address, "data": data}, "latest"], experiment)


def chain_view(rec, label, address, versions, experiment=None):
    """Independent reads of a TAR contract: code presence, owner, version count, checksums."""
    code = rpc(rec, label + "-code", "eth_getCode", [address, "latest"], experiment).get("result", "0x")
    total = eth_call(rec, label + "-total", address, "totalVersions", experiment=experiment).get("result")
    owner = eth_call(rec, label + "-owner", address, "owner", experiment=experiment).get("result")
    sums = []
    for v in range(versions):
        res = eth_call(rec, f"{label}-checksum-{v}", address, "getChecksum", v, experiment)
        sums.append(res.get("result") or res.get("error"))
    return {"codeBytes": (len(code) - 2) // 2, "codeSha256": sha(bytes.fromhex(code[2:])) if len(code) > 2 else None,
            "totalVersions": int(total, 16) if total else None,
            "owner": ("0x" + owner[-40:]) if owner else None, "checksums": sums}


def block_number(rec, label, experiment=None):
    res = rpc(rec, label, "eth_blockNumber", [], experiment)
    return int(res["result"], 16) if "result" in res else None


# ---------- RFC 8785 JSON Canonicalization Scheme (independent stdlib implementation) ----------

class JcsError(ValueError):
    pass


def _pairs(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise JcsError(f"duplicate member name {k!r}")
        seen.add(k)
    return dict(pairs)


def _const(name):
    raise JcsError(f"non-JSON number {name}")


def jcs_parse(text):
    value = json.loads(text, object_pairs_hook=_pairs, parse_constant=_const)
    _check_finite(value)
    return value


def _check_finite(v):
    if isinstance(v, float) and not math.isfinite(v):
        raise JcsError("number outside IEEE 754 finite range")
    if isinstance(v, dict):
        for x in v.values():
            _check_finite(x)
    if isinstance(v, list):
        for x in v:
            _check_finite(x)


def es_number(x):
    """ECMAScript Number::toString for finite doubles (RFC 8785 section 3.2.2.3)."""
    x = float(x)
    if not math.isfinite(x):
        raise JcsError("non-finite number")
    if x == 0:
        return "0"
    if x < 0:
        return "-" + es_number(-x)
    m = re.fullmatch(r"(\d+)(?:\.(\d+))?(?:e([+-]\d+))?", repr(x))
    whole, frac, exp = m.group(1), m.group(2) or "", int(m.group(3) or 0)
    raw = whole + frac
    lead = len(raw) - len(raw.lstrip("0"))
    digits = raw.lstrip("0").rstrip("0")
    n, k = len(whole) + exp - lead, len(digits)
    if k <= n <= 21:
        return digits + "0" * (n - k)
    if 0 < n <= 21:
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return "0." + "0" * (-n) + digits
    e = n - 1
    mant = digits if k == 1 else digits[0] + "." + digits[1:]
    return f"{mant}e{'+' if e >= 0 else '-'}{abs(e)}"


def jcs(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return es_number(v)
    if isinstance(v, str):
        try:
            v.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise JcsError("lone surrogate") from exc
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(v[k]) for k in keys) + "}"
    raise JcsError(f"unsupported type {type(v).__name__}")


def jcs_text(text):
    return jcs(jcs_parse(text))


def write_json(name, value):
    path = os.path.join(EVIDENCE, name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(value, fh, ensure_ascii=False, indent=2, sort_keys=False)
        fh.write("\n")
    return path

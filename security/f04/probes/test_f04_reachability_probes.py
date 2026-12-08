"""F04 reachability probes (observation only).

Each probe drives the product the way a remote client can (real uvicorn server, real PostgreSQL,
synthetic credentials) and RECORDS what happened. Probes do not assert that the product is secure or
insecure; the recorded observations are the evidence. Run against the baseline and against the patched
candidate with VT_PRODUCT_ROOT, and write the observations to $F04_PROBE_OUT.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

OBS: dict = {}
PW = "pw-{t}-{u}-0123456789"


def _call(base, method, path, body=None, ctype="application/json", token=None):
    h = {"Host": "127.0.0.1"}
    if ctype:
        h["Content-Type"] = ctype
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, data=body, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _code(body: bytes):
    try:
        return json.loads(body).get("error", {}).get("code")
    except Exception:  # noqa: BLE001
        return None


def test_probe_login_deeply_nested_json(http_app):
    payload = b"[" * 8000 + b"]" * 8000  # 16,000 bytes: inside the 16 KiB JSON body bound
    st, body = _call(http_app["base"], "POST", "/api/v1/auth/login", payload)
    OBS["P1_deep_nesting_login"] = {"status": st, "code": _code(body), "body_bytes": len(payload)}


def test_probe_login_duplicate_keys_accepted(http_app):
    t, u = "t-alpha", "auditor"
    raw = ('{"tenant":"t-bravo","tenant":"%s","username":"%s","password":"%s"}' % (t, u, PW.format(t=t, u=u))).encode()
    st, body = _call(http_app["base"], "POST", "/api/v1/auth/login", raw)
    OBS["P2_duplicate_keys_login"] = {"status": st, "code": _code(body),
                                      "authenticated_tenant": (json.loads(body).get("principal", {}).get("tenant")
                                                               if st == 200 else None)}


def test_probe_login_non_json_media_type(http_app):
    t, u = "t-alpha", "auditor"
    raw = json.dumps({"tenant": t, "username": u, "password": PW.format(t=t, u=u)}).encode()
    st, body = _call(http_app["base"], "POST", "/api/v1/auth/login", raw, ctype="text/plain")
    OBS["P3_text_plain_login"] = {"status": st, "code": _code(body)}


def test_probe_login_nonfinite_number(http_app):
    st, body = _call(http_app["base"], "POST", "/api/v1/auth/login", b'{"tenant":NaN,"username":"x","password":"y"}')
    OBS["P4_nan_login"] = {"status": st, "code": _code(body)}


def test_probe_concurrent_guessing_vs_throttle(http_app):
    """max_failures defaults to 5. Count how many wrong-password attempts are actually evaluated
    (401) rather than refused (429) when 20 arrive at once for one account."""
    t, u = "t-bravo", "auditor"  # bravo is not used by the other probes, so lockout does not interfere
    results: list[int] = []
    lock = threading.Lock()

    def one(i):
        raw = json.dumps({"tenant": t, "username": u, "password": f"wrong-password-{i:04d}"}).encode()
        st, _ = _call(http_app["base"], "POST", "/api/v1/auth/login", raw)
        with lock:
            results.append(st)

    ths = [threading.Thread(target=one, args=(i,)) for i in range(20)]
    for th in ths:
        th.start()
    for th in ths:
        th.join()
    OBS["P5_concurrent_guessing"] = {"attempts": 20, "max_failures_configured": 5,
                                     "evaluated_401": results.count(401), "refused_429": results.count(429),
                                     "other": sorted(s for s in results if s not in (401, 429))}


def test_probe_throttle_state_growth_unknown_usernames(lab_env, double):
    """Distinct unknown usernames, through the real IdentityService.login path."""
    import uuid as _uuid
    from veritrace.api import Services
    from vt_product_conftest import make_settings
    s = Services(make_settings(lab_env, double, login_max_failures=5))
    n = 40
    t0 = time.perf_counter()
    for i in range(n):
        try:
            s.identity.login("t-alpha", f"nobody-{_uuid.uuid4().hex}", "irrelevant-password", correlation_id="probe")
        except Exception:  # noqa: BLE001
            pass
    elapsed = time.perf_counter() - t0
    thr = s.identity._throttle
    size = len(getattr(thr, "failures", {})) if hasattr(thr, "failures") else thr.tracked_keys()
    s.db.close()
    OBS["P6_throttle_growth"] = {"distinct_unknown_usernames": n, "throttle_keys_retained": size,
                                 "seconds": round(elapsed, 2)}


def test_probe_password_hash_memory():
    """RSS growth of concurrent scrypt verifications as configured (n=2**15, r=8 -> 128*r*n bytes each).

    hashlib.scrypt releases the GIL, so concurrent unauthenticated logins verify in parallel."""
    import subprocess
    import sys
    from veritrace import identity
    script = (
        "import resource,sys,threading\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from veritrace import identity as i\n"
        "e = i.hash_password('probe-password-0123')\n"
        "hwm = lambda: int([l for l in open('/proc/self/status') if l.startswith('VmHWM')][0].split()[1])\n"
        "m1 = hwm()\n"
        "f = getattr(i, '_bounded_verify', i.verify_password)  # the function the login path calls\n"
        "ts = [threading.Thread(target=f, args=('probe-password-0123', e)) for _ in range(8)]\n"
        "[t.start() for t in ts]; [t.join() for t in ts]\n"
        "m2 = hwm()\n"
        "print(m1, m2)\n")
    src = str(Path(identity.__file__).resolve().parents[1])
    out = subprocess.run([sys.executable, "-c", script, src], capture_output=True, text=True, check=True).stdout
    m1, m2 = map(int, out.split())
    p = identity._SCRYPT
    bound = getattr(identity, "_HASH_SLOTS", None)
    OBS["P7_scrypt_memory"] = {"n": p["n"], "r": p["r"], "theoretical_bytes_each": 128 * p["r"] * p["n"],
                               "vmhwm_kib_after_one": m1, "vmhwm_kib_after_8_concurrent": m2,
                               "rss_growth_bytes_8_concurrent": (m2 - m1) * 1024,
                               "concurrency_bound": getattr(bound, "_value", None) if bound else None,
                               "starlette_default_threadpool_tokens": 40}


def test_zz_write_observations():
    out = os.environ.get("F04_PROBE_OUT")
    if out:
        Path(out).write_text(json.dumps(OBS, indent=2, sort_keys=True) + "\n")
    print(json.dumps(OBS, indent=2, sort_keys=True))

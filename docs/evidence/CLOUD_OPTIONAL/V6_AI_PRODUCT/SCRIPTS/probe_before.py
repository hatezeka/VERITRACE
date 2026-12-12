"""Probe the AI routes of a running lab: NLP extraction and ML inference as a human analyst would call them."""
import json, sys, urllib.request, urllib.error, hashlib
base = "http://127.0.0.1:8780"
creds = json.load(open(sys.argv[1]))
def call(method, path, tok=None, body=None, headers=None):
    h = {"Host": "127.0.0.1", **(headers or {})}
    if tok: h["Authorization"] = "Bearer " + tok
    if body is not None and not isinstance(body, bytes):
        body = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, data=body, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=60) as r: return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw.decode()[:200]
def login(user):
    p = creds["tenants"]["lab-alpha"]["principals"][user]["password"]
    s, b = call("POST", "/api/v1/auth/login", body={"tenant": "lab-alpha", "username": user, "password": p}); assert s == 200, b
    return b["token"]
fz, an = login("forensic"), login(sys.argv[2] if len(sys.argv) > 2 else "analyst")
text = (b"On 3 December the SOC observed host WS-17 connecting to 203.0.113.45 over port 4444. "
        b"The file invoice.exe with SHA-256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 "
        b"was dropped. CVE-2024-3400 was not used.\n")
s, b = call("POST", "/api/v1/evidence?source_id=ai-probe&media_type=text/plain", fz, text, {"Idempotency-Key": "ai-probe-nlp-0001"})
print("evidence upload:", s, b.get("evidence_id") if isinstance(b, dict) else b)
eid = b["evidence_id"]
print(json.dumps({"evidence_id": eid, "sha256": hashlib.sha256(text).hexdigest()}))
# --- NLP: is there a product route? ---
sha = hashlib.sha256(text).hexdigest()
for path in (f"/api/v1/ai/nlp/evidence/{eid}/extract", "/api/v1/ai/nlp/extract"):
    s, b = call("POST", path, fz, {"evidenceVersion": 1, "sha256": sha, "purpose": "probe", "caseId": "CASE-1"})
    print("NLP", path.replace(eid, "{id}"), "->", s, (b.get("error", {}).get("code") if isinstance(b, dict) else b))
# --- ML: inference on a JSON unit by an analyst ---
unit = {"schema": "veritrace.b01.unit.v1", "profile": "BGL",
        "events": [{"time": 1, "component": "probe", "level": "INFO", "message": "synthetic unit"}]}
raw = json.dumps(unit, indent=2).encode()
s, b = call("POST", "/api/v1/evidence?source_id=ai-probe&media_type=application/json", fz, raw, {"Idempotency-Key": "ai-probe-ml-0001"})
uid = b["evidence_id"]
s, b = call("POST", "/api/v1/ai/ml/models/b01-synthetic/1/infer", an,
            {"inputRefs": [{"evidenceId": uid, "evidenceVersion": 1}], "unit": unit})
print("ML infer ->", s, json.dumps(b)[:300])

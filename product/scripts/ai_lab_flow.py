"""Laboratory walk-through of NLP extraction and ML inference in the product (v6), over the HTTP API.

Every step uses synthetic data and the labelled laboratory; nothing here is genuine incident data.

    python3 scripts/ai_lab_flow.py CREDENTIALS_JSON MODEL_ID VERSION

Before it, register a SYNTHETIC candidate (it stays a CANDIDATE until two other people validate and approve it):

    python3 -m veritrace ai register-synthetic-model --tenant lab-alpha --submitted-by analyst

The flow shows refusals as well as results: a principal without the capability, a wrong digest, a direct approval of
a candidate, and the submitter approving their own model are all refused.
"""
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1] / "src"))
BASE = "http://127.0.0.1:8780"
print("LABORATORY · SYNTHETIC DATA · TEST DOUBLE REGISTRY")
creds = json.load(open(sys.argv[1]))["tenants"]["lab-alpha"]["principals"]
MODEL, VER = sys.argv[2], sys.argv[3]


def call(method, path, tok=None, body=None, headers=None):
    h = {"Host": "127.0.0.1", **(headers or {})}
    if tok:
        h["Authorization"] = "Bearer " + tok
    if body is not None and not isinstance(body, bytes):
        body = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=body, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw.decode()[:200]


def login(user):
    s, b = call("POST", "/api/v1/auth/login",
                body={"tenant": "lab-alpha", "username": user, "password": creds[user]["password"]})
    assert s == 200, (user, b)
    return b["token"]


def upload(tok, raw, media, key):
    s, b = call("POST", f"/api/v1/evidence?source_id=v6-flow&media_type={media}", tok, raw, {"Idempotency-Key": key})
    assert s == 201, b
    eid = b["evidence_id"]
    for _ in range(100):
        s, d = call("GET", f"/api/v1/evidence/{eid}", tok)
        if s == 200 and d.get("state") == "PUBLISHED":
            return eid
        time.sleep(0.2)
    raise SystemExit(f"evidence {eid} not published")


def poll(tok, path, done):
    for _ in range(300):
        s, b = call("GET", path, tok)
        if s == 200 and done(b):
            return b
        time.sleep(0.2)
    raise SystemExit(f"{path} did not finish: {b}")


def show(label, status, body, keys=None):
    if isinstance(body, dict) and keys:
        body = {k: body.get(k) for k in keys}
    print(f"{label}: HTTP {status} {json.dumps(body)[:400]}")


fz, an, an2, mgr, aud = (login(u) for u in ("forensic", "analyst", "analyst-2", "soc-manager", "auditor"))
stamp = str(int(time.time()))

print("== NLP extraction (CAP-19-01) ==")
text = (b"Incident note (synthetic). On 3 December the SOC observed host WS-17 connecting to 203.0.113.45 over port "
        b"4444. The file invoice.exe with SHA-256 "
        b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 was dropped from hxxp://198.51.100.7/a. "
        b"The attacker did not exploit CVE-2024-3400.\n")
eid = upload(fz, text, "text/plain", "v6-nlp-" + stamp)
req = {"evidenceVersion": 1, "sha256": hashlib.sha256(text).hexdigest(), "purpose": "incident triage",
       "caseId": "CASE-V6-1"}
s, b = call("POST", f"/api/v1/ai/nlp/evidence/{eid}/extract", aud, req)
show("auditor (no CAP-19-01) asks for extraction", s, b.get("error") if isinstance(b, dict) else b)
s, b = call("POST", f"/api/v1/ai/nlp/evidence/{eid}/extract", fz, dict(req, sha256="0" * 64))
show("forensic, wrong digest", s, b.get("error") if isinstance(b, dict) else b)
s, b = call("POST", f"/api/v1/ai/nlp/evidence/{eid}/extract", fz, req)
show("forensic asks for extraction", s, b, ["jobId", "stateHistory", "admissionState"])
job = b["jobId"]
v = poll(fz, f"/api/v1/ai/nlp/jobs/{job}", lambda x: x.get("result") is not None)
r = v["result"]
print("job history:", v["stateHistory"], "| admission:", v["admissionState"])
print("result:", r["jobState"], "| jobId matches:", r["jobId"] == job, "| evidence state:", r.get("evidenceState"),
      "| runtime:", (r.get("model") or {}).get("runtime"))
for f in r["findings"][:12]:
    span = next((x for x in f.get("supports", []) if x.get("kind") == "SPAN"), {})
    print("  finding:", f.get("findingClass"), f.get("entityType") or f.get("predicate"), repr(f.get("surface"))[:70],
          "| bytes", span.get("byteStart"), "-", span.get("byteEnd"), "| polarity",
          (f.get("assertion") or {}).get("polarity"), "|", f.get("factuality"))
print("  findings in total:", len(r["findings"]), "| review required:", r.get("humanReview"))
s, b = call("GET", f"/api/v1/ai/nlp/jobs/{job}", an)
show("another principal reads the job", s, b.get("error") if isinstance(b, dict) else b)

print("\n== ML model lifecycle (CAP-18-01..03) ==")
s, b = call("GET", "/api/v1/ai/ml/models", an)
m = next(x for x in b["models"] if x["modelId"] == MODEL and x["version"] == VER)
show("model as registered", s, m, ["modelId", "version", "algorithm", "state", "trainingData", "manifestSha256"])
ref = m["history"][0]["evidenceRef"]
unit_body = {"inputRefs": [], "unit": {}}
s, b = call("POST", f"/api/v1/ai/ml/models/{MODEL}/{VER}/transitions", mgr, {"state": "APPROVED", "evidenceRef": ref})
show("SOC manager approves a CANDIDATE directly", s, b.get("error") if isinstance(b, dict) else b)
s, b = call("POST", f"/api/v1/ai/ml/models/{MODEL}/{VER}/transitions", an2, {"state": "VALIDATED", "evidenceRef": ref})
show("analyst-2 validates", s, b, ["state"])
s, b = call("POST", f"/api/v1/ai/ml/models/{MODEL}/{VER}/transitions", an, {"state": "APPROVED", "evidenceRef": ref})
show("analyst (submitter) approves", s, b.get("error") if isinstance(b, dict) else b)
s, b = call("POST", f"/api/v1/ai/ml/models/{MODEL}/{VER}/transitions", mgr, {"state": "APPROVED", "evidenceRef": ref})
show("SOC manager approves", s, b, ["state"])
print("history:", [(h["state"], h["evidenceRef"][:20] if h["evidenceRef"] else None) for h in b["history"]])

print("\n== ML inference (CAP-18-02) ==")
from veritrace_ai.ml import synthetic  # noqa: E402

data = synthetic.generate(400, seed=99)
picks = [next(i for i, y in enumerate(data["labels"]) if y == 1), next(i for i, y in enumerate(data["labels"]) if y == 0)]
for i in picks:
    unit = data["units"][i]
    raw = json.dumps(unit, ensure_ascii=False, indent=2).encode()
    uid = upload(fz, raw, "application/json", f"v6-ml-{stamp}-{i}")
    s, b = call("POST", f"/api/v1/ai/ml/models/{MODEL}/{VER}/infer", an,
                {"inputRefs": [{"evidenceId": uid, "evidenceVersion": 1, "sha256": hashlib.sha256(raw).hexdigest()}],
                 "unit": unit})
    show(f"analyst asks for inference (synthetic label {data['labels'][i]})", s, b, ["jobId", "jobState"])
    job = b["jobId"]
    r = poll(an, f"/api/v1/ai/results/{job}", lambda x: "resultDigest" in x)
    nat = r["native"]["result"]
    print("  result:", r["jobState"], "| native:", nat.get("state"), "| calibrated probability:", nat.get("calibrated_probability"),
          "| threshold (on that probability):", nat.get("threshold"), "| authority:", nat.get("authority"), "| runtime:", r["model"].get("runtime"),
          "| training data:", r["model"].get("trainingData"), "| jobId matches:", r["jobId"] == job)
    print("  limitations:", r.get("limitations", [])[:2])

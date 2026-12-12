"""BCBCTI TEST DOUBLE (NOT GENUINE BCBCTI) for the CAP-17-01 submission path.

Serves the TAXII 2.1 shapes recorded from the genuine patched laboratory in docs/evidence/P04.02.02:
``POST /api/collections/{id}/objects`` answers 202 with a StatusResource, ``GET /api/status/{id}`` reports the
per-object outcome, and ``GET /api/collections/{id}/manifest`` lists accepted versions with the x_bcbcti_*
extensions. Every response is simulated. Without ``--registry`` the TAR IDs it reports are placeholders; with it, each
accepted object gets a TAR created in that (TEST DOUBLE) Registry the way genuine BCBCTI creates one: a ``stixBundle``
wrapper whose one ``artifact`` carries Base64(SHA-256(RFC 8785 object)) (docs/evidence/P04.02/RESULTS.json). Those
TARs exist in the Registry TEST DOUBLE and on its simulated chain only; they are never genuine.

    python lab/bcbcti_double.py --port 18081 [--mode accept|duplicate|reject|timeout] [--reconcile-after SECONDS]
        [--registry http://127.0.0.1:26061]

``--reconcile-after`` imitates the genuine BCBCTI reconciliation cycle observed in AUTH-05 (11 December 2026): an
accepted object stays ``pending`` in its status (with a registry receipt id) and is absent from the manifest, which
is served as ``{}``, until that many seconds after the POST. The genuine Production default is 5 minutes.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

TAXII = "application/taxii+json;version=2.1"


class WriteDouble:
    """TEST DOUBLE (NOT GENUINE BCBCTI). Records every POST; serves status and manifest for accepted objects."""

    def __init__(self, port: int = 0):
        self.posts, self.status, self.manifest, self.mode, self.port = [], {}, {}, "accept", port
        self.reconcile_after, self.deferred = 0.0, []   # (due, status id, final status, collection, entries)
        self.registry_url = None                          # Registry TEST DOUBLE for real (simulated) TARs

    def _create_tar(self, obj: dict) -> tuple[str, str]:
        """POST the genuine BCBCTI wrapper shape to the Registry TEST DOUBLE; return (TAR id, receipt)."""
        import base64
        import hashlib
        import sys
        import urllib.request
        from pathlib import Path

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
        from veritrace_soc.common import canonical

        raw = hashlib.sha256(canonical(obj)).digest()
        token = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        wrapper = {"@context": "urn:tar:...", "@type": "stixBundle", "version": "2.1",
                   "bundle": {"objects": [{"url": f"http://127.0.0.1:{self.httpd.server_port}/objects/{token}.json",
                                           "hashes": {"SHA-256": base64.b64encode(raw).decode()},
                                           "mime_type": "application/stix+json;version=2.1", "type": "artifact",
                                           "id": f"artifact--{uuid.uuid4()}"}],
                              "type": "bundle", "id": f"bundle--{uuid.uuid4()}"}}
        req = urllib.request.Request(self.registry_url.rstrip("/") + "/api/v1/TAR", method="POST",
                                     data=json.dumps(wrapper, separators=(",", ":")).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            env = json.loads(r.read())
        return env["id"], env["receipt"]

    def _due(self):
        now = time.monotonic()
        for item in [x for x in self.deferred if x[0] <= now]:
            self.deferred.remove(item)
            _, sid, final, collection, entries = item
            self.status[sid] = final
            self.manifest.setdefault(collection, []).extend(entries)

    def serve(self):
        d = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, doc=None):
                body = b"" if doc is None else json.dumps(doc).encode()
                self.send_response(code)
                if doc is not None:
                    self.send_header("Content-Type", TAXII + "; charset=utf-8")
                self.send_header("X-Test-Double", "NOT-GENUINE-BCBCTI")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                parts = urlsplit(self.path).path.strip("/").split("/")
                d.posts.append({"path": "/" + "/".join(parts), "body": raw, "test_double": True,
                                "content_type": self.headers.get("Content-Type"),
                                "accept": self.headers.get("Accept")})
                if d.mode == "timeout":
                    time.sleep(3)
                    return self._send(202, {"id": str(uuid.uuid4()), "status": "pending", "total_count": 1,
                                            "success_count": 0, "failure_count": 0, "pending_count": 1})
                if d.mode == "reject":
                    return self._send(400, {"title": "invalid envelope", "http_status": "400"})
                objs = json.loads(raw)["objects"]
                sid = str(uuid.uuid4())
                items = [{"id": o["id"], "version": o["modified"]} for o in objs]
                if d.mode == "duplicate":
                    doc = {"id": sid, "status": "complete", "total_count": len(items), "success_count": 0,
                           "failure_count": len(items), "pending_count": 0,
                           "failures": [{**i, "message": "duplicate object"} for i in items]}
                    d.status[sid] = doc
                    return self._send(202, doc)
                tars = [d._create_tar(o) if d.registry_url else ("urn:tar:eip155.31337:0xabc", f"rcpt-{sid[:8]}")
                        for o in objs]
                final = {"id": sid, "status": "complete", "total_count": len(items),
                         "success_count": len(items), "failure_count": 0, "pending_count": 0,
                         "successes": [{**i, "x_bcbcti_registry_receipt_id": t[1]}
                                       for i, t in zip(items, tars)], "failures": [], "pendings": []}
                entries = [{**i, "date_added": i["version"], "x_bcbcti_registry_tar_id": t[0],
                            "x_bcbcti_registry_receipt_id": t[1], "x_bcbcti_registry_version_id": 1}
                           for i, t in zip(items, tars)]
                if d.reconcile_after > 0:
                    d.status[sid] = {"id": sid, "status": "pending", "total_count": len(items), "success_count": 0,
                                     "failure_count": 0, "pending_count": len(items),
                                     "pendings": [{**i, "x_bcbcti_registry_receipt_id": t[1]}
                                                  for i, t in zip(items, tars)]}
                    d.deferred.append((time.monotonic() + d.reconcile_after, sid, final, parts[2], entries))
                else:
                    d.status[sid] = final
                    d.manifest.setdefault(parts[2], []).extend(entries)
                return self._send(202, {"id": sid, "status": "pending", "total_count": len(items),
                                        "success_count": 0, "failure_count": 0, "pending_count": len(items),
                                        "pendings": items})

            def do_GET(self):  # noqa: N802
                parts = urlsplit(self.path).path.strip("/").split("/")
                d._due()
                if parts[:2] == ["api", "status"] and len(parts) == 3 and parts[2] in d.status:
                    return self._send(200, d.status[parts[2]])
                if parts[:2] == ["api", "collections"] and len(parts) == 4 and parts[3] == "manifest":
                    if not d.manifest.get(parts[2]):
                        return self._send(200, {})          # the genuine empty manifest of AUTH-05
                    return self._send(200, {"more": False, "objects": d.manifest[parts[2]]})
                return self._send(404)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.httpd.server_port}"


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="BCBCTI TEST DOUBLE (not genuine BCBCTI)")
    ap.add_argument("--port", type=int, default=18081)
    ap.add_argument("--mode", choices=("accept", "duplicate", "reject", "timeout"), default="accept")
    ap.add_argument("--reconcile-after", type=float, default=0.0,
                    help="seconds an accepted object stays pending and out of the manifest (genuine default 300)")
    ap.add_argument("--registry", help="Registry TEST DOUBLE base URL: create a (simulated) TAR per accepted object")
    a = ap.parse_args()
    d = WriteDouble(port=a.port)
    d.mode, d.reconcile_after, d.registry_url = a.mode, a.reconcile_after, a.registry
    print(json.dumps({"TEST_DOUBLE": "NOT-GENUINE-BCBCTI", "base_url": d.serve()}), flush=True)
    threading.Event().wait()

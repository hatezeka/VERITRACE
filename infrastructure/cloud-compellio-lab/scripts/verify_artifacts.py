"""Host-side, read-only verification of BCBCTI stored artifacts against Registry/chain bindings.

Usage: python3 -I verify_artifacts.py <copy-of-bcbcti-data> <C01_BCBCTI_BIND.json> <output.json>
The data directory is a copy taken with `lab.sh snapshot-cti` (read-only volume mount).
For every binding: decode the TAR artifact digest, hash the stored object bytes, test whether the
stored bytes are already in RFC 8785 form, and report the STIX id/version they contain.
"""
import base64
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vtlab  # noqa: E402  (pure functions only; no network use here)


def main(data_dir, bind_path, out_path):
    bind = json.load(open(bind_path, encoding="utf-8"))
    rows = []
    for b in bind["rows"]:
        url = b.get("artifactUrl") or ""
        key = url.split("http://bcbcti:8080/", 1)[-1]
        path = os.path.join(data_dir, *key.split("/"))
        row = {"case": b["case"], "tarId": b.get("tarId"), "tarVersion": b.get("tarVersion"), "objectKey": key}
        try:
            digest_hex = base64.b64decode(b["artifactSha256"]).hex()
        except Exception as exc:
            digest_hex = None
            row["digestDecodeError"] = str(exc)
        row["artifactDigestEncoding"] = "base64" if digest_hex else "unknown"
        row["artifactDigestHex"] = digest_hex
        if os.path.isfile(path):
            data = open(path, "rb").read()
            obj = json.loads(data)
            row.update({"storedBytes": len(data), "storedSha256": hashlib.sha256(data).hexdigest(),
                        "storedMatchesTarDigest": hashlib.sha256(data).hexdigest() == digest_hex,
                        "objectKeyIsBase64UrlOfDigest": key == "objects/" + base64.urlsafe_b64encode(bytes.fromhex(digest_hex or "")).decode().rstrip("=") + ".json",
                        "storedId": obj.get("id"), "storedModified": obj.get("modified"),
                        "stixVersionMatchesStatus": obj.get("modified") == b.get("stixVersion")})
            try:
                row["storedIsRfc8785"] = vtlab.jcs(vtlab.jcs_parse(data.decode("utf-8"))) == data.decode("utf-8")
            except Exception as exc:
                row["storedIsRfc8785"] = None
                row["jcsError"] = str(exc)
        else:
            row["storedMissing"] = True
        rows.append(row)
    out = {"experiment": "C01-CTI-ARTIFACT", "bindingSource": os.path.basename(bind_path),
           "bindingSourceSha256": hashlib.sha256(open(bind_path, "rb").read()).hexdigest(),
           "artifacts": len(rows), "storedMatchesTarDigest": sum(1 for r in rows if r.get("storedMatchesTarDigest")),
           "storedIsRfc8785": sum(1 for r in rows if r.get("storedIsRfc8785")),
           "objectKeyIsBase64UrlOfDigest": sum(1 for r in rows if r.get("objectKeyIsBase64UrlOfDigest")), "rows": rows}
    json.dump(out, open(out_path, "w", encoding="utf-8"), indent=2)
    print(json.dumps({k: v for k, v in out.items() if k != "rows"}, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:4])

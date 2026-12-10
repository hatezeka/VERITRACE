"""WP8 preparation: fetch the pinned Registry image and the pinned Anvil release, verifying every digest.

    py -3.14 -I fetch_pinned.py --lock <repo>/infrastructure/compellio/config/image-lock.json --out <dir>

Registry: ghcr.io/compellio/dcap-web, platform manifest digest from image-lock.json (anonymous pull token). The
manifest bytes, config blob and every layer blob are checked against their sha256 digests and against the layer
list in image-lock.json. Nothing is executed. Anvil is fetched separately with `gh release download` and checked
against the publisher digest and the P04.03L pin.
"""

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

REG = "https://ghcr.io"
REPO = "compellio/dcap-web"
ACCEPT = ", ".join(["application/vnd.oci.image.manifest.v1+json",
                    "application/vnd.docker.distribution.manifest.v2+json"])


def get(url, token, accept=None):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}",
                                               **({"Accept": accept} if accept else {})})
    with urllib.request.urlopen(req, timeout=300) as r:
        return r.read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    lock = json.loads(a.lock.read_text(encoding="utf-8"))
    img = next(i for i in lock["images"] if i["name"].startswith("compellio/dcap-web"))
    digest = img["digest"]
    a.out.mkdir(parents=True, exist_ok=True)
    blobs = a.out / "blobs" / "sha256"
    blobs.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(f"{REG}/token?scope=repository:{REPO}:pull&service=ghcr.io", timeout=60) as r:
        token = json.loads(r.read())["token"]
    manifest = get(f"{REG}/v2/{REPO}/manifests/{digest}", token, ACCEPT)
    if "sha256:" + hashlib.sha256(manifest).hexdigest() != digest:
        sys.exit("manifest digest mismatch")
    (blobs / digest.split(":")[1]).write_bytes(manifest)
    m = json.loads(manifest)
    locked_layers = [(l["digest"], l["size"]) for l in img["layers"]]
    got_layers = [(l["digest"], l["size"]) for l in m["layers"]]
    if locked_layers != got_layers:
        sys.exit(f"layer list differs from image-lock.json: {got_layers} vs {locked_layers}")
    record = {"reference": f"ghcr.io/{REPO}@{digest}", "revision": img.get("revision"), "manifest": digest,
              "config": m["config"]["digest"], "layers": []}
    for d in [m["config"]["digest"]] + [l["digest"] for l in m["layers"]]:
        data = get(f"{REG}/v2/{REPO}/blobs/{d}", token)
        h = "sha256:" + hashlib.sha256(data).hexdigest()
        if h != d:
            sys.exit(f"blob digest mismatch {d} != {h}")
        (blobs / d.split(":")[1]).write_bytes(data)
        if d != m["config"]["digest"]:
            record["layers"].append({"digest": d, "size": len(data)})
    cfg = json.loads((blobs / m["config"]["digest"].split(":")[1]).read_bytes())
    c = cfg.get("config", {})
    record["runtime"] = {k: c.get(k) for k in ("Entrypoint", "Cmd", "WorkingDir", "User", "Env", "ExposedPorts")}
    record["labels"] = c.get("Labels")
    record["architecture"], record["os"] = cfg.get("architecture"), cfg.get("os")
    (a.out / "image-record.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=1))


if __name__ == "__main__":
    main()

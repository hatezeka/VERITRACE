"""Unpack the pinned OCI image layers into a root filesystem (runs inside the private fixture namespace).

    python -B extract_layers.py IMAGE_DIR ROOTFS

IMAGE_DIR holds blobs/sha256/<hex> and image-record.json (written by fetch_pinned.py). Every blob is re-checked
against its sha256 digest before use. Layers are applied in manifest order with OCI whiteouts: `.wh.<name>`
removes <name> from lower layers, `.wh..wh..opq` empties the directory. Member names are confined to ROOTFS
(tarfile 'tar' filter). Prints a JSON summary.
"""

import hashlib
import json
import os
import shutil
import sys
import tarfile
from pathlib import Path


def main():
    image, root = Path(sys.argv[1]), Path(sys.argv[2])
    rec = json.loads((image / "image-record.json").read_text())
    blobs = image / "blobs" / "sha256"
    manifest = (blobs / rec["manifest"].split(":")[1]).read_bytes()
    assert "sha256:" + hashlib.sha256(manifest).hexdigest() == rec["manifest"], "manifest digest"
    layers = [l["digest"] for l in json.loads(manifest)["layers"]]
    root.mkdir(parents=True, exist_ok=True)
    applied = []
    for d in layers:
        path = blobs / d.split(":")[1]
        assert "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest() == d, f"layer digest {d}"
        with tarfile.open(path, "r:*") as tar:
            members = tar.getmembers()
            for m in members:
                name = m.name.lstrip("./")
                base = os.path.basename(name)
                parent = root / os.path.dirname(name)
                if base == ".wh..wh..opq":
                    if parent.is_dir():
                        for child in parent.iterdir():
                            if child.is_dir() and not child.is_symlink():
                                shutil.rmtree(child)
                            else:
                                child.unlink()
                elif base.startswith(".wh."):
                    target = parent / base[len(".wh."):]
                    if target.is_dir() and not target.is_symlink():
                        shutil.rmtree(target)
                    elif target.exists() or target.is_symlink():
                        target.unlink()
            keep = [m for m in members if not os.path.basename(m.name).startswith(".wh.")]
            for m in keep:  # a later regular file replaces an earlier one of another type
                dest = root / m.name.lstrip("./")
                if (dest.is_symlink() or dest.exists()) and not (dest.is_dir() and m.isdir()):
                    if dest.is_dir() and not dest.is_symlink():
                        shutil.rmtree(dest)
                    else:
                        dest.unlink()
            tar.extractall(root, members=keep, filter="tar", numeric_owner=True)
        applied.append(d)
    print(json.dumps({"rootfs": str(root), "layersApplied": applied,
                      "entrypoint": rec["runtime"]["Entrypoint"], "workingDir": rec["runtime"]["WorkingDir"]}))


if __name__ == "__main__":
    main()

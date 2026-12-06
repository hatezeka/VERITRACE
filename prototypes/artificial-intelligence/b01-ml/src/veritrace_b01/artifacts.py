"""Model bundle persistence with digest verification before deserialization.

A bundle directory contains:
  model.skops             fitted scikit-learn pipeline (skops format, never pickle/joblib)
  feature_pipeline.json   FeaturePipeline (JSON)
  decision.json           threshold, abstention band, calibrator parameters, score semantics
  manifest.json           identity, provenance, and SHA-256 of each file above

Secure loading procedure (``load_verified``):
 1. the caller supplies the *expected manifest SHA-256* obtained from a trusted channel (e.g. the
    reviewed results record); a mismatch refuses the bundle;
 2. each file's SHA-256 must match the manifest;
 3. ``skops.io.get_untrusted_types`` must return only types in TRUSTED_TYPES, else refuse;
 4. only then is the model deserialized with that explicit trusted list.
Arbitrary pickle/joblib artifacts are never loaded.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import skops
import skops.io as sio

# Types that skops does not trust by default but that B01 bundles legitimately contain.
TRUSTED_TYPES = frozenset({"numpy.log1p", "numpy.dtype"})
FILES = ("model.skops", "feature_pipeline.json", "decision.json")


class ArtifactIntegrityError(RuntimeError):
    pass


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def save_bundle(directory: Path, model, feature_pipeline_json: str, decision: dict, manifest: dict) -> str:
    directory.mkdir(parents=True, exist_ok=True)
    sio.dump(model, directory / "model.skops")
    (directory / "feature_pipeline.json").write_text(feature_pipeline_json)
    (directory / "decision.json").write_text(json.dumps(decision, indent=1, sort_keys=True))
    manifest = dict(manifest)
    manifest["files"] = {f: {"sha256": sha256_file(directory / f), "bytes": (directory / f).stat().st_size} for f in FILES}
    untrusted = sorted(set(sio.get_untrusted_types(file=directory / "model.skops")))
    manifest["serialization"] = {"format": "skops", "skopsVersion": skops.__version__,
                                 "nonDefaultTrustedTypes": untrusted}
    if not set(untrusted) <= TRUSTED_TYPES:
        raise ArtifactIntegrityError(f"bundle requires unreviewed types: {untrusted}")
    text = json.dumps(manifest, indent=1, sort_keys=True)
    (directory / "manifest.json").write_text(text)
    return hashlib.sha256(text.encode()).hexdigest()


def load_verified(directory: Path, expected_manifest_sha256: str):
    mpath = directory / "manifest.json"
    if not mpath.exists():
        raise ArtifactIntegrityError("manifest missing")
    raw = mpath.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_manifest_sha256:
        raise ArtifactIntegrityError("manifest digest does not match the trusted value")
    manifest = json.loads(raw)
    for f in FILES:
        p = directory / f
        if not p.exists():
            raise ArtifactIntegrityError(f"{f} missing")
        if sha256_file(p) != manifest["files"][f]["sha256"]:
            raise ArtifactIntegrityError(f"{f} digest mismatch")
    untrusted = set(sio.get_untrusted_types(file=directory / "model.skops"))
    if not untrusted <= TRUSTED_TYPES:
        raise ArtifactIntegrityError(f"model requires unreviewed types: {sorted(untrusted - TRUSTED_TYPES)}")
    model = sio.load(directory / "model.skops", trusted=sorted(untrusted))
    return manifest, model, (directory / "feature_pipeline.json").read_text(), json.loads((directory / "decision.json").read_text())

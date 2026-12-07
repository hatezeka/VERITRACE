#!/usr/bin/env bash
# Independent source-to-image comparison for the locked Registry (DCAP.Web) and BCBCTI images.
#
#   rebuild_compare.sh WORKDIR
#
# 1. clones the public upstream repositories at the pinned commits (git object ids verify content),
# 2. rebuilds with base images pinned to the digests named in each image's SLSA v1 provenance,
# 3. extracts /app from the locked official image and from each rebuild,
# 4. writes per-file SHA-256 lists and a JSON summary to WORKDIR/compare.
# Network: github.com (git), mcr.microsoft.com, api.nuget.org. Behind the session proxy the proxy CA is
# passed to restore as a BuildKit secret (never stored in an image layer).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${1:?work directory}"; mkdir -p "$WORK/src" "$WORK/compare"
CA="${VT_PROXY_CA:-/root/.ccr/ca-bundle.crt}"
REG_IMG=ghcr.io/compellio/dcap-web@sha256:3784b77cf3e416f0d289b357ecd01be08916c66d6479be13a7e87927ed2569b7
CTI_IMG=ghcr.io/compellio/bcbcti@sha256:8c486b99d43bd9d27e0ee69d47a02c1eb8b9a6c72e05387f488ae5fb5d00e03d

checkout() { # url dir commit
  [[ -d "$WORK/src/$2/.git" ]] || git clone -q "$1" "$WORK/src/$2"
  git -C "$WORK/src/$2" -c advice.detachedHead=false checkout -q "$3"
  [[ "$(git -C "$WORK/src/$2" rev-parse HEAD)" == "$3" ]] && [[ -z "$(git -C "$WORK/src/$2" status --porcelain)" ]]
}
build() { # context dockerfile tag
  local args=(--network host -f "$2" -t "$3")
  if [[ -n "${HTTPS_PROXY:-}" && -f "$CA" ]]; then args+=(--build-arg "HTTPS_PROXY=$HTTPS_PROXY" --secret "id=proxyca,src=$CA")
  else local empty; empty=$(mktemp); args+=(--secret "id=proxyca,src=$empty"); fi
  (cd "$1" && docker build -q "${args[@]}" .) >/dev/null
}
app_hashes() { # image name
  local cid dir="$WORK/compare/x_$2"; rm -rf "$dir"; mkdir -p "$dir"
  cid=$(docker create --platform linux/amd64 "$1"); docker cp -q "$cid:/app" "$dir/"; docker rm -f "$cid" >/dev/null
  (cd "$dir/app" && find . -type f -print0 | sort -z | xargs -0 sha256sum) > "$WORK/compare/$2.sha256"
}

checkout https://github.com/compellio/DCAP.Web.git dcap-web 341ddd7a9b171c89b0411ce63199cb0b41623379
checkout https://github.com/compellio/bcbcti.git bcbcti-rc3 44f6ecc767deba471d34d3a71d273debb033c4b2
checkout https://github.com/compellio/bcbcti.git bcbcti-pin 0670c345a2ebb01cdeb5ce041bb587f8a0d63871

build "$WORK/src/dcap-web" "$HERE/rebuild/registry.Dockerfile" vt-cloudlab/registry-rebuild:341ddd7a
build "$WORK/src/bcbcti-rc3" "$HERE/rebuild/bcbcti.Dockerfile" vt-cloudlab/bcbcti-rebuild:44f6ecc7
build "$WORK/src/bcbcti-pin" "$HERE/rebuild/bcbcti.Dockerfile" vt-cloudlab/bcbcti-rebuild:0670c345

app_hashes "$REG_IMG" dcap-web-official
app_hashes vt-cloudlab/registry-rebuild:341ddd7a dcap-web-rebuild-341ddd7a
app_hashes "$CTI_IMG" bcbcti-official
app_hashes vt-cloudlab/bcbcti-rebuild:44f6ecc7 bcbcti-rebuild-44f6ecc7
app_hashes vt-cloudlab/bcbcti-rebuild:0670c345 bcbcti-rebuild-0670c345

python3 -I - "$WORK/compare" <<'PY'
import json, sys, os
d = sys.argv[1]
def load(n):
    return dict(reversed(l.split(None, 1)) for l in open(os.path.join(d, n + ".sha256")).read().splitlines())
def cmp(a, b):
    A, B = load(a), load(b)
    same = sorted(k.strip() for k in A if A[k] == B.get(k))
    diff = sorted(k.strip() for k in set(A) | set(B) if A.get(k) != B.get(k))
    return {"official": a, "rebuild": b, "files": len(set(A) | set(B)), "identical": len(same), "different": diff}
out = {"dcap-web": cmp("dcap-web-official", "dcap-web-rebuild-341ddd7a"),
       "bcbcti-rc3": cmp("bcbcti-official", "bcbcti-rebuild-44f6ecc7"),
       "bcbcti-pin": cmp("bcbcti-official", "bcbcti-rebuild-0670c345")}
json.dump(out, open(os.path.join(d, "SUMMARY.json"), "w"), indent=2)
print(json.dumps(out, indent=1))
PY

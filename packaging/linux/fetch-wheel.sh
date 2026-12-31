#!/usr/bin/env bash
# Download a released wheel from PyPI and check that release.yml built it for this tag: fetch-wheel.sh vX.Y.Z OUT_DIR
# Needs curl, python3 and gh with GH_TOKEN set. The build job signs the wheel before it is published, so there is nothing
# else to wait for once PyPI has it.
set -euo pipefail
tag=$1; version=${tag#v}; repo=michaelcgood/raivana
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a release tag: $tag" >&2; exit 1; }
file="raivana-$version-py3-none-any.whl"
mkdir -p "$2"
for attempt in $(seq 1 "${ATTEMPTS:-120}"); do
  if url=$(curl -fsS --max-time 30 "https://pypi.org/pypi/raivana/$version/json" | python3 -c '
import json, sys
print(next(f["url"] for f in json.load(sys.stdin)["urls"] if f["filename"] == sys.argv[1]))' "$file" 2>/dev/null); then
    curl -fsS --retry 5 --retry-all-errors --max-time 120 -o "$2/$file" "$url"
    if gh attestation verify "$2/$file" --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag"; then
      exit 0
    fi
    rm -f "$2/$file"
    echo "could not confirm that release.yml built PyPI's $file for $tag (the reason is above)" >&2
    exit 1
  fi
  echo "not on PyPI yet (attempt $attempt)"; sleep 20
done
exit 1

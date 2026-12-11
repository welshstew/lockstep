#!/usr/bin/env bash
# Scan the published image for CVEs, with the same Grype, allowlist and gate as scripts/scan.sh.
#   scripts/scan-published.sh [image]     # default: ghcr.io/welshstew/lockstep:latest
# Writes reports/published/. Exits 1 on a fixable HIGH or CRITICAL CVE, 2 if it couldn't scan.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck disable=SC1091
source scan/versions.env

image=${1:-ghcr.io/welshstew/lockstep:latest}
out=reports/published
engine=${CONTAINER_ENGINE:-$(command -v podman >/dev/null && echo podman || echo docker)}
mkdir -p "$out"; rm -f "$out"/*

echo "Scanning $image"
# The checkout goes in read-only, for .grype.yaml; the report comes back on stdout.
"$engine" run --rm -v "$PWD:/src:ro" -w /src "$GRYPE_IMG" "registry:$image" \
  --platform linux/amd64 --quiet --config .grype.yaml -o json > "$out/grype-image.json" \
  || { echo "could not scan $image"; exit 2; }
python3 scan/summarize.py --published "$out"

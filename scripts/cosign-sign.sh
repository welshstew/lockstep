#!/usr/bin/env bash
# Sign an image or chart with cosign (keyless), retrying when Sigstore can't be reached.
#   scripts/cosign-sign.sh ghcr.io/owner/lockstep@sha256:...
# The release workflow runs it. cosign's own retries last only seconds, and an outage of
# Sigstore's public log (Rekor) outlived them during the 1.4.0 release. This waits 7.5
# minutes in all between attempts.
set -euo pipefail

ref=${1:?usage: cosign-sign.sh <name>@sha256:<digest>}
[[ $ref == *@sha256:* ]] || { echo "::error::$ref is not a digest; sign digests, not tags"; exit 2; }
read -ra delays <<<"${SIGN_DELAYS:-30 60 120 240}"

for delay in "${delays[@]}" end; do
  if cosign sign --yes "$ref"; then exit 0; fi
  [[ $delay == end ]] && break
  echo "::warning::signing $ref failed; trying again in ${delay}s"
  sleep "$delay"
done
echo "::error::signing $ref failed $(( ${#delays[@]} + 1 )) times; see https://status.sigstore.dev, then re-run the failed jobs"
exit 1

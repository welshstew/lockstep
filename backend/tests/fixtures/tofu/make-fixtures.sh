#!/usr/bin/env bash
# Regenerates plan.json and state.json from main.tf, with the seed image's OpenTofu, against the
# dev stack's Vault A (run `make up` first). Applies, saves state, plans the change, then destroys.
set -euo pipefail
cd "$(dirname "$0")"
ENGINE=${CONTAINER_ENGINE:-$(command -v podman >/dev/null && echo podman || echo docker)}
net=$($ENGINE inspect lockstep-vault-a-1 --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}')
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
cp -R main.tf team "$work/"
# The seed image is distroless (no shell): one container per command, sharing the directory
tofu() {
  $ENGINE run --rm -i -u 0 --network "$net" -v "$work":/w:Z -w /w --entrypoint tofu \
    -e VAULT_ADDR=http://vault-a:8200 -e VAULT_TOKEN=root-a lockstep-seed "$@"
}
tofu init -input=false -no-color >/dev/null
tofu apply -input=false -no-color -auto-approve >/dev/null
tofu show -json > "$work/state.json"
tofu plan -input=false -no-color -var changed=true -out plan.out >/dev/null
tofu show -json plan.out > "$work/plan.json"
tofu destroy -input=false -no-color -auto-approve >/dev/null
python3 -m json.tool "$work/state.json" > state.json
python3 -m json.tool "$work/plan.json" > plan.json
echo "wrote plan.json and state.json"

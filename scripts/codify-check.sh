#!/usr/bin/env bash
# Is what `lockstep config codify` writes exact? Codifies an empty dev Vault filled with one of
# everything it covers, and the seeded Vault A, and runs `tofu plan` on both: every object must
# be imported with nothing to change. The filled one is applied too, and `config compare --tofu-state`
# must find its state in step with Vault. On a Vault with namespaces (OpenBao, Vault Enterprise), it
# then gets some, and `codify --namespaces` must plan and apply clean in every namespace folder, as
# must codifying from a nested namespace. Userpass users (--only users) are imported clean too.
# Needs the stack running.
#   make codify-check                                          (podman)
#   COMPOSE="docker compose -f …" scripts/codify-check.sh      (CI)
#   CODIFY_IMAGE=quay.io/openbao/openbao:2.7.3 make codify-check
set -euo pipefail
cd "$(dirname "$0")/.."
read -ra compose <<< "${COMPOSE:-podman compose}"
run() { "${compose[@]}" --profile codify run --rm -T --no-deps "$@"; }
zip=$(mktemp); out=$(mktemp); state=$(mktemp); stripped=$(mktemp); trap 'rm -f "$zip" "$out" "$state" "$stripped"; "${compose[@]}" --profile codify rm -sf vault-codify >/dev/null 2>&1 || true' EXIT

check() { # address, token, plan|apply, more codify options
  echo "== $1 ${*:4}"
  run -e LOCKSTEP_VAULT_TOKEN="$2" --entrypoint python app -m lockstep.cli config codify --vault-addr "$1" "${@:4}" --out - > "$zip"
  run -e VAULT_ADDR="$1" -e VAULT_TOKEN="$2" --entrypoint python seed /seed/codify_check.py "$3" < "$zip" > "$out"
}

"${compose[@]}" --profile codify rm -sf vault-codify >/dev/null 2>&1 || true
"${compose[@]}" --profile codify up -d --wait vault-codify
run -e VAULT_ADDR=http://vault-codify:8200 -e VAULT_TOKEN=root-codify --entrypoint python seed /seed/codify_check.py fill
check http://vault-codify:8200 root-codify apply
grep '^{"format_version"' "$out" > "$state"  # in CI, compose prints its build log there too
echo "== drift"  # the connection with a password in its URL is the one thing codify leaves unmanaged
run -e LOCKSTEP_VAULT_TOKEN=root-codify --entrypoint python app -m lockstep.cli config compare --vault-addr http://vault-codify:8200 \
  --tofu-state /dev/stdin --ignore database/config/inline < "$state"
echo "== drift, from the state without its secrets"
run --entrypoint python app -m lockstep.cli config strip-state --tofu-state /dev/stdin < "$state" | sed -n '/^{$/,$p' > "$stripped"
for cmd in "config compare --ignore database/config/inline" "policy diff --files-only"; do
  # shellcheck disable=SC2086  # the command's words
  run -e LOCKSTEP_VAULT_TOKEN=root-codify --entrypoint python app -m lockstep.cli $cmd --vault-addr http://vault-codify:8200 \
    --tofu-state /dev/stdin < "$stripped"
done
check http://vault-codify:8200 root-codify apply --only auth --only users
check http://vault-a:8200 root-a plan
echo "== namespaces"
spaces=$(run -e VAULT_ADDR=http://vault-codify:8200 -e VAULT_TOKEN=root-codify --entrypoint python seed /seed/codify_check.py namespaces)
echo "$spaces"
if grep -q '^namespaces ready' <<< "$spaces"; then
  check http://vault-codify:8200 root-codify apply --namespaces
  # from a namespace below the root: the provider names it, and namespace-path/ adopts it and team-a
  check http://vault-codify:8200 root-codify apply --vault-namespace team-a/apps
fi

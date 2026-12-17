#!/usr/bin/env bash
# Does the apply.sh that `lockstep policy export` / `promote` writes do what it says, with the real
# `vault` CLI? Fills a Vault, exports its policies and roles, runs apply.sh on an empty one and expects
# `promote` to find nothing left; then drifts the target (a changed policy, an extra policy and role, a
# role with a non-default token_ttl), applies the promote with --deletes and expects nothing left again.
# Needs the stack running.
#   make script-check                                          (podman)
#   COMPOSE="docker compose -f …" scripts/script-check.sh      (CI)
#   CODIFY_IMAGE=quay.io/openbao/openbao:2.7.3 make script-check
set -euo pipefail
cd "$(dirname "$0")/.."
read -ra compose <<< "${COMPOSE:-podman compose}"
run() { "${compose[@]}" --profile codify run --rm -T --no-deps "$@"; }
zip=$(mktemp)
cleanup() { rm -f "$zip"; "${compose[@]}" --profile codify rm -sf vault-codify vault-script >/dev/null 2>&1 || true; }
trap cleanup EXIT
SRC=http://vault-codify:8200 DST=http://vault-script:8200

# `lockstep <args> --bundle -` into $zip. `compose run` can write build lines to standard output too (CI's
# pull_policy: build rebuilds on every run), so the zip comes out as base64 between marker lines.
bundle() {
  run -e LOCKSTEP_VAULT_TOKEN=root-codify -e LOCKSTEP_LEFT_TOKEN=root-codify -e LOCKSTEP_RIGHT_TOKEN=root-script \
    --entrypoint python app -c '
import base64, subprocess, sys
p = subprocess.run([sys.executable, "-m", "lockstep.cli", *sys.argv[1:], "--bundle", "-"], stdout=subprocess.PIPE)
print("===ZIP", base64.b64encode(p.stdout).decode(), "===END", sep="\n")
sys.exit(p.returncode)' "$@" | python3 -c '
import base64, re, sys
m = re.search(r"^===ZIP\n(.*)\n===END$", sys.stdin.read(), re.M)
open(sys.argv[1], "wb").write(base64.b64decode(m.group(1)) if m else b"")' "$zip"
}
promote() { bundle policy promote --left-addr "$SRC" --right-addr "$DST" --deletes; }
# the bundle must be a zip from its first byte: busybox unzip rejects anything in front
check_zip() {
  python3 -c 'import sys, zipfile; d = open(sys.argv[1], "rb").read(); sys.exit(not (d[:4] == b"PK\3\4" and zipfile.is_zipfile(sys.argv[1])))' "$zip" \
    || { echo "FAIL: the bundle isn't a whole zip" >&2; exit 1; }
}

# apply.sh from the zip, with the vault CLI of the vault-script image (OpenBao's is `bao`). The zip goes in
# base64 in an environment variable: docker compose in CI cut it short on a `run -T` container's stdin.
apply() { # extra apply.sh arguments
  run -e VAULT_ADDR="$DST" -e VAULT_TOKEN=root-script -e ZIP_B64="$(base64 < "$zip" | tr -d '\n')" \
    --entrypoint sh vault-script -c '
    mkdir -p /tmp/bin /tmp/b && cd /tmp/b && printf %s "$ZIP_B64" | base64 -d > b.zip && unzip -q b.zip
    command -v vault >/dev/null || ln -s "$(command -v bao)" /tmp/bin/vault
    PATH=/tmp/bin:$PATH sh apply.sh "$@"' sh "$@"
}

expect_nothing() { # a promote that must exit 3
  local rc=0
  promote || rc=$?
  [ "$rc" -eq 3 ] || { echo "FAIL: promote exited $rc, expected 3 (nothing to promote)" >&2; exit 1; }
}

for s in vault-codify vault-script; do "${compose[@]}" --profile codify rm -sf "$s" >/dev/null 2>&1 || true; done
# build first, so no build output lands in a zip `compose run` reads from standard output
"${compose[@]}" --profile codify build app seed >&2
"${compose[@]}" --profile codify up -d --wait vault-codify vault-script
run -e VAULT_ADDR="$SRC" -e VAULT_TOKEN=root-codify --entrypoint python seed /seed/codify_check.py fill
run -e VAULT_ADDR="$SRC" -e VAULT_TOKEN=root-codify --entrypoint python seed /seed/script_check.py policies

echo "== export"
bundle policy export --vault-addr "$SRC"
check_zip
run -e VAULT_ADDR="$DST" -e VAULT_TOKEN=root-script --entrypoint python seed /seed/script_check.py mounts "$SRC" root-codify
echo "== apply.sh --dry-run"
apply --dry-run
echo "== apply.sh"
apply
echo "== promote: nothing left"
expect_nothing

echo "== drift"
run -e VAULT_ADDR="$DST" -e VAULT_TOKEN=root-script --entrypoint python seed /seed/script_check.py drift
promote
check_zip
echo "== apply the promotion"
apply
echo "== promote again: nothing left"
expect_nothing
if run -e VAULT_ADDR="$DST" -e VAULT_TOKEN=root-script --entrypoint sh vault-script -c \
  'command -v vault >/dev/null || ln -s "$(command -v bao)" /tmp/vault; PATH=$PATH:/tmp vault policy read extra' >/dev/null 2>&1; then
  echo "FAIL: policy extra is still there" >&2; exit 1
fi
echo "script check: clean"

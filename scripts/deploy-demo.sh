#!/usr/bin/env bash
# Deploy the public demo (deploy/demo/compose.yaml) to a Docker host over SSH.
#
#   scripts/deploy-demo.sh root@203.0.113.10 [domain]
#
# Copies the files git tracks (not private/), plus the generated site pages, to /opt/lockstep:
# owned by root, mode 700, and anything else there is removed apart from .env and dex.yaml.
# Creates /opt/lockstep/.env with random secrets on the first run (kept on later runs, never
# printed), renders the Dex config, and (re)starts the stack. Builds the site's docs pages first (scripts/build-site.sh). Needs rsync and
# Python 3 locally, and Docker with the compose plugin on the server.
set -euo pipefail

TARGET=${1:?usage: $0 user@host [domain]}
DOMAIN=${2:-getlockstep.cloud}
DIR=${DEPLOY_DIR:-/opt/lockstep}
cd "$(dirname "$0")/.."

# The site's docs and guide pages and sitemap are generated from docs/ (gitignored)
scripts/build-site.sh

# Only what git tracks (minus private/) plus the generated site pages: nothing else in the
# working tree (local caches, editor and agent files, licences) reaches the server. Staged
# locally, then mirrored, so --delete also removes anything an earlier deploy left behind.
# (tar and plain rsync flags: macOS ships openrsync, which lacks --files-from and --chmod.)
stage=$(mktemp -d); trap 'rm -rf "$stage"' EXIT
{ git ls-files -z -- . ':!private'
  find deploy/demo/site/docs deploy/demo/site/guides deploy/demo/site/schemas deploy/demo/site/sitemap.xml \
    -type f -print0
} | tar --null -T - -cf - | tar -xf - -C "$stage"

ssh "$TARGET" "mkdir -p '$DIR'"
# .env and dex.yaml exist only on the server: excluded, so --delete keeps them. No -o/-g:
# the server side below makes everything root's.
rsync -rlptz --delete --exclude /.env --exclude /dex.yaml "$stage/" "$TARGET:$DIR/"

ssh "$TARGET" DIR="$DIR" DOMAIN="$DOMAIN" bash -s <<'REMOTE'
set -euo pipefail
cd "$DIR"
# root's alone: rsync would otherwise carry over the local user's IDs and modes. The
# containers only read their bind mounts, which doesn't depend on the parent's mode.
chown -R 0:0 . && chmod -R go-w . && chmod 700 .
umask 077
rand() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
if [ ! -f .env ]; then
  cat > .env <<ENV
APEX_HOST=$DOMAIN
DEMO_HOST=demo.$DOMAIN
LOGIN_HOST=login.$DOMAIN
RESEED_INTERVAL=3600
LOCKSTEP_SESSION_KEY=$(rand)
VAULT_A_TOKEN=$(rand)
VAULT_B_TOKEN=$(rand)
DEX_CLIENT_SECRET=$(rand)
ENV
  echo "created $DIR/.env with new secrets"
fi
# Added after the first release of this script: fill in on existing servers too.
if ! grep -q '^STATS_HASH=' .env; then
  pw=$(rand | cut -c1-24)
  caddy_img=$(sed -n 's|^ *image: \(registry.access.redhat.com/hi/caddy[^ ]*\).*|\1|p' deploy/demo/compose.yaml | head -1)
  hash=$(printf '%s\n' "$pw" | docker run --rm -i --entrypoint caddy "$caddy_img" hash-password)
  { echo "STATS_USER=stats"; echo "STATS_PASSWORD=$pw"; echo "STATS_HASH='$hash'"; } >> .env
  echo "added a password for /stats to $DIR/.env (STATS_PASSWORD)"
fi
if ! grep -q '^POSTGRES_PASSWORD=' .env; then
  echo "POSTGRES_PASSWORD=$(rand)" >> .env
  echo "added a password for the demo Postgres to $DIR/.env"
fi
if ! grep -q '^BAO_A_TOKEN=' .env; then
  { echo "BAO_A_TOKEN=$(rand)"; echo "BAO_B_TOKEN=$(rand)"; } >> .env
  echo "added root tokens for the demo OpenBaos to $DIR/.env"
fi
set -a; . ./.env; set +a
# Dex doesn't expand environment variables in its config, so render it here.
sed -e "s|\${LOGIN_HOST}|$LOGIN_HOST|g" -e "s|\${DEMO_HOST}|$DEMO_HOST|g" \
    -e "s|\${DEX_CLIENT_SECRET}|$DEX_CLIENT_SECRET|g" deploy/demo/dex.yaml.tmpl > dex.yaml
chown 65532:65532 dex.yaml && chmod 600 dex.yaml
docker compose -f deploy/demo/compose.yaml --project-directory . up -d --build --remove-orphans
# A changed Caddyfile alone doesn't recreate the container, so always reload its config.
docker compose -f deploy/demo/compose.yaml --project-directory . exec -T caddy \
  caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile
docker compose -f deploy/demo/compose.yaml --project-directory . ps
REMOTE

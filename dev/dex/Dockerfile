# Dev-only Dex with its config baked in (no bind mount, so the stack also runs in CI, where
# the Docker host can't see the job's checkout).
FROM registry.access.redhat.com/hi/dex@sha256:63e0fc105f58e3a0492547d7363aa4a596f10ab8f39fdb16ca6b100df7dcb471
COPY config.yaml /etc/dex/config.yaml
USER 65532

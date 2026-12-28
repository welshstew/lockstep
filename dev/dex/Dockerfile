# Dev-only Dex with its config baked in (no bind mount, so the stack also runs in CI, where
# the Docker host can't see the job's checkout).
FROM registry.access.redhat.com/hi/dex@sha256:06395f5b0d7536eb30715411f1ecd08f2d4b6c98b0da38c7c57b61614f3d2db4
COPY config.yaml /etc/dex/config.yaml
USER 65532

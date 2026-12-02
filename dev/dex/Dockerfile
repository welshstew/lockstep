# Dev-only Dex with its config baked in (no bind mount, so the stack also runs in CI, where
# the Docker host can't see the job's checkout).
FROM registry.access.redhat.com/hi/dex@sha256:89603c4296f787a98640b51b52c84fcad4a296332d310fb1d9c083d848994c6b
COPY config.yaml /etc/dex/config.yaml
USER 65532

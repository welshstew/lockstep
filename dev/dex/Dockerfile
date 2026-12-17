# Dev-only Dex with its config baked in (no bind mount, so the stack also runs in CI, where
# the Docker host can't see the job's checkout).
FROM registry.access.redhat.com/hi/dex@sha256:fa327b0a64f1f0b70e84bbd683b6b6063b94b1730a97d525df0d5921d534a65f
COPY config.yaml /etc/dex/config.yaml
USER 65532

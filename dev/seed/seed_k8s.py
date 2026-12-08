"""Dev only: enable Vault's kubernetes auth method against the k3s dev cluster.

Runs after dev/k8s/setup.sh, which leaves the reviewer token and cluster CA in /k8s. The roles
(which service account gets which policy) are OpenTofu: tofu/k8s/roles.tf.
"""

import os
import time

from seed import Vault, apply_tofu

K8S = os.environ.get("K8S_DIR", "/k8s")


def main() -> None:
    for _ in range(60):
        if os.path.exists(f"{K8S}/reviewer.jwt") and os.path.exists(f"{K8S}/ca.crt"):
            break
        time.sleep(2)
    reviewer = open(f"{K8S}/reviewer.jwt").read().strip()
    ca = open(f"{K8S}/ca.crt").read()
    for name, addr, tok in [("vault-a", os.environ["VAULT_A_ADDR"], os.environ["VAULT_A_TOKEN"]),
                            ("vault-b", os.environ["VAULT_B_ADDR"], os.environ["VAULT_B_TOKEN"])]:
        v = Vault(name, addr, tok)
        v.wait_ready()
        v.enable_auth("kubernetes", "kubernetes")
        v.req("POST", "auth/kubernetes/config", {
            "kubernetes_host": "https://k3s:6443", "kubernetes_ca_cert": ca,
            "token_reviewer_jwt": reviewer, "disable_local_ca_jwt": True})
        apply_tofu(v, "k8s", {})
        print(f"[{name}] kubernetes auth configured")
    print("k8s seed complete")


if __name__ == "__main__":
    main()

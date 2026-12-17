"""Helpers for scripts/script-check.sh (in the seed image); VAULT_ADDR and VAULT_TOKEN say which Vault:

    script_check.py mounts SRC_ADDR SRC_TOKEN   enable here every kubernetes, jwt, oidc and approle auth mount
                                                the source has, at the same path and type
    script_check.py policies                    write the policies (p, p1, p2) the filled Vault's roles name; roles that
                                                name none stay as they are, since an export takes every role
    script_check.py drift                       make the target differ from the source: change policy `plain`,
                                                add policy `extra` and a Kubernetes role `extra` naming it, and
                                                set token_ttl=3600 on a role whose source has the default
"""

import json
import os
import sys
import urllib.error
import urllib.request

TYPES = {"kubernetes", "jwt", "oidc", "approle"}


def call(addr: str, token: str, method: str, path: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(f"{addr}/v1/{path}", json.dumps(body).encode() if body is not None else None,
                                 {"X-Vault-Token": token}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path}: {e.code} {e.read().decode()}")
    return json.loads(raw) if raw else {}


def mounts() -> None:
    src_addr, src_token = sys.argv[2], sys.argv[3]
    addr, token = os.environ["VAULT_ADDR"], os.environ["VAULT_TOKEN"]
    for path, info in call(src_addr, src_token, "GET", "sys/auth")["data"].items():
        if info["type"] in TYPES:
            call(addr, token, "POST", f"sys/auth/{path.rstrip('/')}", {"type": info["type"]})
            print(f"enabled {info['type']} at {path}")


def policies() -> None:
    addr, token = os.environ["VAULT_ADDR"], os.environ["VAULT_TOKEN"]
    for name in ("p", "p1", "p2"):
        call(addr, token, "PUT", f"sys/policies/acl/{name}", {"policy": f'path "{name}/*" {{\n  capabilities = ["read"]\n}}\n'})
    print("wrote policies p, p1, p2")


def drift() -> None:
    addr, token = os.environ["VAULT_ADDR"], os.environ["VAULT_TOKEN"]
    call(addr, token, "PUT", "sys/policies/acl/plain", {"policy": 'path "changed/*" {\n  capabilities = ["read"]\n}\n'})
    call(addr, token, "PUT", "sys/policies/acl/extra", {"policy": 'path "extra/*" {\n  capabilities = ["list"]\n}\n'})
    call(addr, token, "POST", "auth/kubernetes/role/extra", {
        "bound_service_account_names": ["x"], "bound_service_account_namespaces": ["ns"], "token_policies": ["extra"]})
    call(addr, token, "POST", "auth/kubernetes/role/app", {"token_ttl": 3600})
    print("drifted: policy plain changed, policy and role extra added, token_ttl=3600 on kubernetes role app")


if __name__ == "__main__":
    {"mounts": mounts, "policies": policies, "drift": drift}[sys.argv[1]]()

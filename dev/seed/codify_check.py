"""Checks that `lockstep config codify` is exact (scripts/codify-check.sh, in the seed image):

    codify_check.py fill            give an empty dev Vault one of everything codify covers
    codify_check.py plan < x.zip    tofu plan what codify wrote: every object imported, nothing changed
    codify_check.py apply < x.zip   the same, then apply it and expect an empty second plan; prints the state
                                    (tofu show -json) for `config compare --tofu-state`
    codify_check.py namespaces      give it namespaces (team-a, team-a/apps, team-c) with objects in each;
                                    prints "namespaces ready", or "no namespaces" on a Vault without them

A zip from `codify --namespaces` has a folder for each namespace: every one is planned (and applied),
and so is the namespace-path folder of one codified from a namespace below the root. Each userpass
password variable gets a stand-in value: importing a user doesn't send it.

VAULT_ADDR and VAULT_TOKEN say which Vault. `apply` writes nothing to Vault when the plan is clean,
and refuses to run otherwise.
"""

import base64
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

MARKER = "MARKER-SECRET"  # never to appear in what codify writes, or in state
USERPASS = "{{username}}:{{password}}"
ISSUER = "http://dex.localhost:5556/dex"
PUBLIC_KEY = ("-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEVs/o5+uQbTjL3chynL4wXgUg2R9\n"
              "q9UU8I5mEovUf86QZ7kOBIjJwqnzD1omageEHWwHdBO6B+dFabmdT9POxg==\n-----END PUBLIC KEY-----")
FAKE_JWT = ".".join(base64.urlsafe_b64encode(x).decode().rstrip("=") for x in (b'{"alg":"none"}', f'{{"a":"{MARKER}"}}'.encode(), b""))


def connection(plugin: str, url: str, **more) -> dict:
    return {"plugin_name": f"{plugin}-database-plugin", "connection_url": url, "allowed_roles": ["b", "a"],
            "username": "u", "password": MARKER, "verify_connection": False, **more}


FIXTURE: list[tuple[str, dict]] = [
    # secrets engines
    ("sys/mounts/kv1", {"type": "kv", "options": {"version": "1"}, "description": 'Old "kv" ${x}'}),
    ("sys/mounts/team/a/kv", {"type": "kv", "options": {"version": "2"}, "config": {
        "max_lease_ttl": "1h", "listing_visibility": "unauth", "audit_non_hmac_request_keys": ["b", "a"],
        "passthrough_request_headers": ["X-B", "X-A"], "allowed_response_headers": ["X-C"]}}),
    ("sys/mounts/ssh", {"type": "ssh"}),
    # PKI
    ("sys/mounts/pki", {"type": "pki", "seal_wrap": True, "config": {"max_lease_ttl": "87600h", "default_lease_ttl": "24h"}}),
    ("pki/roles/plain", {}),
    ("pki/roles/web", {"allowed_domains": ["b.example", "a.example"], "allow_subdomains": True, "key_type": "ec",
                       "key_bits": 256, "max_ttl": "72h", "ttl": "1h", "ou": ["x"], "key_usage": ["DigitalSignature"],
                       "ext_key_usage": ["ServerAuth"], "no_store": True, "require_cn": False,
                       "policy_identifiers": ["1.2.3"], "not_before_duration": "60s", "allow_localhost": False}),
    ("pki/roles/any", {"allow_any_name": True, "key_type": "any", "enforce_hostnames": False, "allow_ip_sans": False,
                       "server_flag": False, "client_flag": False, "key_usage": [], "cn_validations": ["disabled"]}),
    ("pki/roles/rsa", {"key_type": "rsa", "key_bits": 4096, "signature_bits": 512, "use_pss": True, "country": ["GB"],
                       "allowed_uri_sans": ["spiffe://x/*"], "allowed_other_sans": ["*"], "generate_lease": True,
                       "ext_key_usage_oids": ["1.3.6.1"], "allowed_user_ids": ["u"], "not_after": "2030-01-01T00:00:00Z"}),
    # Transit
    ("sys/mounts/transit", {"type": "transit"}),
    ("transit/keys/aes", {}), ("transit/keys/aes/rotate", {}),
    ("transit/keys/aes/config", {"min_decryption_version": 2, "min_encryption_version": 2, "deletion_allowed": True}),
    ("transit/keys/sign", {"type": "ed25519"}), ("transit/keys/rsa", {"type": "rsa-2048"}),
    ("transit/keys/ec", {"type": "ecdsa-p256"}), ("transit/keys/hmac", {"type": "hmac", "key_size": 64}),
    ("transit/keys/derived", {"derived": True, "convergent_encryption": True}),
    ("transit/keys/exportable", {"exportable": True, "allow_plaintext_backup": True, "auto_rotate_period": "720h"}),
    # databases (nothing connects: verify_connection is off)
    ("sys/mounts/database", {"type": "database"}),
    ("database/config/pg", connection("postgresql", f"postgresql://{USERPASS}@h:5432/x", max_open_connections=7)),
    ("database/config/pg2", connection("postgresql", f"postgresql://{USERPASS}@h:5432/x", allowed_roles=["*"],
                                       root_rotation_statements=["ALTER X"], username_template="{{.RoleName}}",
                                       max_connection_lifetime="30s", password_authentication="scram-sha-256")),
    ("database/config/mysql", connection("mysql", f"{USERPASS}@tcp(h:3306)/")),
    ("database/config/mssql", connection("mssql", f"sqlserver://{USERPASS}@h:1433")),
    ("database/config/mongo", connection("mongodb", f"mongodb://{USERPASS}@h:27017/admin")),
    ("database/config/inline", connection("postgresql", f"postgresql://u:{MARKER}@h:5432/x")),  # left out
    ("database/roles/a", {"db_name": "pg", "creation_statements": ['CREATE ROLE "{{name}}";', "GRANT x;"],
                          "revocation_statements": ["DROP"], "default_ttl": "15m", "max_ttl": "1h"}),
    ("database/roles/policy", {"db_name": "pg2", "creation_statements": ["CREATE"],
                               "credential_config": {"password_policy": "pp"}}),
    ("database/roles/key", {"db_name": "pg", "creation_statements": ["CREATE"], "credential_type": "rsa_private_key",
                            "credential_config": {"key_bits": "4096"}}),
    # auth methods
    ("sys/auth/team/approle", {"type": "approle", "description": "team", "config": {"default_lease_ttl": "1h"}}),
    ("sys/auth/up", {"type": "userpass", "config": {"listing_visibility": "unauth"}}),
    ("sys/auth/up/tune", {k: [""] for k in (  # as the provider writes the lists it leaves unset
        "audit_non_hmac_request_keys", "audit_non_hmac_response_keys", "passthrough_request_headers", "allowed_response_headers")}),
    # userpass users (codify --only users): the password must never reach a file or the state
    ("auth/up/users/alice", {"password": MARKER, "token_policies": ["b", "a"], "token_ttl": "1h",
                             "token_bound_cidrs": ["10.0.0.1"], "token_type": "service"}),
    ("auth/up/users/bob", {"password": MARKER}),
    ("sys/auth/tuned", {"type": "userpass", "local": True, "config": {
        "token_type": "batch", "audit_non_hmac_request_keys": ["b", "a"], "default_lease_ttl": "90s", "max_lease_ttl": "2h"}}),
    ("sys/auth/ldap", {"type": "ldap"}), ("sys/auth/cert", {"type": "cert"}), ("sys/auth/github", {"type": "github"}),
    ("sys/auth/jwt", {"type": "jwt", "config": {"listing_visibility": "unauth"}}),
    ("auth/jwt/config", {"oidc_discovery_url": ISSUER, "bound_issuer": ISSUER, "default_role": "d",
                         "jwt_supported_algs": ["RS256", "ES256"]}),
    ("sys/auth/oidc", {"type": "oidc", "description": "sign in"}),
    ("auth/oidc/config", {"oidc_discovery_url": ISSUER, "oidc_client_id": "vault", "oidc_client_secret": MARKER,
                          "default_role": "d"}),
    ("sys/auth/unconfigured", {"type": "jwt"}),
    ("sys/auth/keys", {"type": "jwt"}),
    ("auth/keys/config", {"jwt_validation_pubkeys": [PUBLIC_KEY], "namespace_in_state": False}),
    ("sys/auth/kubernetes", {"type": "kubernetes"}),
    ("auth/kubernetes/config", {"kubernetes_host": "https://k:6443", "disable_local_ca_jwt": True,
                                "kubernetes_ca_cert": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
                                "token_reviewer_jwt": FAKE_JWT}),
    ("sys/auth/k2", {"type": "kubernetes"}),
    # auth roles
    ("auth/jwt/role/d", {"role_type": "jwt", "user_claim": "sub", "bound_audiences": ["z", "a"],
                         "bound_claims": {"repo": ["b", "a"], "n": "1"}, "bound_claims_type": "glob",
                         "claim_mappings": {"a": "b"}, "token_policies": ["p2", "p1"], "token_ttl": "10m"}),
    ("auth/oidc/role/d", {"user_claim": "email", "allowed_redirect_uris": ["http://b", "http://a"], "max_age": 60,
                          "oidc_scopes": ["profile"], "groups_claim": "groups", "bound_claims": {"g": ["x"]}}),
    ("auth/team/approle/role/r", {"token_policies": ["p"], "secret_id_ttl": "1h", "secret_id_num_uses": 3,
                                  "token_period": "1h", "token_bound_cidrs": ["10.0.0.0/8"]}),
    ("auth/team/approle/role/open", {"bind_secret_id": False, "secret_id_bound_cidrs": ["10.1.0.0/16"],
                                     "token_bound_cidrs": ["10.1.2.3"], "token_no_default_policy": True}),
    ("auth/kubernetes/role/app", {"bound_service_account_names": ["b", "a"], "bound_service_account_namespaces": ["ns"],
                                  "audience": "vault", "token_policies": ["p"], "token_max_ttl": 3600,
                                  "alias_name_source": "serviceaccount_name"}),
    ("auth/kubernetes/role/selector", {"bound_service_account_names": ["a"],
                                       "bound_service_account_namespace_selector": '{"matchLabels":{"x":"y"}}'}),
    # policies whose text is awkward in HCL
    ("sys/policies/acl/plain", {"policy": 'path "a/*" {\n  capabilities = ["read"]\n}\n'}),
    ("sys/policies/acl/no-newline", {"policy": 'path "a" { capabilities = ["read"] }'}),
    ("sys/policies/acl/templates", {"policy": '  # indented\n  path "x/{{identity.entity.id}}" { capabilities = ["list"] } # ${a} %{b}\n\n'}),
    ("sys/policies/acl/windows", {"policy": 'path "a" {\r\n capabilities=["read"]\r\n}\r\n'}),
    ("sys/policies/acl/heredoc.x", {"policy": 'path "a" { capabilities = ["read"] }\n/*\nEOT\n*/\n'}),
    # system settings
    ("sys/audit/a1/x", {"type": "file", "description": 'to "stdout"', "options": {"file_path": "stdout", "log_raw": "false"}}),
    ("sys/audit/loc", {"type": "file", "local": True, "options": {"file_path": "/tmp/audit.log", "mode": "0644"}}),
    ("sys/policies/password/pp", {"policy": 'length = 20\nrule "charset" {\n  charset = "abc${x}"\n}\n'}),
    ("sys/policies/password/no-newline", {"policy": 'length=20 rule "charset" { charset="abc" }'}),
    ("sys/quotas/rate-limit/global", {"rate": 1000.5}),
    ("sys/quotas/rate-limit/mount", {"rate": 10, "path": "kv1", "interval": "2m", "block_interval": "30s"}),
    ("sys/quotas/rate-limit/path", {"rate": 5, "path": "pki/issue/*"}),
    ("sys/quotas/rate-limit/role", {"rate": 5, "path": "auth/team/approle", "role": "r"}),
]


# OpenBao has fewer plugins, and its audit devices are set in its configuration file
UNAVAILABLE = ("plugin not found in the catalog", "cannot enable audit device via API")


def say(text: str) -> None:
    print(text, file=sys.stderr)


def fill() -> None:
    addr, token = os.environ["VAULT_ADDR"], os.environ["VAULT_TOKEN"]
    done = 0
    for path, body in FIXTURE:
        req = urllib.request.Request(f"{addr}/v1/{path}", json.dumps(body).encode(), {"X-Vault-Token": token}, method="POST")
        try:
            urllib.request.urlopen(req, timeout=20).read()
            done += 1
        except urllib.error.HTTPError as e:
            why = e.read().decode()
            if not any(x in why for x in UNAVAILABLE):
                sys.exit(f"{path}: {e.code} {why}")
            print(f"skipped {path}: not on this server")
    done += groups(addr, token)
    print(f"wrote {done} objects")


def groups(addr: str, token: str) -> int:
    """Identity groups: one in another, and an external one that someone has signed in to."""
    def post(path: str, body: dict) -> dict:
        req = urllib.request.Request(f"{addr}/v1/{path}", json.dumps(body).encode(), {"X-Vault-Token": token}, method="POST")
        return json.loads(urllib.request.urlopen(req, timeout=20).read() or b"{}")

    def get(path: str) -> dict:
        req = urllib.request.Request(f"{addr}/v1/{path}", headers={"X-Vault-Token": token})
        return json.loads(urllib.request.urlopen(req, timeout=20).read())["data"]

    entity = post("identity/entity", {"name": "alice"})["data"]["id"]
    child = post("identity/group", {"name": "child", "member_entity_ids": [entity], "policies": ["b", "a"],
                                    "metadata": {"x": "1"}})["data"]["id"]
    post("identity/group", {"name": "Parent", "member_group_ids": [child]})
    post("identity/group", {"policies": ["p"]})  # Vault names it

    # A Transit key signs the tokens of a JWT method
    post("sys/mounts/signer", {"type": "transit"})
    post("signer/keys/jwt", {"type": "ecdsa-p256"})
    key = get("signer/keys/jwt")["keys"]["1"]["public_key"]
    post("sys/auth/signed", {"type": "jwt"})
    post("auth/signed/config", {"jwt_validation_pubkeys": [key]})
    post("auth/signed/role/r", {"role_type": "jwt", "user_claim": "sub", "groups_claim": "groups", "bound_audiences": ["x"]})
    ext = post("identity/group", {"name": "ext", "type": "external", "policies": ["p"]})["data"]["id"]
    accessor = get("sys/auth")["signed/"]["accessor"]
    post("identity/group-alias", {"name": "cn=ops,dc=x/y", "mount_accessor": accessor, "canonical_id": ext})

    def b64(x: bytes) -> str:
        return base64.urlsafe_b64encode(x).decode().rstrip("=")
    claims = {"sub": "bob", "aud": "x", "groups": ["cn=ops,dc=x/y"], "exp": int(time.time()) + 600, "iat": int(time.time())}
    signing = ".".join(b64(json.dumps(x).encode()) for x in ({"alg": "ES256", "typ": "JWT"}, claims))
    sig = post("signer/sign/jwt/sha2-256", {"input": base64.b64encode(signing.encode()).decode(), "marshaling_algorithm": "jws"})
    post("auth/signed/login", {"role": "r", "jwt": f"{signing}.{sig['data']['signature'].rpartition(':')[2]}"})
    if not get("identity/group/name/ext")["member_entity_ids"]:
        sys.exit("signing in didn't add anyone to the external group")
    return 7


def namespaces() -> None:
    addr, token = os.environ["VAULT_ADDR"], os.environ["VAULT_TOKEN"]

    def post(ns: str, path: str, body: dict) -> int:
        headers = {"X-Vault-Token": token, **({"X-Vault-Namespace": ns} if ns else {})}
        req = urllib.request.Request(f"{addr}/v1/{path}", json.dumps(body).encode(), headers, method="POST")
        try:
            return urllib.request.urlopen(req, timeout=20).status
        except urllib.error.HTTPError as e:
            if ns == "" and path.startswith("sys/namespaces/") and e.code in (400, 404, 405):
                return e.code
            sys.exit(f"{ns}/{path}: {e.code} {e.read().decode()}")

    if post("", "sys/namespaces/team-a", {"custom_metadata": {"owner": "payments"}}) >= 400:
        print("no namespaces on this server")
        return
    post("team-a", "sys/namespaces/apps", {})
    post("", "sys/namespaces/team-c", {})
    for ns, mount in (("team-a", "app-config"), ("team-a/apps", "web"), ("team-c", "service")):
        post(ns, f"sys/mounts/{mount}", {"type": "kv", "options": {"version": "2"}, "description": f"{ns} config"})
        post(ns, f"sys/policies/acl/{mount}-read", {"policy": f'path "{mount}/data/*" {{\n  capabilities = ["read"]\n}}\n'})
    post("team-a", "sys/mounts/transit", {"type": "transit"})
    post("team-a", "transit/keys/orders", {"type": "aes256-gcm96"})
    post("team-a", "sys/auth/approle", {"type": "approle"})
    post("team-a", "auth/approle/role/ci", {"token_policies": ["app-config-read"], "token_ttl": 3600})
    print("namespaces ready")


def check(apply: bool) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as z:
            for info in z.infolist():
                if MARKER.encode() in z.read(info):
                    sys.exit(f"{info.filename} holds a secret value")
                to = Path(tmp) / Path(info.filename).relative_to("opentofu")
                to.parent.mkdir(parents=True, exist_ok=True)
                to.write_bytes(z.read(info))
        # The namespace codified from, then each one below it in its folder
        folders = sorted((f.parent for f in Path(tmp).rglob("versions.tf")), key=lambda f: len(f.parts))
        for folder in folders:
            if folder != Path(tmp):
                say(f"-- namespace folder {folder.relative_to(tmp)}/")
            check_folder(folder, apply, top=folder == Path(tmp))


def vars_tf(folder: Path) -> str:
    f = folder / "variables.tf"
    text = f.read_text() if f.exists() else ""
    # only those without a default
    return "".join(b for b in re.findall(r'^variable "[^"]+" \{\n(?:.*\n)*?^\}\n', text, re.M) if "default" not in b)


def check_folder(tmp: Path, apply: bool, top: bool) -> None:
    def tofu(*args: str, ok: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess:
        r = subprocess.run(["tofu", f"-chdir={tmp}", *args], text=True, capture_output=True)
        if r.returncode not in ok:
            sys.exit(f"tofu {args[0]} in {tmp.name}: exit {r.returncode}\n{r.stdout[-4000:]}\n{r.stderr[-4000:]}")
        return r

    fmt = tofu("fmt", "-check", ok=(0, 3))
    if fmt.stdout.strip():
        sys.exit(f"not formatted as tofu fmt does: {fmt.stdout}")
    tofu("init", "-no-color")
    # userpass passwords have no default; importing doesn't send them, so any value does
    for name in re.findall(r'^variable "(\w+)"', vars_tf(tmp), re.M):
        os.environ[f"TF_VAR_{name}"] = "stand-in-password"
    tofu("plan", "-no-color", "-input=false", "-out=plan.out")
    changes = json.loads(tofu("show", "-json", "plan.out").stdout)["resource_changes"]
    dirty = 0
    for r in changes:
        c = r["change"]
        if c["actions"] == ["no-op"] and c.get("importing"):
            continue
        dirty += 1
        before, after = c.get("before") or {}, c.get("after") or {}
        fields = sorted(k for k in {*before, *after} if before.get(k) != after.get(k))
        say(f"NOT CLEAN {r['address']}: {'/'.join(c['actions'])} {', '.join(fields)}")
    if dirty or not changes:
        sys.exit(f"{dirty} of {len(changes)} objects would change")
    say(f"plan: {len(changes)} to import, nothing to change")
    if apply:
        tofu("apply", "-no-color", "plan.out")
        if MARKER in (Path(tmp) / "terraform.tfstate").read_text():
            sys.exit("the state holds a secret value")
        tofu("plan", "-no-color", "-input=false", "-detailed-exitcode")
        say("applied: the second plan is empty")
        if top:
            print(tofu("show", "-json").stdout)


if __name__ == "__main__":
    {"fill": fill, "plan": lambda: check(False), "apply": lambda: check(True), "namespaces": namespaces}[sys.argv[1]]()

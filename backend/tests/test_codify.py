"""Codify: a Vault's structure as OpenTofu. That a real `tofu plan` of it changes nothing is checked
by scripts/codify-check.sh; here, what's written, what's left out, and that no secret gets in."""

import base64
import io
import uuid
import zipfile

import httpx
import pytest
from lockstep import codify
from lockstep.codify import Source, Space, Text, duration, literal, text

pytestmark = pytest.mark.usefixtures("vaults")
MARKER = "MARKER-SECRET"


def tf(s: Source, **kw) -> dict[str, str]:
    return codify.files(codify.codify(s, **kw))


def database(url: str, **details) -> Source:
    return Source(mounts={"db": {"type": "database"}}, connections={("db", "x"): {
        "plugin_name": "postgresql-database-plugin", "connection_details": {"connection_url": url, **details}}})


# --------------------------------------------------------------------------- HCL


def test_strings_cant_start_a_template():
    assert literal('a "b" ${c} %{d}\n') == r'"a \"b\" $${c} %%{d}\n"'


@pytest.mark.parametrize("value, expected", [
    ("a\n", "<<EOT\na\nEOT"),
    ("a", "chomp(<<EOT\na\nEOT\n  )"),
    ("EOT\n", "<<EOT_\nEOT\nEOT_"),
    ("a\r\n", r'"a\r\n"'),
    ("${a}\n", "<<EOT\n$${a}\nEOT"),
])
def test_text_is_exact(value, expected):
    assert text(value) == expected


def test_durations_as_the_provider_writes_them():
    assert [duration(n) for n in (0, 90, 3600, 2764800)] == ["0s", "1m30s", "1h", "768h"]


# --------------------------------------------------------------------------- what's written


def test_names_are_unique_and_everything_is_imported():
    s = Source(mounts={"a-b": {"type": "kv"}, "a.b": {"type": "kv"}, "9": {"type": "kv"}})
    c = codify.codify(s)
    assert len({r.address for r in c.resources}) == 3
    out = codify.files(c)
    assert out["imports.tf"].count("import {") == 3 and 'id = "a.b"' in out["imports.tf"]
    assert 'resource "vault_mount" "_9"' in out["mounts.tf"]


def test_mounts_auth_methods_and_keys_are_protected_from_destroy():
    out = tf(Source(mounts={"t": {"type": "transit"}}, auth={"up": {"type": "userpass"}}, transit={("t", "k"): {}},
                    policies={"p": "x\n"}))
    assert all("prevent_destroy = true" in out[f] for f in ("mounts.tf", "auth.tf", "transit.tf"))
    assert "prevent_destroy" not in out["policies.tf"]


def test_roles_refer_to_the_mount_when_it_is_there():
    s = Source(mounts={"pki": {"type": "pki"}}, pki={("pki", "web"): {}})
    assert "= vault_mount.pki.path" in tf(s)["pki.tf"]
    assert '= "pki"' in tf(s, kinds={"pki"})["pki.tf"] and "mounts.tf" not in tf(s, kinds={"pki"})


def test_ignore_leaves_out_a_path_and_everything_under_it():
    s = Source(mounts={"pki": {"type": "pki"}, "kv": {"type": "kv"}}, auth={"jwt": {"type": "jwt"}},
               pki={("pki", "web"): {}}, roles={("jwt", "ci-a"): {"user_claim": "sub"}, ("jwt", "b"): {"user_claim": "sub"}},
               policies={"pki": "x\n", "test-1": "x\n"})
    paths = {r.path for r in codify.codify(s, ignore=["pki", "auth/jwt/role/ci-*", "policy:test-*"]).resources}
    assert paths == {"kv", "auth/jwt", "auth/jwt/role/b", "policy:pki"}


# --------------------------------------------------------------------------- secrets


@pytest.mark.parametrize("url", [
    f"postgresql://u:{MARKER}@h:5432/x", f"postgresql://u:{MARKER}/@h/x", f"u:{MARKER}@tcp(h:3306)/",
    f"host=h user=u password={MARKER}", f"sqlserver://h?user=u&password={MARKER}", f"server=h;Pwd = {MARKER}",
    f"postgresql://{{{{username}}}}:{{{{password}}}}@h/x?sslpassword={MARKER}",
])
def test_a_connection_with_its_password_in_the_url_is_left_out(url):
    c = codify.codify(database(url))
    assert [x["path"] for x in c.left_out if "password" in x["reason"]] == ["db/config/x"]
    assert MARKER not in "".join(codify.files(c).values())


@pytest.mark.parametrize("url", [
    "postgresql://{{username}}:{{password}}@h:5432/x?sslmode=disable", "{{username}}:{{ password }}@tcp(h:3306)/",
    "host=h user={{username}} password={{password}}", "postgresql://h:5432/x", "postgresql://u@h:5432/x",
])
def test_a_connection_with_placeholders_is_written(url):
    assert "database.tf" in tf(database(url))


@pytest.mark.parametrize("sql, redacted", [
    (f"CREATE LOGIN [{{{{name}}}}] WITH PASSWORD = '{MARKER}';", "CREATE LOGIN [{{name}}] WITH PASSWORD = '…';"),
    (f"CREATE LOGIN x WITH PASSWORD = N'{MARKER}'", "CREATE LOGIN x WITH PASSWORD = N'…'"),
    (f"CREATE USER 'u'@'%' IDENTIFIED BY '{MARKER}';", "CREATE USER 'u'@'%' IDENTIFIED BY '…';"),
    (f'ALTER ROLE "u" WITH LOGIN PASSWORD "{MARKER}"', 'ALTER ROLE "u" WITH LOGIN PASSWORD "…"'),
    (f"ALTER ROLE u PASSWORD 'it''s {MARKER}'", "ALTER ROLE u PASSWORD '…'"),
    (f"EXEC grant @user='u', @pwd={MARKER};", "EXEC grant @user='u', @pwd=…;"),
])
def test_a_credential_in_sql_is_redacted(sql, redacted):
    assert codify.redact_sql(sql) == redacted


@pytest.mark.parametrize("sql", [
    "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
    "CREATE LOGIN [{{name}}] WITH PASSWORD = '{{ password }}';", "CREATE USER '{{name}}'@'%' IDENTIFIED BY '{{password}}';",
    "SET password_encryption = 'scram-sha-256';", "ALTER ROLE u PASSWORD NULL;", "GRANT SELECT ON t TO \"{{name}}\";",
])
def test_sql_with_placeholders_is_left_alone(sql):
    assert codify.redact_sql(sql) == sql


def test_a_database_role_with_a_credential_in_its_statements_is_left_out():
    s = database("postgresql://h/x")
    s.database = {("db", "r"): {"db_name": "x", "creation_statements": ["CREATE ROLE \"{{name}}\";"],
                                "rollback_statements": [f"ALTER ROLE admin PASSWORD '{MARKER}';"]},
                  ("db", "ok"): {"db_name": "x", "creation_statements": ["CREATE ROLE \"{{name}}\" PASSWORD '{{password}}';"]}}
    c = codify.codify(s)
    assert [x["path"] for x in c.left_out if "password" in x["reason"]] == ["db/roles/r"]
    out = "".join(codify.files(c).values())
    assert MARKER not in out and "db_ok" in out


def test_a_connection_holding_more_than_codify_knows_is_left_out():
    c = codify.codify(database("postgresql://h/x", tls_certificate_key=MARKER))
    assert any("tls_certificate_key" in x["reason"] for x in c.left_out)
    assert MARKER not in "".join(codify.files(c).values())


def test_a_jwt_method_whose_provider_holds_credentials_is_left_out():
    c = codify.codify(Source(auth={"oidc": {"type": "oidc"}}, auth_config={"oidc": {
        "provider_config": {"provider": "gsuite", "gsuite_service_account": MARKER}}}))
    assert any(x["path"] == "auth/oidc" for x in c.left_out) and not c.resources
    assert MARKER not in "".join(codify.files(c).values())


def test_secrets_vault_hides_become_write_only_variables():
    out = tf(Source(auth={"oidc": {"type": "oidc"}}, auth_config={"oidc": {"oidc_client_id": "x", "oidc_client_secret": MARKER}}))
    assert "= var.auth_oidc_client_secret\n" in out["auth.tf"] and "oidc_client_secret_wo " in out["auth.tf"]
    v = out["variables.tf"]
    assert "ephemeral   = true" in v and "sensitive   = true" in v and v.count("default     = null") == 2
    assert MARKER not in "".join(out.values())


# --------------------------------------------------------------------------- a real Vault


@pytest.fixture
def mount(vaults):
    tag = f"cdf-{uuid.uuid4().hex[:6]}"
    with httpx.Client(base_url=f"{vaults[0]}/v1/", headers={"X-Vault-Token": "root-a"}, timeout=10) as a:
        a.post(f"sys/mounts/{tag}", json={"type": "pki", "config": {"max_lease_ttl": "2h"}}).raise_for_status()
        a.post(f"{tag}/roles/web", json={"allowed_domains": ["x.example"], "ttl": "1h"}).raise_for_status()
        yield tag
        a.delete(f"sys/mounts/{tag}")


def connect(client, **auth) -> str:
    r = client.post("/api/connections", json={"preset_id": 0, "auth": auth or {"method": "token", "token": "root-a"}})
    return r.json()["id"]


def test_api_returns_a_zip(client, mount):
    r = client.post("/api/config/codify", json={"conn_id": connect(client)})
    assert r.status_code == 200, r.text
    out = r.json()
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(out["zip"]))) as z:
        fs = {n: z.read(n).decode() for n in z.namelist()}
    assert f'= "{mount}"' in fs["opentofu/mounts.tf"]
    assert "max_lease_ttl_seconds = 7200" in fs["opentofu/mounts.tf"]
    assert '"x.example"' in fs["opentofu/pki.tf"] and f'id = "{mount}/roles/web"' in fs["opentofu/imports.tf"]
    assert "cubbyhole" not in fs["opentofu/mounts.tf"] and 'name   = "default"' not in fs["opentofu/policies.tf"]
    assert out["counts"]["pki"] >= 1 and out["missing"] == []
    assert any(x["path"] == f"{mount}/" for x in out["left_out"])


def test_api_takes_kinds_and_says_when_nothing_matches(client, mount):
    conn = connect(client)
    out = client.post("/api/config/codify", json={"conn_id": conn, "kinds": ["pki"]}).json()
    assert set(out["counts"]) == {"pki"}
    out = client.post("/api/config/codify", json={"conn_id": conn, "kinds": ["pki"], "ignore": ["*"]}).json()
    assert out["zip"] is None and out["counts"] == {}
    assert client.post("/api/config/codify", json={"conn_id": conn, "kinds": ["nope"]}).status_code == 422


def test_a_token_that_cant_list_mounts_is_told_so(client):
    r = client.post("/api/config/codify", json={"conn_id": connect(client, method="userpass", username="carol", password="password")})
    assert r.status_code == 400 and "sys/mounts" in r.json()["detail"]["message"]


def test_cli_writes_a_directory_or_a_zip_and_never_overwrites(vaults, mount, tmp_path, monkeypatch, capsys):
    for var in ("VAULT_TOKEN", "VAULT_NAMESPACE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("LOCKSTEP_VAULT_TOKEN", "root-a")
    from lockstep.cli import main
    cmd = ["config", "codify", "--vault-addr", vaults[0], "--only", "mounts", "--only", "pki"]
    assert main([*cmd, "--out", str(tmp_path / "d")]) == 0
    assert "Secrets engines: " in capsys.readouterr().err
    assert mount in (tmp_path / "d" / "mounts.tf").read_text() and not (tmp_path / "d" / "policies.tf").exists()
    assert main([*cmd, "--out", str(tmp_path / "x.zip")]) == 0
    assert zipfile.is_zipfile(tmp_path / "x.zip")
    capsys.readouterr()
    for existing in ("d", "x.zip"):
        assert main([*cmd, "--out", str(tmp_path / existing)]) == 2
    assert "isn't an empty directory" in capsys.readouterr().err


def test_text_marks_heredocs():
    assert "<<EOT" in codify._body([("a", Text("x\n"))])


def test_a_list_the_provider_left_unset_is_not_tuning():
    unset = {"default_lease_ttl": 3600, "audit_non_hmac_request_keys": [""]}
    s = Source(auth={"up": {"type": "userpass", "config": {"audit_non_hmac_request_keys": [""]}}}, auth_tune={"up": unset})
    assert "tune" not in tf(s)["auth.tf"]
    s.auth["up"]["config"]["listing_visibility"] = "unauth"
    assert "tune {" in tf(s)["auth.tf"] and '[""]' not in tf(s)["auth.tf"]


# --------------------------------------------------------------------------- system settings


def system(**more) -> Source:
    return Source(auth={"ldap": {"type": "ldap", "accessor": "acc-1"}}, system={
        "identity/group/ops": {"id": "g1", "name": "ops", "type": "internal", "policies": ["b", "a"], "member_group_ids": ["g2", "gone"]},
        "identity/group/staff": {"id": "g2", "name": "staff", "type": "external", "member_entity_ids": ["e1"], "alias": {
            "id": "a1", "name": "cn=staff", "mount_accessor": "acc-1"}}, **more})


def test_groups_refer_to_each_other_and_to_their_method():
    c = codify.codify(system())
    out = codify.files(c)
    assert "member_group_ids = [vault_identity_group.staff.id, \"gone\"]" in out["system.tf"]
    assert "mount_accessor = vault_auth_backend.ldap.accessor" in out["system.tf"]
    assert "e1" not in out["system.tf"]  # signing in decides who's in an external group
    assert {r.import_id for r in c.resources if r.kind == "system"} == {"g1", "g2", "a1"}
    # without the auth methods, the accessor itself
    assert 'mount_accessor = "acc-1"' in codify.files(codify.codify(system(), {"system"}))["system.tf"]


def test_audit_devices_are_protected_and_their_credentials_left_out():
    file = {"type": "file", "options": {"file_path": "stdout"}, "local": True}
    http = {"type": "http", "options": {"uri": "https://x", "headers": MARKER}}
    c = codify.codify(system(**{"sys/audit/a/b": file, "sys/audit/http": http}))
    out = codify.files(c)
    block = out["system.tf"].split('"vault_audit"')[1].split("\nresource")[0]
    assert "prevent_destroy = true" in block and "ignore_changes  = [local]" in block and 'path  = "a/b"' in block
    assert MARKER not in "".join(out.values()) and any("headers" in x["reason"] for x in c.left_out)


def test_a_quota_for_the_whole_vault_isnt_told_to_be_inherited():
    q = {"type": "rate-limit", "rate": 5, "interval": 1, "group_by": "ip", "inheritable": True}
    out = codify.files(codify.codify(system(**{"sys/quotas/rate-limit/all": {**q, "path": ""},
                                               "sys/quotas/rate-limit/ns": {**q, "path": "team/"}})))["system.tf"]
    whole, ns = out.split('"vault_quota_rate_limit"')[1:]
    assert "inheritable" not in whole and "interval" not in whole
    assert "inheritable = true" in ns and "ignore_changes = [inheritable]" in ns


def test_system_settings_can_be_left_out():
    assert "system.tf" not in tf(system(), kinds={"mounts", "auth"})
    assert "system.tf" not in tf(system(), ignore=["identity/group/*"])  # nor the aliases of those groups


# --------------------------------------------------------------------------- child namespaces


def tree(*spaces: Space, **kw) -> dict[str, str]:
    return codify.tree_files(codify.codify_spaces(list(spaces), **kw), source="Bao")


def test_one_namespace_writes_what_it_always_has():
    s = Source(mounts={"kv": {"type": "kv"}}, policies={"p": "x\n"})
    assert tree(Space(source=s)) == codify.files(codify.codify(s), source="Bao")
    t = codify.codify_spaces([Space(namespace="admin", source=s)])
    assert codify.tree_files(t, source="Bao") == codify.files(codify.codify(s), source="Bao", namespace="admin")


def test_each_child_namespace_gets_a_folder_with_its_namespace_in_the_provider():
    kv = Source(mounts={"kv": {"type": "kv"}})
    out = tree(Space(source=kv, children={"team-a": {}}),
               Space(path="team-a", namespace="team-a", source=kv, children={"apps": {}}),
               Space(path="team-a/apps", namespace="team-a/apps", source=Source(policies={"p": "x\n"})))
    assert 'provider "vault" {}' in out["versions.tf"]
    assert 'namespace = "team-a"' in out["team-a/versions.tf"]
    assert 'namespace = "team-a/apps"' in out["team-a/apps/versions.tf"]
    assert 'path = "kv"' in out["team-a/mounts.tf"] and "team-a/apps/policies.tf" in out
    assert "VAULT_NAMESPACE=" not in out["team-a/README.md"] and "team-a/apps" in out["team-a/apps/README.md"]
    assert "`team-a/`" in out["README.md"] and "`team-a/apps/`" in out["README.md"]


def test_a_namespace_is_adopted_by_its_parent_and_protected():
    out = tree(Space(source=Source(), children={"team-a": {"owner": "payments"}, "team-c": {}}),
               Space(path="team-a", namespace="team-a", source=Source()),
               Space(path="team-c", namespace="team-c", source=Source()))
    ns = out["namespaces.tf"]
    assert 'resource "vault_namespace" "team_a"' in ns and 'path = "team-a"' in ns
    assert '"owner" = "payments"' in ns and ns.count("custom_metadata") == 1
    assert ns.count("prevent_destroy = true") == 2
    assert 'to = vault_namespace.team_a\n  id = "team-a"' in out["imports.tf"]


def test_namespaces_are_counted_and_what_they_leave_out_says_where():
    t = codify.codify_spaces([Space(source=Source(), children={"team-a": {}}),
                              Space(path="team-a", namespace="team-a", source=Source(mounts={"kv": {"type": "kv"}}),
                                    missing=["list on sys/namespaces"])])
    assert t.counts == {"mounts": 1, "namespaces": 1}
    assert {"path": "team-a/kv/", "reason": "kv: its secrets, and KV settings such as versions kept"} in t.left_out
    assert t.missing == ["team-a/: list on sys/namespaces"] and len(t.resources) == 2


def test_ignore_leaves_out_a_namespace_and_everything_in_it():
    kv = Source(mounts={"kv": {"type": "kv"}})
    out = tree(Space(source=kv, children={"team-a": {}, "team-c": {}}),
               Space(path="team-a", namespace="team-a", source=kv), Space(path="team-c", namespace="team-c", source=kv,
                                                                            children={"x": {}}),
               Space(path="team-c/x", namespace="team-c/x", source=kv), ignore=["sys/namespaces/team-c", "policy:*"])
    assert "team-a/mounts.tf" in out and not any(f.startswith("team-c/") for f in out)
    assert '"team-c"' not in out["namespaces.tf"]


def test_a_namespace_that_couldnt_be_read_is_still_adopted_and_said_so():
    t = codify.codify_spaces([Space(source=Source(), children={"team-a": {}}),
                              Space(path="team-a", namespace="team-a", source=None, missing=["read on sys/mounts and sys/auth"])])
    out = codify.tree_files(t, source="Bao")
    assert "namespaces.tf" in out and not any(f.startswith("team-a/") for f in out)
    assert t.missing == ["team-a/: read on sys/mounts and sys/auth"]
    assert "team-a/: read on sys/mounts and sys/auth" in out["README.md"]


# --------------------------------------------------------------------------- the namespace codified from


def test_the_namespace_codified_from_is_named_in_the_provider():
    out = tree(Space(namespace="org/group/product", source=Source(mounts={"kv": {"type": "kv"}})))
    assert 'provider "vault" {\n  namespace = "org/group/product"\n}' in out["versions.tf"]
    assert "VAULT_NAMESPACE=" not in out["README.md"] and "org/group/product" in out["README.md"]


def test_a_nested_namespace_gets_a_folder_that_adopts_it_and_the_namespaces_above():
    out = tree(Space(namespace="org/group/product", source=Source(mounts={"kv": {"type": "kv"}}),
                     parents=[("org", {"owner": "platform"}), ("org/group", None), ("org/group/product", {})]))
    v, ns, imp = (out[f"namespace-path/{f}"] for f in ("versions.tf", "namespaces.tf", "imports.tf"))
    assert 'provider "vault" {}' in v
    assert 'alias     = "org"\n  namespace = "org"' in v and 'alias     = "org_group"\n  namespace = "org/group"' in v
    assert ns.count('resource "vault_namespace"') == 3 and ns.count("prevent_destroy = true") == 3
    assert 'resource "vault_namespace" "org" {\n  path = "org"\n  custom_metadata = {\n    "owner" = "platform"\n  }' in ns
    group = ns.split('"vault_namespace" "org_group"')[1].split("\nresource")[0]
    assert "provider   = vault.org" in group and "depends_on = [vault_namespace.org]" in group
    assert 'path       = "group"' in group and "custom_metadata" not in group  # unread: left as it is
    product = ns.split('"vault_namespace" "org_group_product"')[1]
    assert "provider   = vault.org_group" in product and 'path       = "product"' in product
    assert 'to       = vault_namespace.org_group\n  id       = "group"\n  provider = vault.org' in imp
    assert 'to = vault_namespace.org\n  id = "org"' in imp
    readme = out["namespace-path/README.md"]
    assert "before" in readme and "own state" in readme and "org/group" in readme
    assert "`namespace-path/`" in out["README.md"]


def test_the_root_namespace_and_a_top_level_one_get_no_folder_of_parents():
    kv = Source(mounts={"kv": {"type": "kv"}})
    assert not any(f.startswith("namespace-path/") for f in tree(Space(source=kv)))
    out = tree(Space(namespace="team-a", source=kv, parents=[("team-a", {})]))
    assert "namespace-path/namespaces.tf" in out and "alias" not in out["namespace-path/versions.tf"]


class FakeVault:
    """A client in one namespace, answering GET sys/namespaces/<child> from `known`."""

    def __init__(self, ns: str, known: dict[str, dict | None]):
        self.ns, self.known = ns, known

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return None

    async def request(self, method: str, path: str) -> dict:
        from lockstep.vault import VaultError
        if path in ("sys/mounts", "sys/auth"):
            return {"data": {}}
        if method == "GET" and path.startswith("sys/namespaces/"):
            full = codify._join(self.ns, path.removeprefix("sys/namespaces/"))
            if self.known.get(full) is None:
                raise VaultError(403, "permission denied")
            return {"data": {"custom_metadata": self.known[full]}}
        raise VaultError(404, "")


async def test_reading_a_nested_namespace_reads_the_ones_above_where_it_can():
    known = {"org": {"owner": "platform"}, "org/group": None, "org/group/product": {}}
    spaces = await codify.read_spaces(FakeVault("org/group/product", known), lambda ns: FakeVault(ns, known),
                                      base="org/group/product")
    assert spaces[0].parents == [("org", {"owner": "platform"}), ("org/group", None), ("org/group/product", {})]
    spaces = await codify.read_spaces(FakeVault("", known), lambda ns: FakeVault(ns, known))
    assert spaces[0].parents == []


# --------------------------------------------------------------------------- userpass users


def userpass() -> Source:
    return Source(auth={"up": {"type": "userpass"}}, users={
        ("up", "alice"): {"token_policies": ["b", "a"], "token_ttl": 3600, "token_type": "default", "token_bound_cidrs": ["10.0.0.1"]},
        ("up", "bob"): {"policies": ["x"]}})


def test_userpass_users_are_left_out_unless_asked_for():
    c = codify.codify(userpass())
    assert not any(r.type == "vault_userpass_auth_backend_user" for r in c.resources)
    assert any(x["path"] == "auth/up/" and "users" in x["reason"] for x in c.left_out)


def test_userpass_users_are_written_with_a_password_variable_each():
    c = codify.codify(userpass(), {"auth", "users"})
    out = codify.files(c)
    alice = out["users.tf"].split('"vault_userpass_auth_backend_user" "up_alice"')[1].split("\nresource")[0]
    assert "mount               = vault_auth_backend.up.path" in alice and 'username            = "alice"' in alice
    assert 'token_bound_cidrs   = ["10.0.0.1"]' in alice  # as Vault has it, unlike a role's
    assert 'token_policies      = ["a", "b"]' in alice and "token_ttl           = 3600" in alice and "token_type" not in alice
    assert "password_wo         = var.auth_up_alice_password" in alice
    assert "password_wo_version = var.auth_up_alice_password_version" in alice
    assert 'id = "auth/up/users/alice"' in out["imports.tf"] and 'token_policies      = ["x"]' in out["users.tf"]
    assert not any(x["path"] == "auth/up/" for x in c.left_out)
    v = out["variables.tf"].split('variable "auth_up_alice_password" {')[1].split("}")[0]
    assert "default" not in v and "sensitive   = true" in v and "ephemeral   = true" in v
    readme = out["README.md"]
    assert "## Userpass users" in readme and "resets" in readme and "auth_up_alice_password" in readme
    assert c.counts["users"] == 2


def test_users_without_their_method_name_the_mount():
    assert 'mount               = "up"' in codify.files(codify.codify(userpass(), {"users"}))["users.tf"]


def test_api_reads_userpass_users_when_asked(client):
    conn = connect(client)
    out = client.post("/api/config/codify", json={"conn_id": conn, "kinds": ["auth", "users"]}).json()
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(out["zip"]))) as z:
        users, imports = (z.read(f"opentofu/{f}.tf").decode() for f in ("users", "imports"))
    assert 'id = "auth/userpass/users/carol"' in imports and "vault_userpass_auth_backend_user" in users and out["counts"]["users"] >= 1
    assert "users" not in client.post("/api/config/codify", json={"conn_id": conn}).json()["counts"]

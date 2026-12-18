"""Vault configuration compared across two Vaults: mounts, auth methods, their tuning and config."""

import uuid

import httpx
import pytest

from conftest import has_plugin_b, is_openbao_b
from lockstep.api.vaultconfig import HIDDEN, _public, diff, normalise_mount, pair, product, sensitive

pytestmark = pytest.mark.usefixtures("vaults")


def test_normalise_and_diff():
    m = {"type": "kv", "accessor": "kv_1", "uuid": "u", "local": False, "options": {"version": "2"},
         "config": {"default_lease_ttl": 0, "max_lease_ttl": 3600, "listing_visibility": ""},
         "plugin_version": "", "running_plugin_version": "v0.25.0+builtin", "description": ""}
    n = normalise_mount(m)
    assert _public(n) == {"type": "kv", "options": {"version": "2"}, "config": {"max_lease_ttl": 3600},
                          "plugin_version": "builtin"}
    # built-in plugins differ only with the server's version (or Vault against OpenBao): not drift
    assert normalise_mount({**m, "running_plugin_version": "v2.7.3+builtin.bao"}) == normalise_mount(m)
    assert normalise_mount({**m, "plugin_version": "v0.3.1"})["plugin_version"] == "v0.3.1"  # a pinned external plugin
    # a default false (local) is dropped; a real setting is kept
    assert normalise_mount({**m, "local": True})["local"] is True
    assert diff({"config": {"a": 1, "b": 2}}, {"config": {"a": 1, "b": 3}, "x": True}) == [
        {"field": "config.b", "left": 2, "right": 3}, {"field": "x", "left": None, "right": True}]
    ldap = normalise_mount({"type": "ldap", "bindpass": "x", "client_secret": "y", "url": "ldap://h"})
    assert ldap["bindpass"] == HIDDEN and ldap["client_secret"] == HIDDEN and "x" not in str(ldap)


def test_which_fields_are_sensitive():
    for name in ("password", "bindpass", "client_secret", "oidc_client_secret", "token_reviewer_jwt", "private_key",
                 "secret_key", "credentials", "keytab", "token"):
        assert sensitive(name) == "sensitive", name
    # settings that only sound secret
    for name in ("password_policy", "credential_type", "credential_config", "secret_type", "secret_id_bound_cidrs",
                 "secret_id_ttl", "jwt_validation_pubkeys", "disable_local_ca_jwt", "token_type", "token_ttl", "max_ttl"):
        assert sensitive(name) is None, name
    # unknown fields the safety net catches
    assert sensitive("api_secret") == sensitive("bearer_token") == sensitive("ssh_private_blob") == "name looks sensitive"


def test_sensitive_values_are_not_compared_and_settings_are():
    from lockstep.api.vaultconfig import _engine_clean
    role = {"db_name": "orders", "credential_type": "rsa_private_key", "credential_config": {"key_bits": 2048},
            "password_policy": "strong", "default_ttl": 0}
    a = {**_engine_clean("roles", role), "_returned": sorted(role)}
    b = {**_engine_clean("roles", {**role, "credential_type": "password", "password_policy": "weak"}), "_returned": sorted(role)}
    [p] = pair({"database/roles/app": a}, {"database/roles/app": b})
    assert {f["field"] for f in p["fields"]} == {"credential_type", "password_policy"}  # compared, not dropped
    assert p["left"]["default_ttl"] == 0  # a 0 the server returns is kept
    # an LDAP connection's password: never compared, shown by name only
    l = {**_engine_clean("config", {"url": "ldap://a", "password": "hunter2", "insecure_tls": False}), "_returned": ["insecure_tls", "password", "url"]}
    r = {**_engine_clean("config", {"url": "ldap://a", "password": "s3cret!", "insecure_tls": True}), "_returned": ["insecure_tls", "password", "url"]}
    [q] = pair({"ldap/config/x": l}, {"ldap/config/x": r})
    assert q["fields"] == [{"field": "insecure_tls", "left": False, "right": True}]  # false is a setting
    assert q["not_compared"] == [{"field": "password", "reason": "sensitive"}]
    assert "hunter2" not in str(q) and "s3cret!" not in str(q)


def test_copy_keeps_settings_and_drops_secrets():
    from lockstep.api.configcopy import _clean_role
    out = _clean_role({"db_name": "orders", "credential_type": "rsa_private_key", "password_policy": "strong",
                       "password": "x", "client_secret": "y", "api_secret": "z"})
    assert out == {"db_name": "orders", "credential_type": "rsa_private_key", "password_policy": "strong"}


def test_product():
    bao = {"data": {"secret": {"kv/": {"running_plugin_version": "v2.7.3+builtin.bao"}}}}
    vault = {"data": {"secret": {"kv/": {"running_plugin_version": "v0.25.0+builtin"}}}}
    assert product({"version": "2.7.3"}, bao) == "OpenBao"
    assert product({"version": "1.21.4"}, vault) == "Vault"
    assert product({"version": "1.21.4+ent"}, vault) == "Vault Enterprise"
    assert product({"version": "1.21.4"}, {"_error": "denied"}) == "Vault"


def test_fields_only_one_server_has_are_set_aside():
    vault = {"max_ttl": 3600, "signature_bits": 256, "serial_number_source": "json-csr",
             "_returned": ["max_ttl", "serial_number_source", "signature_bits"]}
    bao = {"max_ttl": 7200, "not_before_bound": "permit",  # signature_bits 0 (automatic) was cleaned away
           "_returned": ["max_ttl", "not_before_bound", "signature_bits"]}
    [p] = pair({"pki/roles/web": vault}, {"pki/roles/web": bao})
    assert p["fields"] == [{"field": "max_ttl", "left": 3600, "right": 7200}] and p["status"] == "different"
    assert {f["field"]: f["reason"] for f in p["set_aside"]} == {
        "not_before_bound": "only the right server has this field", "serial_number_source": "only the left server has this field",
        "signature_bits": "automatic on one side"}
    assert "_returned" not in p["left"] and "_returned" not in p["right"]
    # auth methods: configuration fields only one server returns (OpenBao's JWT/OIDC `status`)
    v_jwt = {"type": "jwt", "description": "ci", "configuration": {"bound_issuer": "x"},
             "_returned": ["configuration.bound_issuer", "configuration.oidc_discovery_url"]}
    b_jwt = {"type": "jwt", "description": "CI", "configuration": {"bound_issuer": "x", "status": "valid"},
             "_returned": ["configuration.bound_issuer", "configuration.oidc_discovery_url", "configuration.status"]}
    [j] = pair({"jwt/": v_jwt}, {"jwt/": b_jwt})
    assert j["fields"] == [{"field": "description", "left": "ci", "right": "CI"}]
    assert [f["field"] for f in j["set_aside"]] == ["configuration.status"]
    # without field lists (mounts), nothing is set aside
    [m] = pair({"kv/": {"type": "kv", "x": 1}}, {"kv/": {"type": "kv"}})
    assert m["status"] == "different" and "set_aside" not in m


@pytest.fixture
def two(client, vaults):
    tag = uuid.uuid4().hex[:6]
    a = httpx.Client(base_url=f"{vaults[0]}/v1/", headers={"X-Vault-Token": "root-a"}, timeout=10)
    b = httpx.Client(base_url=f"{vaults[1]}/v1/", headers={"X-Vault-Token": "root-b"}, timeout=10)
    a.post(f"sys/mounts/cfg-{tag}", json={"type": "kv", "options": {"version": "2"}, "config": {"max_lease_ttl": "1h"}}).raise_for_status()
    b.post(f"sys/mounts/cfg-{tag}", json={"type": "kv", "options": {"version": "2"}, "config": {"max_lease_ttl": "2h"}}).raise_for_status()
    a.post(f"sys/mounts/cfg-only-{tag}", json={"type": "kv"}).raise_for_status()
    a.post(f"sys/auth/up-{tag}", json={"type": "userpass", "config": {"listing_visibility": "unauth"}}).raise_for_status()
    b.post(f"sys/auth/up-{tag}", json={"type": "userpass"}).raise_for_status()
    ids = [client.post("/api/connections", json={"preset_id": i, "auth": {"method": "token", "token": t}}).json()["id"]
           for i, t in ((0, "root-a"), (1, "root-b"))]
    yield tag, ids
    for v in (a, b):
        v.delete(f"sys/mounts/cfg-{tag}")
        v.delete(f"sys/auth/up-{tag}")
    a.delete(f"sys/mounts/cfg-only-{tag}")


def test_compare_two_vaults(client, two):
    tag, (ca, cb) = two
    r = client.post("/api/config/compare", json={"left": ca, "right": cb})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["overview"]["left"]["version"] and out["overview"]["left"]["sealed"] is False
    mounts = {p["path"]: p for p in out["mounts"]}
    cfg = mounts[f"cfg-{tag}/"]
    assert cfg["status"] == "different" and cfg["fields"] == [{"field": "config.max_lease_ttl", "left": 3600, "right": 7200}]
    assert mounts[f"cfg-only-{tag}/"]["status"] == "left_only"
    assert mounts["app-config/"]["status"] == "equal"
    assert mounts["sys/"]["system"] and not mounts["app-config/"]["system"]
    auth = {p["path"]: p for p in out["auth"]}
    up = auth[f"up-{tag}/"]
    assert up["status"] == "different" and up["fields"][0]["field"] == "config.listing_visibility"
    jwt = auth["jwt/"]
    assert "configuration" in jwt["left"] and jwt["left"]["configuration"]["bound_issuer"]
    assert out["summary"]["different"] >= 2


def test_overview_and_missing_rights(client, two):
    tag, (ca, cb) = two
    o = client.get("/api/config/overview", params={"conn_id": ca}).json()
    assert o["version"].startswith("1.") or o["version"].startswith("2.")
    carol = client.post("/api/connections", json={"preset_id": 0, "auth": {"method": "userpass", "username": "carol", "password": "password"}}).json()["id"]
    out = client.post("/api/config/compare", json={"left": carol, "right": cb}).json()
    assert "read on sys/mounts" in out["missing"]["left"]
    assert any(p["path"] == "app-config/" and p["left"] for p in out["mounts"])  # from the UI listing


def test_cli_config_compare(two, vaults, monkeypatch, capsys, tmp_path):
    tag, _ = two
    for var in ("VAULT_ADDR", "VAULT_TOKEN", "VAULT_NAMESPACE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("LOCKSTEP_LEFT_TOKEN", "root-a")
    monkeypatch.setenv("LOCKSTEP_RIGHT_TOKEN", "root-b")
    monkeypatch.chdir(tmp_path)
    from lockstep.cli import main
    assert main(["config", "compare", "--left-addr", vaults[0], "--right-addr", vaults[1]]) == 1
    out = capsys.readouterr().out
    assert f"different   secrets engine cfg-{tag}/" in out and "config.max_lease_ttl: 3600 → 7200" in out
    assert f"left only   secrets engine cfg-only-{tag}/" in out


def test_engine_roles_and_keys(client):
    left = client.post("/api/connections", json={"preset_id": 0, "auth": {"method": "token", "token": "root-a"}}).json()["id"]
    right = client.post("/api/connections", json={"preset_id": 1, "auth": {"method": "token", "token": "root-b"}}).json()["id"]
    out = client.post("/api/config/compare", json={"left": left, "right": right}).json()
    eng = {p["path"]: p for p in out["engines"]}
    assert eng["transit/keys/signing-key"]["status"] == "equal"
    app = eng["transit/keys/app-key"]
    assert app["status"] == "different" and app["type"] == "transit"
    assert {f["field"] for f in app["fields"]} == {"auto_rotate_period", "deletion_allowed"}
    assert not any(p.startswith("pki-dev/") or p.startswith("database/") for p in eng)  # only on Vault A
    if not has_plugin_b("secret", "ldap"):
        return  # OpenBao as Vault B: no LDAP secrets engine
    ldap = eng["directory/role/dev-users"]
    assert ldap["status"] == "different" and ldap["type"] == "ldap"
    assert [f["field"] for f in ldap["fields"]] == ["max_ttl"]
    assert eng["directory/static-role/reporting"]["status"] == "equal"


def test_cloud_engine_objects_are_read():
    """Azure and GCP roles can't be created without the cloud, so check the reading with a stub."""
    import asyncio
    from lockstep.api.vaultconfig import read_engine_objects
    from lockstep.vault import VaultError

    objects = {"azure/roles": {"web": {"azure_roles": [{"role_name": "Reader", "scope": "/subscriptions/x"}], "ttl": 3600}},
               "gcp/roleset": {"ci": {"secret_type": "access_token", "bindings": {"//proj": ["roles/viewer"]},
                                      "service_account_email": "ci-123@p.iam.gserviceaccount.com"}},
               "gcp/static-account": {}, "gcp/impersonated-account": {"deploy": {"token_scopes": ["s"]}}}

    class Stub:
        async def request(self, method, path, **kw):
            if method == "LIST":
                if path not in objects:
                    raise VaultError(404, "not found", path)
                return {"data": {"keys": list(objects[path])}}
            base, name = path.rsplit("/", 1)
            return {"data": objects[base][name]}

    out, missing = asyncio.run(read_engine_objects(Stub(), {"azure/": {"type": "azure"}, "gcp/": {"type": "gcp"}}))
    assert out["azure/roles/web"]["azure_roles"][0]["role_name"] == "Reader" and out["azure/roles/web"]["kind"] == "roles"
    assert out["gcp/roleset/ci"]["engine"] == "gcp" and "gcp/impersonated-account/deploy" in out
    assert missing == []


def test_engine_clean_redacts():
    from lockstep.api.vaultconfig import _engine_clean
    d = _engine_clean("config", {"plugin_name": "pg", "connection_details": {"connection_url": "postgresql://app:hunter2@db/x", "username": "app", "password": "x"}})
    assert d["connection_details"] == {"connection_url": "postgresql://app:…@db/x", "username": "app", "password": HIDDEN}
    t = _engine_clean("config", {"connection_details": {"connection_url": "postgresql://{{username}}:{{password}}@db/x"}})
    assert t["connection_details"]["connection_url"].endswith("{{password}}@db/x")
    assert "keys" not in _engine_clean("keys", {"type": "aes", "keys": {"1": 123}, "latest_version": 3})
    r = _engine_clean("roles", {"db_name": "x", "creation_statements": ["CREATE LOGIN x WITH PASSWORD = 'hunter2';"]})
    assert r["creation_statements"] == ["CREATE LOGIN x WITH PASSWORD = '…';"]


def test_profile_pairs_mounts_rewrites_and_ignores(client, vaults):
    import uuid

    import httpx
    tag = uuid.uuid4().hex[:6]
    a = httpx.Client(base_url=f"{vaults[0]}/v1/", headers={"X-Vault-Token": "root-a"})
    b = httpx.Client(base_url=f"{vaults[1]}/v1/", headers={"X-Vault-Token": "root-b"})
    try:
        for c, env in ((a, "dev"), (b, "prod")):
            c.post(f"sys/mounts/certs-{env}-{tag}", json={"type": "pki", "description": f"{env} certificates"}).raise_for_status()
            c.post(f"certs-{env}-{tag}/roles/web", json={"allowed_domains": [f"{env}.example.com"], "max_ttl": "72h"}).raise_for_status()
        a.post(f"sys/mounts/scratch-{tag}", json={"type": "kv", "options": {"version": "2"}}).raise_for_status()
        left = client.post("/api/connections", json={"preset_id": 0, "auth": {"method": "token", "token": "root-a"}}).json()["id"]
        right = client.post("/api/connections", json={"preset_id": 1, "auth": {"method": "token", "token": "root-b"}}).json()["id"]

        out = client.post("/api/config/compare", json={"left": left, "right": right}).json()
        by = {p["path"]: p for p in out["mounts"]}
        assert by[f"certs-dev-{tag}/"]["status"] == "left_only" and by[f"scratch-{tag}/"]["status"] == "left_only"

        profile = {"name": "dev vs prod", "mappings": [{"left": "certs-dev-*", "right": "certs-prod-*"}],
                   "rewrites": [{"find": "dev", "replace": "prod"}], "ignore": ["scratch-*"]}
        out = client.post("/api/config/compare", json={"left": left, "right": right, "profile": profile}).json()
        assert out["profile"] == "dev vs prod"
        by = {p["path"]: p for p in out["mounts"]}
        m = by[f"certs-dev-{tag}/"]
        assert m["right_path"] == f"certs-prod-{tag}/" and m["status"] == "equal", m["fields"]
        assert f"certs-prod-{tag}/" not in by and f"scratch-{tag}/" not in by
        eng = {p["path"]: p for p in out["engines"]}
        role = eng[f"certs-dev-{tag}/roles/web"]
        assert role["right_path"] == f"certs-prod-{tag}/roles/web" and role["status"] == "equal", role["fields"]
        if is_openbao_b():  # each product returns PKI role fields the other doesn't have: set aside, not drift
            assert {"not_before_bound", "serial_number_source", "signature_bits"} <= {f["field"] for f in role["set_aside"]}
        assert "_returned" not in (role["left"] or {}) and "_returned" not in (role["right"] or {})
    finally:
        for c, env in ((a, "dev"), (b, "prod")):
            c.delete(f"sys/mounts/certs-{env}-{tag}")
        a.delete(f"sys/mounts/scratch-{tag}")


def test_map_path():
    from lockstep.api.vaultconfig import map_path
    from lockstep.policy.compare import ConfigProfile
    p = ConfigProfile(name="p", mappings=[{"left": "kv-dev", "right": "kv-prod"}, {"left": "kubernetes-*/", "right": "k8s-*/"}])
    assert map_path("kv-dev/", p) == "kv-prod/"
    assert map_path("kv-dev/roles/web", p) == "kv-prod/roles/web"
    assert map_path("kubernetes-eu/", p) == "k8s-eu/"
    assert map_path("other/", p) is None


def test_ldap_auth_false_is_compared_and_bindpass_never_shown(client, vaults):
    """Against the real Vaults: deny_null_bind false (its default is true) shows as false, not as
    unset, and the bind password appears nowhere in the answer."""
    if not has_plugin_b("auth", "ldap"):
        pytest.skip("Vault B has no LDAP auth method (OpenBao)")
    tag = uuid.uuid4().hex[:6]
    a = httpx.Client(base_url=f"{vaults[0]}/v1/", headers={"X-Vault-Token": "root-a"})
    b = httpx.Client(base_url=f"{vaults[1]}/v1/", headers={"X-Vault-Token": "root-b"})
    path = f"ldap-{tag}"
    try:
        for c, deny in ((a, False), (b, True)):
            c.post(f"sys/auth/{path}", json={"type": "ldap"}).raise_for_status()
            c.post(f"auth/{path}/config", json={"url": "ldap://directory.example", "binddn": "cn=lockstep",
                                                 "bindpass": f"bind-{tag}", "deny_null_bind": deny}).raise_for_status()
        left = client.post("/api/connections", json={"preset_id": 0, "auth": {"method": "token", "token": "root-a"}}).json()["id"]
        right = client.post("/api/connections", json={"preset_id": 1, "auth": {"method": "token", "token": "root-b"}}).json()["id"]
        r = client.post("/api/config/compare", json={"left": left, "right": right})
        assert f"bind-{tag}" not in r.text
        m = {p["path"]: p for p in r.json()["auth"]}[f"{path}/"]
        assert {"field": "configuration.deny_null_bind", "left": False, "right": True} in m["fields"], m["fields"]
    finally:
        for c in (a, b):
            c.delete(f"sys/auth/{path}")


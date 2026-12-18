"""`config compare --tofu-state`. That a real state is in step with the Vault it was applied to is
checked by scripts/codify-check.sh; here, each kind of drift, and that no secret gets out."""

import json
import uuid

import httpx
import pytest
from lockstep import configdrift
from lockstep.cli import main
from lockstep.codify import Source

MARKER = "MARKER-SECRET"
PROVIDER = "registry.opentofu.org/hashicorp/vault"


def res(type_: str, label: str = "x", /, **values) -> dict:
    return {"address": f"{type_}.{label}", "mode": "managed", "type": type_, "provider_name": PROVIDER, "values": values}


def state(*resources: dict) -> dict:
    return {"format_version": "1.0", "values": {"root_module": {"resources": list(resources)}}}


@pytest.fixture
def compare(tmp_path):
    def run(source: Source, *resources: dict, **kw) -> dict[str, dict]:
        f = tmp_path / "state.json"
        f.write_text(json.dumps(state(*resources)))
        managed, _ = configdrift.read_states([str(f)], None)
        return {o["path"]: o for o in configdrift.compare(managed, source, **kw).objects}
    return run


def fields(o: dict) -> dict[str, tuple]:
    return {f["field"]: (f["state"], f["vault"]) for f in o.get("fields", [])}


KV = Source(mounts={"kv": {"type": "kv", "options": {"version": "2"}, "config": {"max_lease_ttl": 3600}}})


def test_in_step_different_missing_and_unmanaged(compare):
    same = res("vault_mount", path="kv", type="kv", options={"version": "2"}, max_lease_ttl_seconds=3600, description=None)
    assert compare(KV, same)["kv"]["status"] == "equal"
    o = compare(KV, res("vault_mount", path="kv", type="kv", options={"version": "1"}, max_lease_ttl_seconds=7200))["kv"]
    assert o["status"] == "different"
    assert fields(o) == {"max_lease_ttl_seconds": (7200, 3600), "options": ({"version": "1"}, {"version": "2"})}
    out = compare(KV, res("vault_mount", path="gone/", type="kv"))
    assert (out["gone"]["status"], out["kv"]["status"]) == ("missing", "unmanaged")
    assert "kv" not in compare(KV, res("vault_mount", path="gone", type="kv"), managed_only=True)
    assert compare(KV, res("vault_mount", path="gone", type="kv"), ignore=["g*", "kv"]) == {}


def test_a_default_turned_off_in_vault_is_drift(compare):
    s = Source(mounts={"pki": {"type": "pki"}}, pki={("pki", "web"): {"require_cn": False, "ttl": 0, "not_before_duration": 60}})
    o = compare(s, res("vault_pki_secret_backend_role", backend="pki", name="web", require_cn=True, ttl="0",
                       not_before_duration="1m"))["pki/roles/web"]
    assert fields(o) == {"require_cn": (True, False)}


def test_order_only_matters_in_statements(compare):
    s = Source(mounts={"db": {"type": "database"}}, database={("db", "a"): {"db_name": "pg", "creation_statements": ["1", "2"]}},
               connections={("db", "pg"): {"plugin_name": "postgresql-database-plugin", "allowed_roles": ["a", "b"],
                                           "connection_details": {"connection_url": "postgresql://h/x"}}})
    conn = res("vault_database_secret_backend_connection", backend="db", name="pg", plugin_name="postgresql-database-plugin",
               allowed_roles=["b", "a"], postgresql=[{"connection_url": "postgresql://h/x", "password": MARKER}])
    role = res("vault_database_secret_backend_role", backend="db", name="a", db_name="pg", creation_statements=["2", "1"])
    out = compare(s, conn, role)
    assert out["db/config/pg"]["status"] == "equal"
    assert fields(out["db/roles/a"]) == {"creation_statements": (["2", "1"], ["1", "2"])}


def test_a_credential_in_statements_never_reaches_the_report(compare):
    s = Source(mounts={"db": {"type": "database"}}, database={
        ("db", "a"): {"db_name": "pg", "creation_statements": [f"CREATE ROLE x PASSWORD '{MARKER}';"]},
        ("db", "b"): {"db_name": "pg", "creation_statements": ["CREATE ROLE \"{{name}}\";"]}})
    a = res("vault_database_secret_backend_role", "a", backend="db", name="a", db_name="pg",
            creation_statements=[f"CREATE ROLE x PASSWORD '{MARKER}2';"])
    b = res("vault_database_secret_backend_role", "b", backend="db", name="b", db_name="pg",
            creation_statements=[f"CREATE ROLE x PASSWORD '{MARKER}';"])
    out = compare(s, a, b)
    assert MARKER not in json.dumps(out)
    assert out["db/roles/a"]["status"] == "not_compared" and "password" in out["db/roles/a"]["reason"]
    assert fields(out["db/roles/b"]) == {"creation_statements": (["CREATE ROLE x PASSWORD '…';"], ['CREATE ROLE "{{name}}";'])}


def test_tuning_is_compared_as_vault_resolves_it(compare):
    s = Source(auth={"up": {"type": "userpass", "config": {"listing_visibility": "unauth"}}},
               auth_tune={"up": {"default_lease_ttl": 2764800, "listing_visibility": "unauth", "passthrough_request_headers": [""]}})
    tune = {"default_lease_ttl": "768h", "max_lease_ttl": "", "listing_visibility": "", "passthrough_request_headers": None}
    o = compare(s, res("vault_auth_backend", path="up", type="userpass", tune=[tune]))["auth/up"]
    assert fields(o) == {"tune.listing_visibility": ("", "unauth")}


def test_jwt_roles_compare_claims_whatever_their_order(compare):
    s = Source(auth={"jwt": {"type": "jwt"}}, roles={("jwt", "d"): {"user_claim": "sub", "bound_claims": {"repo": ["b", "a"]}}})
    o = compare(s, res("vault_jwt_auth_backend_role", backend="jwt", role_name="d", user_claim="sub", bound_claims={"repo": "a,b"}))
    assert o["auth/jwt/role/d"]["status"] == "equal"


def test_engines_set_up_by_their_own_resource_are_managed(compare):
    s = Source(mounts={"aws": {"type": "aws"}, "db": {"type": "database"}}, auth={"corp": {"type": "ldap"}},
               connections={("db", "pg"): {"plugin_name": "postgresql-database-plugin"}})
    out = compare(s, res("vault_aws_secret_backend", path="aws", secret_key=MARKER), res("vault_ldap_auth_backend", path="corp", bindpass=MARKER),
                  res("vault_database_secrets_mount", path="db", postgresql=[{"name": "pg", "password": MARKER}]))
    assert {p: o["status"] for p, o in out.items()} == dict.fromkeys(("aws", "db", "auth/corp", "db/config/pg"), "not_compared")
    assert MARKER not in json.dumps(out)


def test_what_couldnt_be_read_isnt_called_missing(compare):
    s = Source(mounts={"pki": {"type": "pki"}}, auth={"jwt": {"type": "jwt"}},
               missing=["list on pki/roles", "read on auth/jwt/config"])
    out = compare(s, res("vault_pki_secret_backend_role", backend="pki", name="web"),
                  res("vault_jwt_auth_backend", path="jwt", oidc_discovery_url="https://x"))
    assert {o["status"] for p, o in out.items() if p != "pki"} == {"error"}


def test_secrets_in_the_state_never_come_out(compare):
    s = Source(mounts={"db": {"type": "database"}}, auth={"oidc": {"type": "oidc"}},
               auth_config={"oidc": {"oidc_client_id": "new"}},
               connections={("db", "pg"): {"plugin_name": "postgresql-database-plugin", "connection_details": {"connection_url": "postgresql://h/x"}}})
    out = compare(s, res("vault_database_secret_backend_connection", backend="db", name="pg", postgresql=[
                      {"connection_url": f"postgresql://u:{MARKER}@h/x", "password": MARKER, "private_key": MARKER}]),
                  res("vault_jwt_auth_backend", path="oidc", oidc_client_id="old", oidc_client_secret=MARKER,
                      provider_config={"gsuite_service_account": MARKER}),
                  res("vault_kv_secret_v2", path="x", data_json=MARKER))
    assert fields(out["auth/oidc"]) == {"oidc_client_id": ("old", "new")}
    assert fields(out["db/config/pg"])["connection_url"] == (configdrift.HIDDEN, "postgresql://h/x")
    assert MARKER not in json.dumps(out)


def test_states_that_cant_be_compared(tmp_path):
    f = tmp_path / "s.json"
    f.write_text(json.dumps(state(res("vault_mount", "a", path="kv"), res("vault_mount", "b", path="kv"))))
    with pytest.raises(configdrift.DriftError, match="Two resources manage kv: vault_mount.a"):
        configdrift.read_states([str(f)], None)
    f.write_text(json.dumps(state(res("vault_mount", path="kv", namespace="team"))))
    managed, warnings = configdrift.read_states([str(f)], None)
    assert managed == [] and "another namespace" in warnings[0]
    assert [m.path for m in configdrift.read_states([str(f)], "team/")[0]] == ["kv"]


def test_cli(vaults, tmp_path, monkeypatch, capsys):
    for var in ("VAULT_TOKEN", "VAULT_NAMESPACE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("LOCKSTEP_VAULT_TOKEN", "root-a")
    tag = f"drift-{uuid.uuid4().hex[:6]}"
    f = tmp_path / "state.json"
    f.write_text(json.dumps(state(res("vault_mount", path=tag, type="kv", description="from OpenTofu", options={"version": "2"}))))
    cmd = ["config", "compare", "--tofu-state", str(f), "--vault-addr", vaults[0]]
    with httpx.Client(base_url=f"{vaults[0]}/v1/", headers={"X-Vault-Token": "root-a"}, timeout=10) as a:
        assert main([*cmd, "--managed-only"]) == 1
        assert f"missing from Vault  secrets engine {tag}" in capsys.readouterr().out
        a.post(f"sys/mounts/{tag}", json={"type": "kv", "options": {"version": "2"}, "description": "by hand"}).raise_for_status()
        try:
            assert main(cmd) == 1
            out = capsys.readouterr().out
            assert f"different           secrets engine {tag}" in out and "description: from OpenTofu → by hand" in out
            assert "unmanaged           secrets engine app-config" in out and "cubbyhole" not in out
            a.post(f"sys/mounts/{tag}/tune", json={"description": "from OpenTofu"}).raise_for_status()
            assert main([*cmd, "--managed-only", "--json"]) == 0
            assert json.loads(capsys.readouterr().out)["summary"]["equal"] == 1
        finally:
            a.delete(f"sys/mounts/{tag}")
    assert main([*cmd, "--profile", "x"]) == 2
    assert main(["config", "compare", "--managed-only", "--left-addr", vaults[0]]) == 2


# --------------------------------------------------------------------------- system settings


def test_system_settings_in_step_and_not(compare):
    s = Source(system={"sys/policies/password/pp": {"policy": "length = 20\n"},
                       "sys/quotas/rate-limit/api": {"rate": 10, "interval": 1, "group_by": "ip", "path": "kv/"},
                       "sys/audit/file": {"type": "file", "options": {"file_path": "stdout"}},
                       "identity/group/ops": {"id": "g1", "type": "internal", "policies": ["a", "b"]}})
    out = compare(s, res("vault_password_policy", name="pp", policy="length = 20"),
                  res("vault_quota_rate_limit", name="api", rate=10, path="kv/", interval=None, group_by="ip"),
                  res("vault_audit", path="file", type="file", options={"file_path": "stdout"}),
                  res("vault_identity_group", name="ops", type="internal", policies=["b", "a"], external_policies=False))
    assert {o["status"] for o in out.values()} == {"equal"}
    out = compare(s, res("vault_password_policy", name="pp", policy="length = 8"),
                  res("vault_quota_rate_limit", name="api", rate=100, path="kv/"), res("vault_audit", path="gone", type="file"))
    assert fields(out["sys/quotas/rate-limit/api"]) == {"rate": (100, 10)}
    assert [out[p]["status"] for p in ("sys/policies/password/pp", "sys/audit/gone", "sys/audit/file", "identity/group/ops")] == [
        "different", "missing", "unmanaged", "unmanaged"]


def test_an_audit_devices_credentials_never_come_out(compare):
    s = Source(system={"sys/audit/http": {"type": "file", "options": {"file_path": "stdout", "log_raw": "true"}}})
    out = compare(s, res("vault_audit", path="http", type="http", options={"uri": "https://x", "headers": MARKER, "file_path": "stdout"}))
    assert fields(out["sys/audit/http"]) == {"type": ("http", "file"), "options.log_raw": (None, "true")}
    assert MARKER not in json.dumps(out)


def test_group_members_something_else_manages_arent_drift(compare):
    s = Source(system={"identity/group/ops": {"id": "g1", "type": "internal", "policies": ["added"], "member_entity_ids": ["e1"]},
                       "identity/group/ext": {"id": "g2", "type": "external", "member_entity_ids": ["e1"], "alias": {
                           "id": "a", "name": "cn=x", "mount_accessor": "acc"}}})
    flags = {"external_policies": True, "external_member_entity_ids": True, "external_member_group_ids": False}
    out = compare(s, res("vault_identity_group", "a", name="ops", type="internal", **flags),
                  res("vault_identity_group", "b", name="ext", type="external", member_entity_ids=[]),
                  res("vault_identity_group_alias", name="cn=x", mount_accessor="acc", canonical_id="g2"))
    assert {p: o["status"] for p, o in out.items()} == dict.fromkeys(
        ("identity/group/ops", "identity/group/ext", "identity/group-alias/acc/cn=x"), "equal")
    o = compare(s, res("vault_identity_group", name="ops", type="internal", policies=[], member_entity_ids=["e1"]))
    assert fields(o["identity/group/ops"]) == {"policies": ([], ["added"])}


def test_a_child_group_is_compared_by_its_id(compare):
    s = Source(system={"identity/group/a": {"id": "g1", "type": "internal", "member_group_ids": ["g2"]},
                       "identity/group/b": {"id": "g2", "type": "internal"}})
    assert compare(s, res("vault_identity_group", name="a", type="internal", member_group_ids=["g2"]))["identity/group/a"]["status"] == "equal"


@pytest.mark.parametrize("right", ["list on identity/group/name", "read on sys/audit", "read on sys/quotas/rate-limit/*"])
def test_system_settings_that_couldnt_be_read_are_errors(compare, right):
    out = compare(Source(missing=[right]), res("vault_identity_group", name="ops"), res("vault_audit", path="a/b", type="file"),
                  res("vault_quota_rate_limit", name="q", rate=1))
    assert sorted(o["status"] for o in out.values()) == ["error", "missing", "missing"]

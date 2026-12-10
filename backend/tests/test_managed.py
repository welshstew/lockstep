"""Objects OpenTofu or Terraform manages (LOCKSTEP_MANAGED_BY): marked in write reviews, optionally
blocked, and downloadable as an OpenTofu change."""

import json
import logging

import pytest
from pydantic import ValidationError

from lockstep import managed
from lockstep.config import PresetConnection, Settings, get_settings
from lockstep.session import Connection
from test_access import ctx, role  # noqa: F401  (the fixture)


def settings(*presets: dict, **kw) -> Settings:
    return Settings(session_key="x" * 32, preset_connections=[PresetConnection(**p) for p in presets], **kw)


def conn(preset_id=None, url="https://v") -> Connection:
    return Connection(name="c", url=url, token="t", auth_method="token", preset_id=preset_id)


def own(s, c, *keys):
    o = managed.owner(s, c, list(keys))
    return (o.name, o.block) if o else None


def test_patterns_for_every_vault_and_for_one():
    s = settings({"name": "P", "url": "https://v", "managed_by": {"terraform": ["auth/kubernetes/role/*"]},
                  "managed_writes": "block"},
                 {"name": "Q", "url": "https://w"},
                 managed_by={"opentofu": ["policy:payments-*", "sys/mounts/pki*"]})
    assert own(s, conn(1, "https://w"), "policy:payments-dev") == ("OpenTofu", False)
    assert own(s, conn(0), "policy:payments-dev") == ("OpenTofu", True)  # its "block" covers the server's patterns
    assert own(s, conn(0), "auth/kubernetes/role/app") == ("Terraform", True)
    assert own(s, conn(1, "https://w"), "auth/kubernetes/role/app") is None
    assert own(s, conn(0), "sys/mounts/pki-int") and own(s, conn(0), "policy:other") is None
    # An address typed by hand gets the rules of every preset there
    assert own(s, conn(None, "https://V/"), "auth/kubernetes/role/app") == ("Terraform", True)
    # A preset may relax the server's "block"
    s = settings({"name": "P", "url": "https://v", "managed_writes": "warn"},
                 managed_by={"opentofu": ["policy:*"]}, managed_writes="block")
    assert own(s, conn(0), "policy:x") == ("OpenTofu", False)
    assert own(s, conn(None, "https://other"), "policy:x") == ("OpenTofu", True)


def test_settings_from_the_environment(monkeypatch):
    monkeypatch.setenv("LOCKSTEP_MANAGED_BY", '{"opentofu": ["policy:x"]}')
    monkeypatch.setenv("LOCKSTEP_MANAGED_WRITES", "block")
    s = Settings(session_key="x" * 32)
    assert s.managed_by == {"opentofu": ["policy:x"]} and s.managed_writes == "block"
    monkeypatch.setenv("LOCKSTEP_MANAGED_BY", '{"ansible": ["x"]}')
    with pytest.raises(ValidationError):
        Settings(session_key="x" * 32)


@pytest.fixture
def manage(monkeypatch):
    def go(*patterns, writes="warn"):
        monkeypatch.setattr(get_settings(), "managed_by", {"opentofu": list(patterns)})
        monkeypatch.setattr(get_settings(), "managed_writes", writes)
    return go


POL = 'path "x/y" { capabilities = ["read"] }'


@pytest.mark.usefixtures("vaults")
def test_warn_marks_the_item_and_still_writes(client, ctx, manage, caplog):  # noqa: F811
    tag, v, mount, cid = ctx
    manage(f"policy:acc-{tag}-a")
    body = {"conn_id": cid, "policies": [{"name": f"acc-{tag}-a", "text": POL}, {"name": f"acc-{tag}-b", "text": POL}]}
    a, b = client.post("/api/access/preview", json=body).json()
    assert a["managed_by"] == "OpenTofu" and a["status"] == "ready"
    assert a["warnings"] == ["Managed by OpenTofu: its next apply reverts this."]
    assert b["managed_by"] is None and b["warnings"] == []
    with caplog.at_level(logging.INFO, logger="lockstep.audit"):
        out = client.post("/api/access/apply", json=body | {"confirm": True}).json()
    assert [i["status"] for i in out] == ["applied", "applied"]
    events = [json.loads(r.message) for r in caplog.records if r.name == "lockstep.audit"]
    logged = {e["target"]["name"]: e for e in events if e["event"] == "policy.write"}
    assert logged[f"acc-{tag}-a"]["managed_by"] == "OpenTofu" and "managed_by" not in logged[f"acc-{tag}-b"]
    # Nothing left to write: nothing to warn about
    assert client.post("/api/access/preview", json=body).json()[0]["managed_by"] is None


@pytest.mark.usefixtures("vaults")
def test_block_stops_the_direct_write_but_not_an_access_plan(client, ctx, manage, caplog):  # noqa: F811
    tag, v, mount, cid = ctx
    manage(f"auth/{mount}/role/*", writes="block")
    body = {"conn_id": cid, "roles": [role(mount, "app")], "policies": [{"name": f"acc-{tag}-b", "text": POL}]}
    pre = {i["id"]: i for i in client.post("/api/access/preview", json=body).json()}
    r = pre[f"role:{mount}/app"]
    assert r["status"] == "denied" and "Managed by OpenTofu" in r["problems"][0]
    with caplog.at_level(logging.INFO, logger="lockstep.audit"):
        out = {i["id"]: i for i in client.post("/api/access/apply", json=body | {"confirm": True}).json()}
    assert out[f"role:{mount}/app"]["status"] == "denied" and out[f"policy:acc-{tag}-b"]["status"] == "applied"
    assert v.get(f"auth/{mount}/role/app").status_code == 404
    assert any('"write.refused"' in m and f"auth/{mount}/role/app" in m for m in caplog.messages)

    plan = client.post("/api/access/plans", json={"conn_id": cid, "roles": [role(mount, "app")]}).json()
    out = client.post("/api/access/plans/apply", json={"conn_ids": [cid], "plan": plan, "confirm": True}).json()
    assert out[0]["status"] == "applied" and out[0]["managed_by"] == "OpenTofu"


def test_every_kind_of_item_has_a_key():
    from lockstep.api.access import Item, object_keys

    def keys(id_, kind):
        return object_keys(Item(id=id_, kind=kind, name="n", action="change", hash=None))
    assert "sys/mounts/pki" in keys("tune:secret:pki", "tune") and "sys/auth/jwt" in keys("tune:auth:jwt", "tune")
    assert "identity/group/ops" in keys("group:ops", "group")
    assert keys("engine:pki/roles/web", "engine") == ["pki/roles/web"]
    assert "policy:p" in keys("policy:p", "policy")
    assert keys("role:kubernetes/app", "role") == ["auth/kubernetes/role/app"]


@pytest.mark.usefixtures("vaults")
def test_download_as_an_opentofu_change(client, ctx, manage):  # noqa: F811
    tag, v, mount, cid = ctx
    a, b = f"acc-{tag}-a", f"acc-{tag}-b"
    v.put(f"sys/policies/acl/{a}", json={"policy": 'path "x" { capabilities = ["list"] }'}).raise_for_status()
    v.post(f"auth/{mount}/role/gone", json={"bound_service_account_names": ["a"],
                                            "bound_service_account_namespaces": ["b"]}).raise_for_status()
    manage(f"policy:{a}", f"auth/{mount}/role/*", writes="block")
    r = client.post("/api/access/opentofu", json={
        "conn_id": cid, "policies": [{"name": a, "text": POL}, {"name": b, "text": POL}],
        "roles": [role(mount, "app")], "delete_roles": [{"mount": mount, "name": "gone"}]})
    assert r.status_code == 200, r.text
    text = r.json()["text"]
    n = a.replace("-", "_")
    assert f'resource "vault_policy" "{n}"' in text and POL in text
    assert f'import {{\n  to = vault_policy.{n}\n  id = "{a}"\n}}' in text
    m = mount.replace("-", "_")
    assert f'resource "vault_kubernetes_auth_backend_role" "{m}_app"' in text
    assert f"to = vault_kubernetes_auth_backend_role.{m}_app" not in text  # new: nothing to import
    assert f"# auth/{mount}/role/gone is deleted" in text
    assert b not in text  # OpenTofu doesn't manage it
    # nothing managed: nothing to download
    r = client.post("/api/access/opentofu", json={"conn_id": cid, "policies": [{"name": b, "text": POL}]})
    assert r.status_code == 400


def test_generated_hcl_keeps_policy_text_and_values_literal():
    from lockstep.policy.bundle import BundlePolicy, policy_block
    from lockstep.policy.roles import RoleSpec, terraform_block
    # A line that would end the heredoc, and text OpenTofu would interpolate
    block = policy_block(BundlePolicy(name="p", text='path "x" {}\nEOT\npath "y/${z}" {}\n'), "p")
    marker = block.splitlines()[2].split("<<-")[1]
    assert marker != "EOT" and block.count(f"\n  {marker}\n") == 1 and "y/$${z}" in block
    spec = RoleSpec(kind="jwt", mount="jwt", name="r", body={"role_type": "jwt", "user_claim": "${var.x}"})
    assert 'user_claim = "$${var.x}"' in terraform_block(spec, "r")


# ---------------------------------------------------------------- managed_state: lists made from state

def tf_state(*resources: tuple, registry="registry.opentofu.org") -> dict:
    return {"format_version": "1.0", "values": {"root_module": {"resources": [
        {"address": f"{t}.{n}", "mode": "managed", "type": t, "provider_name": f"{registry}/hashicorp/vault", "values": v}
        for t, n, v in resources]}}}


STATE = tf_state(
    ("vault_policy", "pay", {"name": "Payments", "policy": "SECRET"}),
    ("vault_mount", "pki", {"path": "pki/int", "type": "pki"}),
    ("vault_auth_backend", "k8s", {"path": "kubernetes", "type": "kubernetes"}),
    ("vault_jwt_auth_backend", "ci", {"path": "jwt", "oidc_client_secret": "SECRET"}),
    ("vault_kubernetes_auth_backend_config", "k8s", {"backend": "kubernetes", "token_reviewer_jwt": "SECRET"}),
    ("vault_kubernetes_auth_backend_role", "app", {"backend": "kubernetes", "role_name": "app"}),
    ("vault_pki_secret_backend_role", "web", {"backend": "pki/int", "name": "web"}),
    ("vault_aws_secret_backend_role", "s3", {"backend": "aws", "name": "s3"}),
    ("vault_aws_secret_backend", "aws", {"path": "aws", "secret_key": "SECRET"}),
    ("vault_identity_group", "ops", {"name": "ops", "namespace": "team"}),
    ("vault_kv_secret_v2", "x", {"mount": "kv", "name": "SECRET", "data_json": "SECRET"}))
KEYS = {"policy:Payments", "sys/mounts/pki/int", "sys/auth/kubernetes", "sys/auth/jwt", "auth/kubernetes/config",
        "auth/kubernetes/role/app", "pki/int/roles/web", "aws/roles/s3", "sys/mounts/aws", "identity/group/ops"}


def test_config_managed_lists_names_and_no_values(tmp_path, capsys):
    from lockstep.cli import main
    src, out = tmp_path / "s.json", tmp_path / "m.json"
    src.write_text(json.dumps(STATE))
    assert main(["config", "managed", "--tofu-state", str(src), "--out", str(out)]) == 0
    got = json.loads(out.read_text())
    assert {o["key"] for o in got["objects"]} == KEYS and "SECRET" not in out.read_text()
    assert got["tool"] == "opentofu" and {"key": "identity/group/ops", "namespace": "team",
                                          "address": "vault_identity_group.ops"} in got["objects"]
    src.write_text(json.dumps({"format_version": "1.0", "resource_changes": []}))
    assert main(["config", "managed", "--tofu-state", str(src)]) == 2
    assert "plan, not state" in capsys.readouterr().err
    src.write_text(json.dumps(tf_state(("vault_policy", "p", {"name": "p"}), registry="registry.terraform.io")))
    assert main(["config", "managed", "--tofu-state", str(src)]) == 0
    assert json.loads(capsys.readouterr().out)["tool"] == "terraform"


def test_a_list_and_the_state_itself_both_say_who_owns_what(tmp_path):
    from lockstep import ownership
    src, lst = tmp_path / "s.json", tmp_path / "m.json"
    src.write_text(json.dumps(STATE))
    lst.write_text(ownership.from_state(STATE).model_dump_json())
    for f in (src, lst):
        s = settings({"name": "P", "url": "https://v", "managed_state": [str(f)], "managed_writes": "block"},
                     {"name": "Q", "url": "https://w"})
        o = managed.owner(s, conn(0), ["policy:payments"])  # Vault lowercases policy names
        assert o == ("OpenTofu", True, f"vault_policy.pay in {f.name}")
        assert own(s, conn(0), "sys/mounts/pki/int") and own(s, conn(0), "policy:other") is None
        assert own(s, conn(1, "https://w"), "policy:payments") is None
        # another namespace's objects aren't these
        ns = conn(0)
        ns.namespace = "team"
        assert own(s, ns, "identity/group/ops") and own(s, ns, "policy:payments") is None
        assert own(s, conn(0), "identity/group/ops") is None


def test_the_file_is_read_again_when_it_changes_and_kept_when_it_breaks(tmp_path, caplog):
    from lockstep import ownership
    f = tmp_path / "m.json"
    s = settings({"name": "P", "url": "https://v", "managed_state": [str(f)], "managed_writes": "block"})
    why, block = managed.unknown(s, conn(0))
    assert block and "m.json" in why and str(tmp_path) not in why  # never readable: says so, and no server paths

    def write(*keys):
        tmp = tmp_path / "new"
        tmp.write_text(ownership.ManagedList(objects=[{"key": k} for k in keys]).model_dump_json())
        tmp.replace(f)
    write("policy:a")
    assert own(s, conn(0), "policy:a") and managed.unknown(s, conn(0)) is None
    write("policy:bb")
    assert own(s, conn(0), "policy:bb") and own(s, conn(0), "policy:a") is None
    f.write_text('{"format": "lockstep.managed", "objects": "SECRET"}')
    assert own(s, conn(0), "policy:bb") and managed.unknown(s, conn(0)) is None
    f.unlink()
    assert own(s, conn(0), "policy:bb") and "SECRET" not in caplog.text and "Managed objects" in caplog.text


@pytest.mark.usefixtures("vaults")
def test_the_review_uses_the_list(client, ctx, monkeypatch, tmp_path):  # noqa: F811
    from lockstep import ownership
    tag, v, mount, cid = ctx
    f = tmp_path / "m.json"
    preset = PresetConnection(name="P", url=str(v.base_url).split("/v1")[0], managed_state=[str(f)], managed_writes="block")
    monkeypatch.setattr(get_settings(), "preset_connections", [preset])
    body = {"conn_id": cid, "policies": [{"name": f"acc-{tag}-a", "text": POL}, {"name": f"acc-{tag}-b", "text": POL}]}
    assert [i["status"] for i in client.post("/api/access/preview", json=body).json()] == ["denied", "denied"]
    f.write_text(ownership.ManagedList(objects=[{"key": f"policy:acc-{tag}-a", "address": "vault_policy.a"}]).model_dump_json())
    a, b = client.post("/api/access/preview", json=body).json()
    assert (a["status"], b["status"]) == ("denied", "ready") and "vault_policy.a in m.json" in a["problems"][0]
    preset.managed_writes = "warn"
    f.unlink()
    assert "reverts this" in client.post("/api/access/preview", json=body).json()[0]["warnings"][0]

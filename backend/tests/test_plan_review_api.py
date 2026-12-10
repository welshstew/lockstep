"""Reviewing an OpenTofu plan through the API (Policies -> Review an OpenTofu plan)."""

import json
import logging
import uuid
from pathlib import Path

import httpx
import pytest

from lockstep import tofu

FIX = Path(__file__).parent / "fixtures" / "tofu"
MARKER = "marker-value-that-must-not-leak"


def _plan(*changes: dict, **extra) -> dict:
    return {"format_version": "1.2", "terraform_version": "1.13.10", "resource_changes": list(changes), **extra}


def _policy(name: str, before: str | None, after: str | None, **more) -> dict:
    def side(t):
        return None if t is None else {"name": name, "policy": t, **more}
    return {"address": f"vault_policy.{name}", "mode": "managed", "type": "vault_policy",
            "provider_name": "registry.opentofu.org/hashicorp/vault",
            "change": {"actions": ["create"] if before is None else ["delete"] if after is None else ["update"],
                       "before": side(before), "after": side(after), "after_unknown": {}}}


READ = 'path "app-config/data/payments/*" { capabilities = ["read"] }'
WRITE = 'path "app-config/data/payments/*" { capabilities = ["read", "update"] }'


@pytest.fixture
def root(client, vaults):
    r = client.post("/api/connections", json={"preset_id": 0, "auth": {"method": "token", "token": "root-a"}})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_the_allow_list_is_the_one_the_server_reads(client):
    out = client.get("/api/policies/review/fields").json()
    assert out["provider_suffix"] == tofu.PROVIDER_SUFFIX
    assert out["types"] == {t: sorted(s.fields) for t, s in tofu.TYPES.items()}
    assert "vault_kv_secret_v2" not in out["types"]


def test_review_by_meaning_needs_no_connection(client):
    r = client.post("/api/policies/review", json={"plan": _plan(_policy("p", READ, WRITE), _policy("q", READ, READ + "\n"))})
    assert r.status_code == 200, r.text
    out = r.json()
    assert [(p["name"], p["kind"]) for p in out["policies"]] == [("p", "widens"), ("q", "formatting")]
    assert out["vault"] is None and out["tool_version"] == "1.13.10"


def test_the_same_review_as_the_command_line(client):
    doc = json.loads((FIX / "plan.json").read_text())
    from lockstep.policy.review import review
    out = client.post("/api/policies/review", json={"plan": doc}).json()
    assert out == review(*tofu.read_plan(doc)).model_dump()


def test_a_secret_in_the_plan_never_reaches_the_response_or_the_log(client, caplog):
    secret = {"address": "vault_kv_secret_v2.x", "mode": "managed", "type": "vault_kv_secret_v2",
              "provider_name": "registry.opentofu.org/hashicorp/vault",
              "change": {"actions": ["create"], "before": None, "after": {"data_json": MARKER}, "after_unknown": {}}}
    with caplog.at_level(logging.DEBUG):
        r = client.post("/api/policies/review", json={"plan": _plan(secret, _policy("p", READ, WRITE, extra=MARKER))})
    assert r.status_code == 200 and [p["name"] for p in r.json()["policies"]] == ["p"]
    assert MARKER not in r.text and MARKER not in caplog.text


@pytest.mark.parametrize(("doc", "says"), [
    ({"format_version": "1.0", "values": {}}, "state, not a plan"),
    ({"hello": MARKER}, "doesn't look like"),
    ({"resource_changes": "x"}, "isn't `tofu show -json` output"),
])
def test_a_file_that_isnt_a_plan_is_refused(client, doc, says):
    r = client.post("/api/policies/review", json={"plan": doc})
    assert r.status_code == 400 and says in r.json()["detail"]["message"] and MARKER not in r.text


def test_with_a_vault_secrets_and_holders_are_filled_in(client, root, vaults):
    name = f"review-{uuid.uuid4().hex[:6]}"
    a = httpx.Client(base_url=f"{vaults[0]}/v1/", headers={"X-Vault-Token": "root-a"}, timeout=10)
    group = {"name": name, "policies": [name]}
    a.post("identity/group", json=group).raise_for_status()
    try:
        out = client.post("/api/policies/review",
                          json={"plan": _plan(_policy(name, READ, WRITE)), "conn_id": root}).json()
    finally:
        a.delete(f"identity/group/name/{name}")
    p = out["policies"][0]
    assert p["granted_by"] == [f"identity/group/{name}"]
    assert [(s["mount"], s["column"]) for s in p["secrets"]] == [("app-config", "write")]
    assert "payments/db" in p["secrets"][0]["examples"]
    assert out["vault"]["addr"] == "Vault A" and out["vault"]["product"]


def test_several_vault_providers_are_reviewed_by_meaning_only(client, root):
    pc = {"vault": {"name": "vault"}, "vault.b": {"name": "vault", "alias": "b"}}
    out = client.post("/api/policies/review", json={
        "plan": _plan(_policy("p", READ, WRITE), configuration={"provider_config": pc}), "conn_id": root}).json()
    assert "2 Vault providers" in out["vault"]["notes"][0] and out["policies"][0]["secrets"] == []


def test_a_providers_other_namespace_is_reviewed_by_meaning_only(client, root):
    pc = {"vault": {"name": "vault", "expressions": {"namespace": {"constant_value": "team-x"}}}}
    out = client.post("/api/policies/review", json={
        "plan": _plan(_policy("p", READ, WRITE), configuration={"provider_config": pc}), "conn_id": root}).json()
    assert "team-x" in out["vault"]["notes"][0] and out["policies"][0]["secrets"] == []


def test_before_and_after_grid_for_a_new_policy(client, root):
    """What the UI asks for the grid: a created policy has no text before."""
    side = {"conn_id": root, "mount": "app-config", "name": "p"}
    r = client.post("/api/policies/compare-access", json={"left": side | {"text": ""}, "right": side | {"text": READ}})
    assert r.status_code == 200, r.text
    row = next(x for x in r.json()["rows"] if x["path"] == "payments/db")
    assert not row["left"]["read"]["ok"] and row["right"]["read"]["ok"] and row["differs"]


def test_a_connection_that_isnt_there(client):
    assert client.post("/api/policies/review", json={"plan": _plan(), "conn_id": "nope"}).status_code == 404

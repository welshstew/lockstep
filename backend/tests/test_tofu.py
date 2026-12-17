"""OpenTofu: reading `tofu show -json` plans and state, reviewing plans, drift against state.

The fixtures in fixtures/tofu are real OpenTofu output (make-fixtures.sh). Their plan and state hold a
`vault_kv_secret_v2` value, MARKER-SECRET-…, that must never reach anything Lockstep returns.
"""

import copy
import dataclasses
import json
from pathlib import Path

import pytest
from lockstep import tofu

FIX = Path(__file__).parent / "fixtures" / "tofu"
MARKER = "MARKER-SECRET"


def _doc(name: str) -> dict:
    return json.loads((FIX / name).read_text())


# --------------------------------------------------------------------------- reader


def test_reads_policies_and_roles_from_state():
    kind, doc = tofu.load(str(FIX / "state.json"))
    assert kind == "state"
    objs = {o.key: o for o in tofu.read_state(doc)}
    assert "policy:fixture-widen" in objs
    assert objs["policy:fixture-team-app"].address.startswith("module.team.")  # inside a module
    assert "auth/jwt/role/fixture-deploy" in objs and "auth/kubernetes/role/fixture-app" in objs
    assert set(objs["policy:fixture-widen"].values) == {"name", "policy"}
    assert objs["auth/jwt/role/fixture-deploy"].values["bound_claims"] == {"repository": "acme/payments"}
    assert all(o.type in tofu.TYPES for o in objs.values())
    assert MARKER not in repr(objs)


def test_reads_plan_changes_and_drops_everything_else():
    kind, doc = tofu.load(str(FIX / "plan.json"))
    changes, meta = tofu.read_plan(doc)
    assert kind == "plan" and meta["tool_version"].startswith("1.")
    by = {c.key: c for c in changes}
    assert "policy:fixture-widen" in by and "policy:fixture-team-app" not in by  # no-op left out
    assert by["policy:fixture-gone"].after is None and by["policy:fixture-gone"].actions == ("delete",)
    assert by["policy:fixture-fresh"].before is None
    assert 'capabilities = ["read", "update"]' in by["policy:fixture-widen"].after.values["policy"]
    assert all(c.type in tofu.TYPES for c in changes)
    assert MARKER not in repr(changes)


def test_terraform_provider_name_is_read_too():
    doc = json.loads((FIX / "plan.json").read_text().replace("registry.opentofu.org", "registry.terraform.io"))
    changes, _ = tofu.read_plan(doc)
    assert "policy:fixture-widen" in {c.key for c in changes}


def test_another_providers_resources_are_ignored():
    doc = _doc("plan.json")
    for rc in doc["resource_changes"]:
        rc["provider_name"] = "registry.opentofu.org/acme/vault"
    assert tofu.read_plan(doc)[0] == []


def test_state_given_as_plan_and_plan_as_state_are_refused():
    with pytest.raises(tofu.TofuError, match="state, not a plan"):
        tofu.read_plan(_doc("state.json"))
    with pytest.raises(tofu.TofuError, match="a plan, not state"):
        tofu.read_state(_doc("plan.json"))


@pytest.mark.parametrize("content, reason", [("", "empty"), ("{not json", "isn't JSON"), ("[1, 2]", "isn't"),
                                              ('{"hello": 1}', "doesn't look like")])
def test_bad_files_are_refused_with_their_name(tmp_path, content, reason):
    f = tmp_path / "bad.json"
    f.write_text(content)
    with pytest.raises(tofu.TofuError, match=reason) as e:
        tofu.load(str(f))
    assert "bad.json" in str(e.value)
    with pytest.raises(tofu.TofuError, match="can't read"):
        tofu.load(str(tmp_path / "missing.json"))


def test_unknown_policy_text_is_reported():
    doc = _doc("plan.json")
    rc = next(r for r in doc["resource_changes"] if r["address"] == "vault_policy.widen")
    rc["change"]["after"] = {k: v for k, v in rc["change"]["after"].items() if k != "policy"}
    rc["change"]["after_unknown"] = {"policy": True, "id": True}
    change = next(c for c in tofu.read_plan(doc)[0] if c.key == "policy:fixture-widen")
    assert change.unknown == ("policy",)


def test_namespaces_are_kept():
    doc = copy.deepcopy(_doc("state.json"))
    for r in doc["values"]["root_module"]["resources"]:
        if r["address"] == "vault_policy.widen":
            r["values"]["namespace"] = "team-a"
    objs = {o.key: o for o in tofu.read_state(doc)}
    assert objs["policy:fixture-widen"].namespace == "team-a" and objs["policy:fixture-narrow"].namespace is None


# --------------------------------------------------------------------------- reader: grants and auth methods


def _plan(changes: list[dict]) -> dict:
    return {"format_version": "1.2", "terraform_version": "1.13.10", "resource_changes": changes}


def _rc(address: str, type_: str, before: dict | None, after: dict | None) -> dict:
    actions = ["create"] if before is None else ["delete"] if after is None else ["update"]
    return {"address": address, "mode": "managed", "type": type_, "name": address.split(".")[-1],
            "provider_name": "registry.opentofu.org/hashicorp/vault",
            "change": {"actions": actions, "before": before, "after": after, "after_unknown": {}}}


def test_reads_grants_and_auth_methods_from_the_plan():
    changes, _ = tofu.read_plan(_doc("plan.json"))
    by = {c.key: c for c in changes}
    alice = by["auth/fixture-userpass/users/fixture-alice"]
    assert alice.after.values["token_policies"] == ["fixture-narrow", "fixture-widen"]
    assert "password_wo" not in alice.after.values
    assert by["identity/group/fixture-ops"].type == "vault_identity_group"
    assert "fixture-fresh" in by["auth/token/roles/fixture-ci"].after.values["allowed_policies"]
    assert by["sys/auth/fixture-gone-auth"].actions == ("delete",)


def test_every_type_keeps_only_its_listed_fields():
    for c in tofu.read_plan(_doc("plan.json"))[0]:
        for o in (c.before, c.after):
            if o:
                assert set(o.values) <= tofu.TYPES[c.type].fields


def test_jwt_auth_backend_drops_its_client_secret():
    doc = _plan([_rc("vault_jwt_auth_backend.gh", "vault_jwt_auth_backend", None,
                     {"path": "jwt", "type": "jwt", "oidc_client_secret": MARKER,
                      "bound_issuer": "https://token.actions.githubusercontent.com"})])
    (c,), _ = tofu.read_plan(doc)
    assert c.key == "sys/auth/jwt" and "oidc_client_secret" not in c.after.values


def test_counts_vault_provider_configurations():
    assert tofu.vault_providers(_doc("plan.json")) == 1
    doc = {**_doc("plan.json"), "configuration": {"provider_config": {
        "vault": {"name": "vault"}, "vault.prod": {"name": "vault", "alias": "prod"}}}}
    assert tofu.vault_providers(doc) == 2


# --------------------------------------------------------------------------- review

from lockstep.policy import review as rv


def pol(name: str, text: str | None) -> tofu.TofuObject | None:
    if text is None:
        return None
    return tofu.TofuObject(address=f"vault_policy.{name}", type="vault_policy", key=f"policy:{name}",
                           namespace=None, values={"name": name, "policy": text})


def role(kind: str, values: dict | None, name: str = "r", mount: str | None = None) -> tofu.TofuObject | None:
    if values is None:
        return None
    type_ = {"jwt": "vault_jwt_auth_backend_role", "kubernetes": "vault_kubernetes_auth_backend_role",
             "approle": "vault_approle_auth_backend_role"}[kind]
    mount = mount or kind
    return tofu.TofuObject(address=f"{type_}.{name}", type=type_, key=f"auth/{mount}/role/{name}", namespace=None,
                           values={"backend": mount, "role_name": name, **values})


def ch(before: tofu.TofuObject | None, after: tofu.TofuObject | None, actions: tuple[str, ...] = ("update",),
       unknown: tuple[str, ...] = (), address: str | None = None) -> tofu.TofuChange:
    ref = after or before
    return tofu.TofuChange(address=address or ref.address, type=ref.type, key=ref.key, namespace=None, actions=actions,
                           before=before, after=after, unknown=unknown)


def P(caps: str, path: str = "app-config/data/x/*", extra: str = "") -> str:
    return f'path "{path}" {{ capabilities = [{caps}] {extra} }}'


def one_policy(change: tofu.TofuChange) -> rv.PolicyReview:
    r = rv.review([change], {"tool_version": "1.13.10"})
    assert len(r.policies) == 1
    return r.policies[0]


def test_capability_gained_widens_and_lost_narrows():
    w = one_policy(ch(pol("p", P('"read"')), pol("p", P('"read", "update"'))))
    assert w.kind == "widens" and w.rules[0]["left"] == ["read"] and w.rules[0]["right"] == ["read", "update"]
    assert one_policy(ch(pol("p", P('"read", "update"')), pol("p", P('"read"')))).kind == "narrows"
    assert one_policy(ch(pol("p", P('"read"')), pol("p", P('"update"')))).kind == "mixed"


def test_formatting_only_is_its_own_kind():
    f = one_policy(ch(pol("p", P('"read", "list"')), pol("p", "# reviewed\n" + P('"list", "read"'))))
    assert f.kind == "formatting" and f.rules == []


def test_deny_added_narrows_and_removed_widens():
    assert one_policy(ch(pol("p", P('"read"')), pol("p", P('"deny"')))).kind == "narrows"
    assert one_policy(ch(pol("p", P('"deny"')), pol("p", P('"read"')))).kind == "widens"


def test_extra_fields_changed_is_mixed():
    before = P('"update"', extra='allowed_parameters = { "ttl" = [] }')
    after = P('"update"', extra='allowed_parameters = { "*" = [] }')
    assert one_policy(ch(pol("p", before), pol("p", after))).kind == "mixed"


def test_created_policy_widens_and_deleted_narrows():
    c = one_policy(ch(None, pol("p", P('"read"')), ("create",)))
    assert c.kind == "widens" and c.created and c.rules[0]["right"] == ["read"] and c.rules[0]["left"] is None
    d = one_policy(ch(pol("p", P('"read"')), None, ("delete",)))
    assert d.kind == "narrows" and d.deleted and d.rules[0]["left"] == ["read"]


def test_replacement_is_one_change():
    r = one_policy(ch(pol("p", P('"read"')), pol("p", P('"read", "list"')), ("delete", "create")))
    assert r.kind == "widens" and not r.created and not r.deleted and r.actions == ["delete", "create"]


def test_unknown_text_is_unknown():
    after = tofu.TofuObject(address="vault_policy.p", type="vault_policy", key="policy:p", namespace=None,
                            values={"name": "p"})
    u = one_policy(ch(pol("p", P('"read"')), after, unknown=("policy",)))
    assert u.kind == "unknown" and u.rules == []


def test_unparseable_text_is_unknown_with_a_finding():
    r = rv.review([ch(pol("p", P('"read"')), pol("p", 'path "x" {'))], {})
    assert r.policies[0].kind == "unknown" and any("p" in f and "parse" in f for f in r.findings)


JWT = {"role_type": "jwt", "user_claim": "sub", "bound_audiences": ["vault"], "token_policies": ["app"]}


def test_role_losing_bound_claims_widens_with_the_lint_error():
    r = rv.review([ch(role("jwt", {**JWT, "bound_claims": {"repository": "acme/payments"}}),
                      role("jwt", {**JWT, "bound_claims": {}}))], {}).roles[0]
    assert r.kind == "widens" and r.role_kind == "jwt"
    assert any(f["field"] == "bound_claims" for f in r.fields)
    assert any(f.level in ("error", "warn") and f.field == "bound_claims" for f in r.findings)


K8S = {"bound_service_account_namespaces": ["fixture"], "audience": "vault", "token_policies": ["app"]}


def test_role_star_service_account_widens():
    r = rv.review([ch(role("kubernetes", {**K8S, "bound_service_account_names": ["app"]}),
                      role("kubernetes", {**K8S, "bound_service_account_names": ["*"]}))], {}).roles[0]
    assert r.kind == "widens" and any(f.level == "warn" for f in r.findings)


def test_role_gaining_a_policy_widens_and_losing_one_narrows():
    base = {**K8S, "bound_service_account_names": ["app"]}
    up = rv.review([ch(role("kubernetes", base), role("kubernetes", {**base, "token_policies": ["app", "admin"]}))], {})
    down = rv.review([ch(role("kubernetes", {**base, "token_policies": ["app", "admin"]}), role("kubernetes", base))], {})
    assert up.roles[0].kind == "widens" and down.roles[0].kind == "narrows"
    created = rv.review([ch(None, role("kubernetes", base), ("create",))], {})
    assert created.roles[0].kind == "widens"


def test_approle_secret_id_turned_off_widens():
    r = rv.review([ch(role("approle", {"bind_secret_id": True, "token_policies": ["a"]}),
                      role("approle", {"bind_secret_id": False, "token_policies": ["a"]}))], {}).roles[0]
    assert r.kind == "widens"


# --------------------------------------------------------------------------- review: grants and auth methods


def grant(type_: str, values: dict, name: str = "g") -> tofu.TofuObject:
    return tofu.TofuObject(address=f"{type_}.{name}", type=type_, key=tofu.TYPES[type_].key(values, f"{type_}.{name}"),
                           namespace=None, values=values)


def one_role(change: tofu.TofuChange) -> rv.RoleReview:
    r = rv.review([change], {})
    assert len(r.roles) == 1
    return r.roles[0]


def test_grants_rank_by_the_policies_they_hand_out():
    g = lambda pols: grant("vault_identity_group", {"name": "ops", "policies": pols})
    assert one_role(ch(g(["a"]), g(["a", "b"]))).kind == "widens"
    assert one_role(ch(g(["a", "b"]), g(["a"]))).kind == "narrows"
    assert one_role(ch(g(["a"]), g(["b"]))).kind == "mixed"
    assert one_role(ch(None, g(["a"]), ("create",))).kind == "widens"


def test_more_group_members_widen():
    g = lambda m: grant("vault_identity_group", {"name": "ops", "policies": ["a"], "member_entity_ids": m})
    assert one_role(ch(g(["e1"]), g(["e1", "e2"]))).kind == "widens"
    assert one_role(ch(g([]), g(["e1"]))).kind == "widens"  # no members: nobody had it
    assert one_role(ch(g(["e1"]), g([]))).kind == "narrows"


def test_token_role_ranking():
    t = lambda **kw: grant("vault_token_auth_backend_role", {"role_name": "ci", **kw})
    assert one_role(ch(t(allowed_policies=["a"]), t(allowed_policies=["a", "b"]))).kind == "widens"
    assert one_role(ch(t(allowed_policies=["a"]), t(allowed_policies=[]))).kind == "widens"  # no limit any more
    assert one_role(ch(t(disallowed_policies=["root-ish"]), t(disallowed_policies=[]))).kind == "widens"
    assert one_role(ch(t(orphan=False), t(orphan=True))).kind == "widens"
    assert one_role(ch(t(token_period=0), t(token_period=3600))).kind == "widens"


def test_auth_methods():
    a = lambda **kw: grant("vault_jwt_auth_backend", {"path": "jwt", "type": "jwt", **kw})
    assert one_role(ch(None, a(), ("create",))).kind == "widens"
    assert one_role(ch(a(), None, ("delete",))).kind == "narrows"
    r = one_role(ch(a(oidc_discovery_url="https://a.example"), a(oidc_discovery_url="https://b.example")))
    assert r.kind == "mixed" and any("now trusts https://b.example" in f.message for f in r.findings)
    assert one_role(ch(a(bound_issuer="https://a.example"), a())).kind == "widens"
    assert one_role(ch(a(description="x"), a(description="y"))).kind == "formatting"


def test_ldap_group_from_a_synthetic_change():
    g = lambda pols: grant("vault_ldap_auth_backend_group", {"backend": "ldap", "groupname": "dev", "policies": pols})
    r = one_role(ch(g(["a"]), g(["a", "b"])))
    assert r.key == "auth/ldap/groups/dev" and r.kind == "widens"


def test_deleted_policy_finding_respects_namespaces():  # phase 1's deferred minor
    gone = dataclasses.replace(ch(pol("p", P('"read"')), None, ("delete",)), namespace="team-a")
    holder = ch(None, role("jwt", {"token_policies": ["p"]}), ("create",))  # no namespace: the provider's
    assert not rv.review([gone, holder], {}).findings


def test_created_and_granted_is_a_note_not_a_finding():
    new = ch(None, pol("fresh", P('"read"')), ("create",))
    holder = ch(None, role("jwt", {"token_policies": ["fresh"]}, name="gh"), ("create",))
    r = rv.review([new, holder], {})
    assert r.notes == ["fresh is created and granted in this plan (auth/jwt/role/gh)"]
    assert not r.findings  # the role's own lint findings aside, the note never fails a check
    assert rv.fails(r, "finding") == rv.fails(r.model_copy(update={"notes": []}), "finding")


def test_deleted_policy_still_named_by_a_role_in_the_plan_is_a_finding():
    r = rv.review([ch(pol("gone", P('"read"')), None, ("delete",)),
                   ch(role("jwt", {**JWT, "bound_subject": "x", "token_policies": ["gone"]}),
                      role("jwt", {**JWT, "bound_subject": "y", "token_policies": ["gone"]}))], {})
    assert any("auth/jwt/role/r" in f and "gone" in f and "deletes" in f for f in r.findings)


def test_fails_matrix():
    def with_kind(kind: str) -> rv.Review:
        return rv.Review(tool_version="", policies=[rv.PolicyReview(
            address="a", name="p", namespace=None, actions=["update"], kind=kind, created=False, deleted=False,
            rules=[])], roles=[], findings=[])
    for kind, expect in {"widens": True, "mixed": True, "unknown": True, "narrows": False, "formatting": False}.items():
        assert rv.fails(with_kind(kind), "widen") is expect, kind
    assert rv.fails(with_kind("narrows"), "change") and not rv.fails(with_kind("formatting"), "change")
    assert not rv.fails(with_kind("widens"), "never")
    assert not rv.fails(with_kind("widens"), "finding")
    finding = rv.Review(tool_version="", policies=[], roles=[], findings=["x still names y, which this plan deletes"])
    assert rv.fails(finding, "finding") and not rv.fails(finding, "widen")


# --------------------------------------------------------------------------- lockstep policy review

from lockstep.cli import main

PLAN = str(FIX / "plan.json")


def test_cli_review_text(capsys):
    assert main(["policy", "review", "--plan", PLAN]) == 1  # widen is the default
    out = capsys.readouterr().out
    assert out.startswith("lockstep policy review: ") and "OpenTofu 1." in out
    assert "widens   vault_policy.widen  (fixture-widen)" in out
    assert 'path "app-config/data/widen/*"  [read] → [read, update]' in out
    assert "format   vault_policy.reformat  (fixture-reformat)  formatting only, same access" in out
    assert "narrows  vault_policy.gone[0]  (fixture-gone)  deleted" in out
    assert "widens   vault_policy.fresh[0]  (fixture-fresh)  new" in out
    assert "widens   vault_jwt_auth_backend_role.deploy  (auth/jwt/role/fixture-deploy)" in out
    assert "Bound claims" in out and "⚠" in out
    assert "auth/jwt/role/fixture-deploy still names fixture-gone, which this plan deletes" in out
    assert out.rstrip().endswith("Exit 1: access widens (--fail-on widen).")


def test_cli_review_fail_on_and_formats(tmp_path, capsys):
    assert main(["policy", "review", "--plan", PLAN, "--fail-on", "never"]) == 0
    assert "Exit 1" not in capsys.readouterr().out
    assert main(["policy", "review", "--plan", PLAN, "--format", "json", "--fail-on", "never"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert {p["name"] for p in data["policies"]} >= {"fixture-widen", "fixture-reformat"}
    md = tmp_path / "review.md"
    assert main(["policy", "review", "--plan", PLAN, "--format", "markdown", "--out", str(md)]) == 1
    text = md.read_text()
    assert text.startswith("## Vault access changes in this plan") and "| widens |" in text
    assert "<details>" in text and "fixture-widen" in text


def test_cli_review_never_prints_a_secret(tmp_path, capsys):
    for fmt in ("text", "json", "markdown"):
        main(["policy", "review", "--plan", PLAN, "--format", fmt, "--fail-on", "never"])
        out = capsys.readouterr()
        assert MARKER not in out.out and MARKER not in out.err, fmt
    broken = tmp_path / "plan.json"
    broken.write_text((FIX / "plan.json").read_text()[:-200])  # truncated, with the secret still in it
    assert main(["policy", "review", "--plan", str(broken)]) == 2
    out = capsys.readouterr()
    assert MARKER not in out.out + out.err and "isn't JSON" in out.err


def test_cli_review_wrong_file_exits_2(capsys):
    assert main(["policy", "review", "--plan", str(FIX / "state.json")]) == 2
    assert "not a plan" in capsys.readouterr().err


def test_schema_policy_review(capsys):
    assert main(["schema", "policy-review"]) == 0
    assert '"policies"' in capsys.readouterr().out


# --------------------------------------------------------------------------- SARIF and several outputs


def test_sarif_one_result_per_change_and_finding(tmp_path):
    out = tmp_path / "r.sarif"
    assert main(["policy", "review", "--plan", str(FIX / "plan.json"), "-o", str(out)]) == 1
    doc = json.loads(out.read_text())
    res = doc["runs"][0]["results"]
    assert {r["ruleId"] for r in res} >= {"access/widens", "access/narrows", "finding"}
    widen = next(r for r in res if r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "vault_policy.widen")
    assert widen["level"] == "error"
    assert all(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "plan.json" for r in res)
    assert MARKER not in out.read_text()


def test_several_outputs_from_one_review(tmp_path):
    outs = [tmp_path / n for n in ("r.md", "r.sarif", "r.json", "r.txt")]
    main(["policy", "review", "--plan", str(FIX / "plan.json"), *[a for o in outs for a in ("-o", str(o))]])
    assert outs[0].read_text().startswith("## Vault access changes")
    assert json.loads(outs[2].read_text())["fails"] is True
    assert outs[3].read_text().startswith("lockstep policy review:")


def test_markdown_keeps_addresses_with_spaces_and_pipes():
    from lockstep.cli import review_report
    r = rv.review([ch(pol("p", P('"read"')), pol("p", P('"read", "update"')), address='vault_policy.x["a b|c"]')], {})
    md = review_report.render(r, "markdown", "widen", "plan.json")
    assert '`vault_policy.x["a b\\|c"]`' in md


# --------------------------------------------------------------------------- lockstep policy diff --tofu-state


@pytest.fixture
def vault_a_policies(vaults, monkeypatch):
    import uuid

    import httpx
    for var in ("VAULT_ADDR", "VAULT_TOKEN", "VAULT_NAMESPACE", "LOCKSTEP_VAULT_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("LOCKSTEP_VAULT_TOKEN", "root-a")
    a = httpx.Client(base_url=f"{vaults[0]}/v1/", headers={"X-Vault-Token": "root-a"}, timeout=10)
    made = []

    def put(name, text):
        a.put(f"sys/policies/acl/{name}", json={"policy": text}).raise_for_status()
        made.append(name)

    yield uuid.uuid4().hex[:6], put
    for n in made:
        a.delete(f"sys/policies/acl/{n}")


def _state(resources: list[dict], children: list[dict] | None = None) -> dict:
    return {"format_version": "1.0", "terraform_version": "1.13.10",
            "values": {"root_module": {"resources": resources, "child_modules": children or []}}}


def _res(address: str, type_: str, values: dict) -> dict:
    return {"address": address, "mode": "managed", "type": type_, "name": address.split(".")[-1],
            "provider_name": "registry.opentofu.org/hashicorp/vault", "values": values}


def test_cli_policy_diff_against_opentofu_state(vaults, vault_a_policies, tmp_path, capsys):
    tag, put = vault_a_policies
    put(f"t{tag}-same", 'path "app-config/data/x/*" { capabilities = ["read"] }')
    put(f"t{tag}-drifted", 'path "app-config/data/y/*" { capabilities = ["read", "update"] }')
    put(f"t{tag}-unmanaged", 'path "app-config/data/z/*" { capabilities = ["list"] }')
    state = tmp_path / "state.json"
    state.write_text(json.dumps(_state(
        [_res("vault_policy.same", "vault_policy", {"name": f"t{tag}-same",
                                                    "policy": '# the same meaning\npath "app-config/data/x/*" {\n  capabilities = ["read"]\n}\n'}),
         _res("vault_policy.gone", "vault_policy", {"name": f"t{tag}-gone", "policy": 'path "w" { capabilities = ["read"] }'}),
         _res("vault_policy.ns", "vault_policy", {"name": f"t{tag}-ns", "namespace": "team-x",
                                                  "policy": 'path "v" { capabilities = ["read"] }'}),
         _res("vault_kv_secret_v2.s", "vault_kv_secret_v2", {"data_json": '{"password":"MARKER-SECRET-state"}'})],
        [{"address": "module.team", "resources": [
            _res("module.team.vault_policy.drifted", "vault_policy",
                 {"name": f"t{tag}-drifted", "policy": 'path "app-config/data/y/*" { capabilities = ["read"] }'})]}])))
    base = ["policy", "diff", "--tofu-state", str(state), "--vault-addr", vaults[0],
            "--ignore", "default", "--ignore", "lockstep-*"]
    assert main(base) == 1
    out = capsys.readouterr().out
    assert f"{'unmanaged':<18} t{tag}-unmanaged" in out
    assert f"{'missing from Vault':<18} t{tag}-gone" in out
    assert f"{'different':<18} t{tag}-drifted" in out and 'path "app-config/data/y/*"  [read] → [read, update]' in out
    assert f"t{tag}-same" not in out and f"t{tag}-ns" not in out
    assert "1 policy in another namespace left out" in out and MARKER not in out
    assert main([*base, "--show-equal", "--files-only"]) == 1
    out = capsys.readouterr().out
    assert f"{'in step':<18} t{tag}-same" in out and "unmanaged" not in out.split("\n\n")[0]


def test_cli_policy_diff_refuses_a_plan_and_two_states_with_one_policy(vaults, vault_a_policies, tmp_path, capsys):
    assert main(["policy", "diff", "--tofu-state", PLAN, "--vault-addr", vaults[0]]) == 2
    assert "a plan, not state" in capsys.readouterr().err
    one = _state([_res("vault_policy.p", "vault_policy", {"name": "p", "policy": 'path "a" { capabilities = ["read"] }'})])
    (tmp_path / "a.json").write_text(json.dumps(one))
    (tmp_path / "b.json").write_text(json.dumps(one))
    assert main(["policy", "diff", "--tofu-state", str(tmp_path / "a.json"), "--tofu-state", str(tmp_path / "b.json"),
                 "--vault-addr", vaults[0]]) == 2
    assert "Two states manage policy 'p'" in capsys.readouterr().err


# --------------------------------------------------------------------------- final review fixes


def test_removing_or_adding_a_deny_path_is_never_formatting():
    grant = 'path "secret/*" { capabilities = ["read", "update"] }\n'
    deny = 'path "secret/prod/*" { capabilities = ["deny"] }\n'
    removed = one_policy(ch(pol("p", grant + deny), pol("p", grant)))
    assert removed.kind in ("widens", "mixed") and rv.fails(rv.review([ch(pol("p", grant + deny), pol("p", grant))], {}), "widen")
    added = one_policy(ch(pol("p", grant), pol("p", grant + deny)))
    assert added.kind in ("narrows", "mixed") and added.kind != "formatting"


def test_any_changed_rule_ranks_as_gain_or_loss():
    for old, new in [({"deny"}, set()), (set(), {"deny"}), ({"read"}, set()), (set(), {"read"}), ({"deny"}, {"read"})]:
        assert rv._rule_effect(old, new) != (False, False), (old, new)


def test_removing_a_specific_rule_under_a_broader_one_is_mixed():
    broad = 'path "secret/*" { capabilities = ["read", "update"] }\n'
    specific = 'path "secret/prod/*" { capabilities = ["read"] }\n'
    r = one_policy(ch(pol("p", broad + specific), pol("p", broad)))
    assert r.kind == "mixed"
    plus = 'path "secret/+/config" { capabilities = ["read"] }\n'
    assert one_policy(ch(pol("p", 'path "secret/a/config" { capabilities = ["list"] }\n' + plus), pol("p", plus))).kind == "mixed"
    # unrelated paths stay plain narrowing
    assert one_policy(ch(pol("p", broad + 'path "other/x" { capabilities = ["read"] }'), pol("p", broad))).kind == "narrows"


def test_deny_only_policies_created_or_deleted_are_mixed():
    d = 'path "secret/prod/*" { capabilities = ["deny"] }'
    assert one_policy(ch(pol("p", d), None, ("delete",))).kind == "mixed"
    assert one_policy(ch(None, pol("p", d), ("create",))).kind == "mixed"


def test_role_field_unknown_at_apply_is_unknown():
    before = role("kubernetes", {**K8S, "bound_service_account_names": ["app"], "token_policies": ["ro"]})
    after = role("kubernetes", {k: v for k, v in {**K8S, "bound_service_account_names": ["app"]}.items()
                                if k != "token_policies"})
    r = rv.review([ch(before, after, unknown=("token_policies",))], {})
    assert r.roles[0].kind == "unknown" and rv.fails(r, "widen")


def test_token_period_set_widens():
    base = {**K8S, "bound_service_account_names": ["app"]}
    r = rv.review([ch(role("kubernetes", base), role("kubernetes", {**base, "token_period": 86400}))], {})
    assert r.roles[0].kind == "widens"
    r = rv.review([ch(role("kubernetes", {**base, "token_period": 86400}), role("kubernetes", base))], {})
    assert r.roles[0].kind == "narrows"


def test_forget_and_deposed_are_not_deletions():
    doc = _doc("plan.json")
    gone = next(r for r in doc["resource_changes"] if r["address"] == "vault_policy.gone[0]")
    gone["change"]["actions"] = ["forget"]
    widen = copy.deepcopy(next(r for r in doc["resource_changes"] if r["address"] == "vault_policy.widen"))
    widen["deposed"] = "abc123"
    widen["change"]["actions"] = ["delete"]
    widen["change"]["after"] = None
    doc["resource_changes"].append(widen)
    changes, _ = tofu.read_plan(doc)
    assert "policy:fixture-gone" not in {c.key for c in changes}
    assert sum(c.key == "policy:fixture-widen" for c in changes) == 1


@pytest.mark.parametrize("doc", [{"format_version": "1.2", "resource_changes": [1]},
                                 {"format_version": "1.2", "resource_changes": [{"type": "vault_policy", "change": 5,
                                  "provider_name": "registry.opentofu.org/hashicorp/vault"}]},
                                 {"format_version": "1.0", "values": {"root_module": [1]}},
                                 {"format_version": "1.0", "values": {"root_module": {"resources": [7], "child_modules": [3]}}}])
def test_valid_json_of_the_wrong_shape_is_refused_not_a_traceback(tmp_path, capsys, doc):
    f = tmp_path / "odd.json"
    f.write_text(json.dumps(doc))
    kind = "plan" if "resource_changes" in doc else "state"
    if kind == "plan":
        assert main(["policy", "review", "--plan", str(f)]) == 2
    else:
        assert main(["policy", "diff", "--tofu-state", str(f), "--vault-addr", "http://127.0.0.1:1"]) == 2
    assert "odd.json" in capsys.readouterr().err


def test_a_resource_without_a_namespace_follows_the_connection(tmp_path):
    from lockstep.cli.policy import read_policy_states
    doc = _state([_res("vault_policy.p", "vault_policy", {"name": "p", "policy": 'path "a" { capabilities = ["read"] }'}),
                  _res("vault_policy.q", "vault_policy", {"name": "q", "namespace": "team-a/",
                                                          "policy": 'path "a" { capabilities = ["read"] }'}),
                  _res("vault_policy.r", "vault_policy", {"name": "r", "namespace": "team-b",
                                                          "policy": 'path "a" { capabilities = ["read"] }'})])
    f = tmp_path / "s.json"
    f.write_text(json.dumps(doc))
    texts, _, warnings = read_policy_states([str(f)], "team-a")
    assert set(texts) == {"p", "q"} and any("1 policy in another namespace" in w for w in warnings)
    texts, _, _ = read_policy_states([str(f)], None)
    assert set(texts) == {"p"}


# --------------------------------------------------------------------------- review with a Vault (dev stack's Vault A)

import contextlib
import secrets as _secrets


@contextlib.asynccontextmanager
async def vault_a_client(token: str = "root-a"):
    from conftest import VAULT_A
    from lockstep.config import Settings
    from lockstep.vault import VaultClient
    async with VaultClient(VAULT_A, Settings(session_key=_secrets.token_hex(32)), token=token) as v:
        yield v


@contextlib.contextmanager
def role_on_vault_a(mount: str, name: str, **fields):
    """A Kubernetes auth role on Vault A, on a mount of its own (CI's Vault has no kubernetes mount)."""
    import httpx
    from conftest import VAULT_A
    a = httpx.Client(base_url=f"{VAULT_A}/v1/", headers={"X-Vault-Token": "root-a"}, timeout=10)
    a.post(f"sys/auth/{mount}", json={"type": "kubernetes"}).raise_for_status()
    try:
        body = {"bound_service_account_names": ["app"], "bound_service_account_namespaces": ["rv"], **fields}
        a.post(f"auth/{mount}/role/{name}", json=body).raise_for_status()
        yield
    finally:
        a.delete(f"sys/auth/{mount}")


@pytest.fixture
def limited_token(vaults):
    import httpx
    a = httpx.Client(base_url=f"{vaults[0]}/v1/", headers={"X-Vault-Token": "root-a"}, timeout=10)
    name = f"rv-limited-{_secrets.token_hex(3)}"
    a.put(f"sys/policies/acl/{name}", json={"policy": 'path "sys/policies/acl*" { capabilities = ["read", "list"] }'}
          ).raise_for_status()
    tok = a.post("auth/token/create", json={"policies": [name], "ttl": "10m", "no_default_policy": True}
                 ).json()["auth"]["client_token"]
    yield tok
    a.post("auth/token/revoke", json={"token": tok})
    a.delete(f"sys/policies/acl/{name}")


async def test_who_holds_a_changed_policy(vaults, vault_a_policies):
    from lockstep.policy.review_vault import add_vault_context
    tag, put = vault_a_policies
    put(f"rv-{tag}", P('"read"'))
    with role_on_vault_a(f"k8s-{tag}", f"rv-{tag}-app", token_policies=[f"rv-{tag}"]):
        changes = [ch(pol(f"rv-{tag}", P('"read"')), pol(f"rv-{tag}", P('"read", "update"'))),
                   ch(None, role("jwt", {"token_policies": [f"rv-{tag}", f"nope-{tag}"]}, name=f"rv-{tag}-gh"),
                      ("create",))]
        r = rv.review(changes, {})
        async with vault_a_client() as v:
            await add_vault_context(r, changes, v, addr=vaults[0], namespace=None, mounts=[], max_secrets=5000)
    assert r.policies[0].granted_by == [f"auth/jwt/role/rv-{tag}-gh (this plan)", f"auth/k8s-{tag}/role/rv-{tag}-app"]
    assert any(f"names nope-{tag}, which won't exist" in f for f in r.findings)
    assert r.vault.product and any("aren't looked up" in n for n in r.vault.notes)


async def test_other_namespace_stays_meaning_only(vaults):
    from lockstep.policy.review_vault import add_vault_context
    c = dataclasses.replace(ch(pol("x", P('"read"')), pol("x", P('"read", "update"'))), namespace="team-z")
    r = rv.review([c], {})
    async with vault_a_client() as v:
        await add_vault_context(r, [c], v, addr=vaults[0], namespace=None, mounts=[], max_secrets=5000)
    assert r.policies[0].granted_by == [] and any("team-z" in n and "meaning only" in n for n in r.vault.notes)


async def test_a_token_that_cannot_read_roles_gets_notes(vaults, limited_token):
    from lockstep.policy.review_vault import add_vault_context
    c = ch(pol("x", P('"read"')), pol("x", P('"read", "update"')))
    r = rv.review([c], {})
    async with vault_a_client(limited_token) as v:
        await add_vault_context(r, [c], v, addr=vaults[0], namespace=None, mounts=[], max_secrets=5000)
    assert r.policies[0].kind == "widens" and r.vault is not None
    assert any("identity groups" in n for n in r.vault.notes)


class _Explained:
    def __init__(self, out: dict):
        self.out = out

    def count_allowed(self, col: str) -> int:
        return sum(1 for row in self.out["rows"] if row["cells"][col]["ok"])


async def explain_on(v, mount: str, text: str) -> _Explained:
    from lockstep.policy.explain import explain
    from lockstep.policy.hcl import parse_policy
    return _Explained(explain([parse_policy(text, "x")], mount, (await v.kv_tree(mount)).secrets))


async def test_secrets_whose_answers_change(vaults, vault_a_policies):
    from lockstep.policy.review_vault import add_vault_context
    tag, _ = vault_a_policies
    before, after = P('"read"', "app-config/data/payments/*"), P('"read", "update"', "app-config/data/payments/*")
    c = ch(pol(f"rv-{tag}", before), pol(f"rv-{tag}", after))
    r = rv.review([c], {})
    async with vault_a_client() as v:
        await add_vault_context(r, [c], v, addr=vaults[0], namespace=None, mounts=[], max_secrets=5000)
        direct = await explain_on(v, "app-config", after)
    write = next(s for s in r.policies[0].secrets if s.column == "write")
    assert write.mount == "app-config" and write.gained == direct.count_allowed("write") and write.lost == 0
    assert "payments/db" in write.examples and len(write.examples) <= 10
    assert not any(s.column == "read" for s in r.policies[0].secrets)  # read didn't change


async def test_cut_short_tree_says_at_least(vaults):
    from lockstep.policy.review_vault import add_vault_context
    c = ch(pol("x", P('"read"', "app-config/data/*")), pol("x", P('"read", "update"', "app-config/data/*")))
    r = rv.review([c], {})
    async with vault_a_client() as v:
        await add_vault_context(r, [c], v, addr=vaults[0], namespace=None, mounts=["app-config"], max_secrets=1)
    assert r.policies[0].secrets and all(s.at_least for s in r.policies[0].secrets)
    assert any("cut short" in n for n in r.vault.notes)


async def test_not_a_kv2_mount_is_a_note(vaults):
    from lockstep.policy.review_vault import add_vault_context
    c = ch(pol("x", P('"read"')), pol("x", P('"read", "update"')))
    r = rv.review([c], {})
    async with vault_a_client() as v:
        await add_vault_context(r, [c], v, addr=vaults[0], namespace=None, mounts=["sys"], max_secrets=10)
    assert any("sys" in n and "KV v2" in n for n in r.vault.notes)


# --------------------------------------------------------------------------- lockstep policy review --vault-addr


@pytest.fixture
def no_vault_env(monkeypatch):
    for var in ("VAULT_ADDR", "VAULT_TOKEN", "VAULT_NAMESPACE", "LOCKSTEP_VAULT_ADDR", "LOCKSTEP_VAULT_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    return monkeypatch


def test_review_stays_offline_with_only_vault_addr(no_vault_env, capsys):
    no_vault_env.setenv("VAULT_ADDR", "http://127.0.0.1:1")  # nothing listens there
    assert main(["policy", "review", "--plan", str(FIX / "plan.json")]) == 1
    assert "Vault:" not in capsys.readouterr().out


def test_review_unreachable_vault_exits_2(no_vault_env, capsys):
    no_vault_env.setenv("LOCKSTEP_VAULT_TOKEN", "x")
    assert main(["policy", "review", "--plan", str(FIX / "plan.json"), "--vault-addr", "http://127.0.0.1:1"]) == 2


def test_review_against_vault_a(vaults, vault_a_policies, capsys):
    rc = main(["policy", "review", "--plan", str(FIX / "plan.json"), "--vault-addr", vaults[0], "--mount", "app-config"])
    out = capsys.readouterr().out
    assert rc == 1 and "Vault: " + vaults[0] in out and "granted by:" in out
    assert MARKER not in out


def test_several_vault_providers_skip_the_context(tmp_path, vaults, vault_a_policies, capsys):
    doc = json.loads((FIX / "plan.json").read_text())
    doc.setdefault("configuration", {})["provider_config"] = {"vault": {"name": "vault"},
                                                              "vault.prod": {"name": "vault", "alias": "prod"}}
    (tmp_path / "p.json").write_text(json.dumps(doc))
    assert main(["policy", "review", "--plan", str(tmp_path / "p.json"), "--vault-addr", vaults[0]]) == 1
    assert "2 Vault providers" in capsys.readouterr().out


def test_marker_never_appears_with_vault_in_any_format(vaults, vault_a_policies, tmp_path):
    outs = [tmp_path / n for n in ("r.md", "r.sarif", "r.json", "r.txt")]
    main(["policy", "review", "--plan", str(FIX / "plan.json"), "--vault-addr", vaults[0],
          *[a for o in outs for a in ("-o", str(o))]])
    assert all(MARKER not in o.read_text() for o in outs)
    assert "granted by" in outs[0].read_text() and "granted by" in outs[3].read_text()


async def test_a_policy_the_plan_updates_exists_after_it(vaults):
    from lockstep.policy.review_vault import add_vault_context
    name = f"rv-upd-{_secrets.token_hex(3)}"  # not in Vault: the plan's state says it is, and apply writes it
    changes = [ch(pol(name, P('"read"')), pol(name, P('"read", "update"'))),
               ch(None, role("jwt", {"token_policies": [name]}, name="gh"), ("create",))]
    r = rv.review(changes, {})
    async with vault_a_client() as v:
        await add_vault_context(r, changes, v, addr=vaults[0], namespace=None, mounts=[], max_secrets=10)
    assert not any("won't exist" in f for f in r.findings)


def test_grant_fields_have_readable_labels():
    t = lambda pols: grant("vault_token_auth_backend_role", {"role_name": "ci", "allowed_policies": pols})
    assert one_role(ch(t(["a"]), t(["a", "b"]))).fields[0]["label"] == "Allowed policies"


# --------------------------------------------------------------------------- final review fixes


async def test_holders_unseen_by_the_token_dont_read_as_nobody(vaults, limited_token):
    from lockstep.cli.review_report import render
    from lockstep.policy.review_vault import add_vault_context
    c = ch(pol("x", P('"read"')), pol("x", P('"read", "update"')))
    r = rv.review([c], {})
    async with vault_a_client(limited_token) as v:
        await add_vault_context(r, [c], v, addr=vaults[0], namespace=None, mounts=[], max_secrets=10)
    out = render(r, "text", "widen", "plan.json")
    assert "nothing in Vault or this plan" not in out
    assert "granted by: nothing this token could see (see the notes)" in out


def test_provider_namespace_that_differs_is_meaning_only(tmp_path, no_vault_env, capsys):
    doc = json.loads((FIX / "plan.json").read_text())
    doc["configuration"]["provider_config"]["vault"]["expressions"] = {"namespace": {"constant_value": "admin"}}
    (tmp_path / "p.json").write_text(json.dumps(doc))
    no_vault_env.setenv("LOCKSTEP_VAULT_TOKEN", "x")
    # nothing listens there: a review that never connects exits 1 (it widens), not 2
    assert main(["policy", "review", "--plan", str(tmp_path / "p.json"), "--vault-addr", "http://127.0.0.1:1"]) == 1
    assert "provider's namespace admin" in capsys.readouterr().out
    assert tofu.provider_namespace(doc) == "admin"
    doc["configuration"]["provider_config"]["vault"]["expressions"] = {"namespace": {"references": ["var.ns"]}}
    assert tofu.provider_namespace(doc) == "?"


async def test_out_of_scope_deleted_policy_findings_are_kept(vaults):
    from lockstep.policy.review_vault import add_vault_context
    gone = dataclasses.replace(ch(pol("p", P('"read"')), None, ("delete",)), namespace="team-a")
    there = dataclasses.replace(ch(None, role("jwt", {"token_policies": ["p"]}, name="a"), ("create",)),
                                namespace="team-a")
    here = ch(None, role("jwt", {"token_policies": [f"nope-{_secrets.token_hex(3)}"]}, name="b"), ("create",))
    r = rv.review([gone, there, here], {})
    assert any("which this plan deletes" in f for f in r.findings)
    async with vault_a_client() as v:
        await add_vault_context(r, [gone, there, here], v, addr=vaults[0], namespace=None, mounts=[], max_secrets=10)
    assert any(f.startswith("auth/jwt/role/a still names p") for f in r.findings)
    assert any("won't exist" in f for f in r.findings)


def test_a_plus_inside_a_segment_is_literal_and_cheap_to_match():
    import time
    t = time.monotonic()
    assert not rv._overlaps("a/" + "+" * 40 + "/z", "a/" + "x" * 40)
    assert rv._overlaps("a/+/z", "a/b/z") and not rv._overlaps("a/b+/z", "a/bc/z")
    assert time.monotonic() - t < 1


def _one_policy_state(provider: str) -> dict:
    return {"format_version": "1.0", "values": {"root_module": {"resources": [
        {"address": "vault_policy.p", "mode": "managed", "type": "vault_policy", "provider_name": provider,
         "values": {"name": "p", "policy": ""}}]}}}


def test_state_tool_reads_the_registry_host():
    assert tofu.state_tool(_one_policy_state("registry.terraform.io/hashicorp/vault")) == "terraform"
    assert tofu.state_tool(_one_policy_state("registry.opentofu.org/hashicorp/vault")) == "opentofu"
    # the host is the first part of the address, not any part that mentions a registry
    assert tofu.state_tool(_one_policy_state("mirror.example/registry.terraform.io/hashicorp/vault")) == "opentofu"

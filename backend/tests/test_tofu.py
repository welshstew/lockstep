"""OpenTofu: reading `tofu show -json` plans and state, reviewing plans, drift against state.

The fixtures in fixtures/tofu are real OpenTofu output (make-fixtures.sh). Their plan and state hold a
`vault_kv_secret_v2` value, MARKER-SECRET-…, that must never reach anything Lockstep returns.
"""

import copy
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
    assert all(o.type in ("vault_policy", *tofu.ROLE_KINDS) for o in objs.values())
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
    assert all(c.type in ("vault_policy", *tofu.ROLE_KINDS) for c in changes)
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
       unknown: tuple[str, ...] = ()) -> tofu.TofuChange:
    ref = after or before
    return tofu.TofuChange(address=ref.address, type=ref.type, key=ref.key, namespace=None, actions=actions,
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

"""What to write: a plan from one Vault, or from a comparison of two. Pure, no Vault."""

from lockstep import codify
from lockstep.policy.bundle import BundlePolicy, Deletes
from lockstep.policy.compare import NameMapping, PolicyProfile, Rewrite
from lockstep.policy.promote import MountPair, Plan, plan_export, plan_promotion, rewrite_paths
from lockstep.policy.roles import RoleSpec

PROFILE_DEV_PROD = PolicyProfile(name="dev-prod", rewrites=[Rewrite(find="dev", replace="prod")],
                                 mappings=[NameMapping(left="app-dev", right="app-prod")])
TEXT = 'path "secret/data/dev/*" {\n  capabilities = ["read"]\n}\n'
TEXT_PROD = 'path "secret/data/prod/*" {\n  capabilities = ["read"]\n}\n'


def pair(left, right, status, text="", mapped=False, note=""):
    return {"left": left, "right": right, "status": status, "mapped": mapped, "left_text": text, "note": note}


def k8s(policies, ns="dev"):
    return {"bound_service_account_names": ["a"], "bound_service_account_namespaces": [ns], "token_policies": policies}


def test_rewrite_paths_touches_only_path_strings():
    t = '# /dev/ stays here\npath "secret/data/dev/*" {\n  capabilities = ["read"]\n}\n'
    assert rewrite_paths(t, PROFILE_DEV_PROD) == '# /dev/ stays here\npath "secret/data/prod/*" {\n  capabilities = ["read"]\n}\n'
    assert rewrite_paths(t, None) == t


def test_rewrite_paths_in_json_policies():
    t = '{"path": {"secret/dev/*": {"capabilities": ["read"]}}}'
    assert '"secret/prod/*"' in rewrite_paths(t, PROFILE_DEV_PROD)


def test_changed_and_new_policies_are_written_under_the_targets_name():
    plan = plan_promotion([pair("app-dev", "app-prod", "different", TEXT, mapped=True),
                           pair("new-dev", None, "left_only", TEXT)], [], {"app-prod"}, PROFILE_DEV_PROD, False)
    assert plan.policies == [BundlePolicy(name="app-prod", text=TEXT_PROD), BundlePolicy(name="new-dev", text=TEXT_PROD)]
    assert plan.deletes == Deletes()


def test_target_only_policy_is_deleted_only_with_deletes():
    pairs = [pair(None, "legacy-batch", "right_only")]
    assert plan_promotion(pairs, [], {"legacy-batch"}, None, True).deletes == Deletes(policies=["legacy-batch"])
    plan = plan_promotion(pairs, [], {"legacy-batch"}, None, False)
    assert plan.deletes == Deletes() and plan.notes == ["Only on the target, left alone: policy legacy-batch"]


def test_equal_error_and_builtin_policies_are_left_out():
    plan = plan_promotion([pair("a", "a", "equal", TEXT), pair("b", "b", "error", note="boom"),
                           pair("default", "default", "different", TEXT), pair(None, "root", "right_only")],
                          [], set(), None, True)
    assert plan.policies == [] and plan.deletes == Deletes()
    assert any("boom" in n for n in plan.notes)


def test_roles_go_to_the_target_mount_with_rewrites():
    m = MountPair("k8s-staging", "k8s-prod", "kubernetes", {"pay": k8s(["app-dev"]), "same": k8s(["default"], "prod")},
                  {"same": k8s(["default"], "prod")})
    plan = plan_promotion([pair("app-dev", "app-prod", "different", TEXT, mapped=True)], [m], {"app-prod"}, PROFILE_DEV_PROD, False)
    assert plan.roles == [RoleSpec(kind="kubernetes", mount="k8s-prod", name="pay", body=k8s(["app-prod"], "prod"))]
    assert plan.notes == []


def test_mount_without_partner_or_of_another_kind_is_skipped_with_a_note():
    plan = plan_promotion([], [MountPair("jwt", None, "jwt", {"r": {}}, {}),
                               MountPair("x", "y", None, {}, {}, error="Auth types differ")], set(), None, False)
    assert plan.roles == []
    assert "Skipped: auth/jwt has no partner on the target" in plan.notes
    assert any("Auth types differ" in n for n in plan.notes)


def test_role_naming_a_policy_the_target_wont_have_warns():
    m = MountPair("k", "k", "kubernetes", {"n": k8s(["p", "default", "w"])}, {})
    plan = plan_promotion([pair("w", "w", "left_only", TEXT)], [m], set(), None, False)
    assert plan.notes == ["Warning: auth/k/role/n names policy p, which the target won't have"]


def test_kept_role_naming_a_deleted_policy_warns():
    m = MountPair("k", "k", "kubernetes", {"keep": k8s(["gone"])}, {"keep": k8s(["gone"])})
    plan = plan_promotion([pair(None, "gone", "right_only")], [m], {"gone"}, None, True)
    assert plan.deletes == Deletes(policies=["gone"])
    assert "Warning: auth/k/role/keep names policy gone, which the target won't have" in plan.notes


def test_target_only_role_is_deleted_only_with_deletes():
    m = MountPair("k", "k", "kubernetes", {}, {"old": k8s(["default"])})
    assert plan_promotion([], [m], set(), None, True).deletes == Deletes(roles=[("k", "old")])
    assert plan_promotion([], [m], set(), None, False).notes == ["Only on the target, left alone: auth/k/role/old"]


def test_whole_vault_export_takes_every_role():
    s = codify.Source(auth={"k8s": {"type": "kubernetes"}, "userpass": {"type": "userpass"}},
                      policies={"app": TEXT}, missing=["policy:secret"],
                      roles={("k8s", "a"): k8s(["app"]), ("k8s", "n"): k8s(["default"]), ("k8s", "o"): k8s([]),
                             ("k8s", "x"): k8s(["app", "gone"]), ("userpass", "u"): k8s(["app"])})
    plan = plan_export(s)
    assert [p.name for p in plan.policies] == ["app"]
    assert [(r.mount, r.name) for r in plan.roles] == [("k8s", "a"), ("k8s", "n"), ("k8s", "o"), ("k8s", "x")]
    assert plan.notes == ["Warning: auth/k8s/role/x names policy gone, which this bundle doesn't write",
                          "Couldn't read: policy:secret"]


def test_nothing_to_do_is_empty():
    assert Plan([], [], Deletes(), []).empty
    assert plan_promotion([pair("a", "a", "equal")], [], set(), None, True).empty


def test_left_only_policy_and_role_take_the_mapped_name():
    profile = PolicyProfile(name="m", mappings=[NameMapping(left="*-dev", right="*-prod")],
                            rewrites=[Rewrite(find="dev", replace="prod")])
    m = MountPair("k8s-staging", "k8s-prod", "kubernetes", {"pay-dev": k8s(["new-prod"])}, {})
    plan = plan_promotion([pair("new-dev", None, "left_only", TEXT, mapped=True)], [m], set(), profile, False)
    assert [p.name for p in plan.policies] == ["new-prod"]
    assert plan.roles == [RoleSpec(kind="kubernetes", mount="k8s-prod", name="pay-prod", body=k8s(["new-prod"], "prod"))]
    assert plan.notes == []


def test_two_sources_written_to_one_name_write_neither():
    profile = PolicyProfile(name="m", mappings=[NameMapping(left="*-dev", right="*")])
    pairs = [pair("app", None, "left_only", TEXT), pair("app-dev", "app", "different", TEXT, mapped=True),
             pair("ok", None, "left_only", TEXT)]
    m = MountPair("jwt", "jwt", "jwt", {"r-dev": {"role_type": "jwt", "user_claim": "a"}, "r": {"role_type": "jwt", "user_claim": "b"},
                                        "fine": {"role_type": "jwt", "user_claim": "c"}},
                  {"r": {"role_type": "jwt", "user_claim": "z"}})
    plan = plan_promotion(pairs, [m], {"app"}, profile, False)
    assert [p.name for p in plan.policies] == ["ok"]
    assert [(r.mount, r.name) for r in plan.roles] == [("jwt", "fine")]
    assert "Skipped: policy app: both app and app-dev would be written to it" in plan.notes
    assert "Skipped: auth/jwt/role/r: both r and r-dev would be written to it" in plan.notes


def test_names_lockstep_cant_write_are_skipped_with_a_note():
    bad = "bad name\n$(x)"
    plan = plan_promotion([pair(bad, None, "left_only", TEXT), pair("ok", None, "left_only", TEXT)],
                          [MountPair("k", "k", "kubernetes", {bad: k8s(["ok"]), "r": k8s(["ok"])}, {})], set(), None, False)
    assert [p.name for p in plan.policies] == ["ok"] and [r.name for r in plan.roles] == ["r"]
    assert f"Skipped: policy {bad}: a name Lockstep can't write" in plan.notes
    assert f"Skipped: auth/k/role/{bad}: a name Lockstep can't write" in plan.notes
    s = codify.Source(auth={"k8s": {"type": "kubernetes"}}, policies={"app": TEXT, bad: TEXT},
                      roles={("k8s", "a"): k8s(["app"]), ("k8s", bad): k8s(["app"])})
    plan = plan_export(s)
    assert [p.name for p in plan.policies] == ["app"] and [r.name for r in plan.roles] == ["a"]
    assert f"Skipped: policy {bad}: a name Lockstep can't write" in plan.notes
    assert f"Skipped: auth/k8s/role/{bad}: a name Lockstep can't write" in plan.notes

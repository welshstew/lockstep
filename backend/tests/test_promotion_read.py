"""read_promotion's safety checks, against fake Vaults: what it refuses, and what it leaves out."""

import pytest

from lockstep import codify
from lockstep.api import roles as roles_api
from lockstep.api.promotion import read_promotion
from lockstep.vault import VaultError

HCL = 'path "secret/*" { capabilities = ["read"] }\n'
JWT = {"role_type": "jwt", "user_claim": "sub"}


class FakeVault:
    """Answers the few requests read_promotion makes: policies, auth mounts and roles."""

    def __init__(self, policies=None, auth=None, roles=None, fail=None):
        self.policies = policies or {}
        self.auth = auth or {}  # path -> type
        self.roles = roles or {}  # mount -> {name: role}
        self.fail = fail or {}  # (method, path) -> VaultError

    async def request(self, method, path, **_):
        if (method, path) in self.fail:
            raise self.fail[(method, path)]
        if path == "sys/auth":
            return {"data": {f"{p}/": {"type": t} for p, t in self.auth.items()}}
        if path.startswith("auth/") and "/role" in path:
            mount, _, rest = path[len("auth/"):].partition("/role")
            if mount not in self.roles:
                raise VaultError(404, "no handler", path)
            if method == "LIST":
                return {"data": {"keys": sorted(self.roles[mount])}}
            return {"data": self.roles[mount][rest.lstrip("/")]}
        raise VaultError(404, "not found", path)

    async def policy_names(self):
        if ("LIST", "sys/policies/acl") in self.fail:
            raise self.fail[("LIST", "sys/policies/acl")]
        return sorted(self.policies)

    async def policy_text(self, name):
        return self.policies[name]


@pytest.mark.parametrize("side", ["left", "right"])
@pytest.mark.parametrize("err", [VaultError(403, "permission denied"), VaultError(500, "internal error")])
async def test_a_side_that_cant_list_its_policies_is_refused(side, err):
    broken = FakeVault(fail={("LIST", "sys/policies/acl"): err})
    fine = FakeVault(policies={"app": HCL, "ops": HCL})
    lv, rv = (broken, fine) if side == "left" else (fine, broken)
    with pytest.raises(codify.CodifyError, match=f"policies on the {'source' if side == 'left' else 'target'}"):
        await read_promotion(lv, rv, None, roles=False, deletes=True)


async def test_two_source_mounts_mapped_to_one_target_are_refused():
    lv = FakeVault(auth={"jwt": "jwt", "oidc": "oidc"}, roles={"jwt": {"a": JWT}, "oidc": {"b": JWT}})
    rv = FakeVault(auth={"oidc": "oidc"}, roles={"oidc": {"a": JWT, "b": JWT}})
    with pytest.raises(codify.CodifyError, match="auth/jwt and auth/oidc both go to auth/oidc"):
        await read_promotion(lv, rv, None, mounts={"jwt": "oidc"}, deletes=True)


async def test_a_mount_with_more_roles_than_lockstep_reads_is_skipped(monkeypatch):
    monkeypatch.setattr(roles_api, "MAX_ROLES", 2)
    lv = FakeVault(auth={"jwt": "jwt"}, roles={"jwt": {"a": JWT, "b": JWT, "c": JWT}})
    rv = FakeVault(auth={"jwt": "jwt"}, roles={"jwt": {"a": JWT, "b": JWT, "c": JWT, "d": JWT}})
    plan = await read_promotion(lv, rv, None, deletes=True)
    assert plan.roles == [] and plan.deletes.roles == []
    assert any(n.startswith("Skipped: auth/jwt: ") and "lists 3 roles, more than the 2 Lockstep reads" in n for n in plan.notes), plan.notes


@pytest.mark.parametrize("roles", [True, False])
async def test_a_deleted_policy_warns_for_roles_on_mounts_not_promoted(roles):
    lv = FakeVault(auth={"jwt": "jwt"}, roles={"jwt": {}})
    rv = FakeVault(policies={"gone": HCL}, auth={"jwt": "jwt", "k8s": "kubernetes"},
                   roles={"jwt": {"keep": JWT | {"token_policies": ["gone"]}},
                          "k8s": {"pod": {"bound_service_account_names": ["a"], "token_policies": ["gone"]}}})
    plan = await read_promotion(lv, rv, None, roles=roles, deletes=False)
    assert plan.deletes.policies == [] and not any(n.startswith("Warning") for n in plan.notes)
    if roles:  # the jwt pair would delete auth/jwt/role/keep: leave it to the role comparison
        lv.roles["jwt"]["keep"] = JWT | {"token_policies": ["gone"]}
    plan = await read_promotion(lv, rv, None, roles=roles, deletes=True)
    assert plan.deletes.policies == ["gone"]
    assert "Warning: auth/k8s/role/pod names policy gone, which the target won't have" in plan.notes
    assert "Warning: auth/jwt/role/keep names policy gone, which the target won't have" in plan.notes


async def test_target_roles_that_cant_be_checked_are_noted():
    lv = FakeVault()
    rv = FakeVault(policies={"gone": HCL}, auth={"k8s": "kubernetes"}, roles={"k8s": {}},
                   fail={("LIST", "auth/k8s/role"): VaultError(403, "permission denied")})
    plan = await read_promotion(lv, rv, None, roles=False, deletes=True)
    assert plan.deletes.policies == ["gone"]
    assert any(n.startswith("Couldn't read: roles on auth/k8s") for n in plan.notes), plan.notes

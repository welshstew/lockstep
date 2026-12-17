"""Export a Vault's policies and roles, or promote the differences, as HCL and a script."""

import io
import uuid
import zipfile

import httpx
import pytest

pytestmark = pytest.mark.usefixtures("vaults")

HCL = 'path "secret/data/x/*" { capabilities = ["read"] }\n'
ROLE = {"role_type": "jwt", "user_claim": "sub", "bound_audiences": ["x"]}


@pytest.fixture
def env(client, vaults):
    """Raw clients for A and B, connection ids, a unique tag, and cleanup of everything made under it."""
    tag = uuid.uuid4().hex[:6]
    vs = [httpx.Client(base_url=f"{a}/v1/", headers={"X-Vault-Token": t}, timeout=10)
          for a, t in ((vaults[0], "root-a"), (vaults[1], "root-b"))]
    ids = [client.post("/api/connections", json={"preset_id": i, "auth": {"method": "token", "token": t}}).json()["id"]
           for i, t in ((0, "root-a"), (1, "root-b"))]
    made: list[tuple[httpx.Client, str]] = []

    def make(v, path, body=None):
        v.request("PUT" if path.startswith("sys/policies") else "POST", path, json=body or {}).raise_for_status()
        made.append((v, path))

    try:
        yield tag, vs, ids, make
    finally:
        for v, path in reversed(made):
            v.delete(path)


def _zip(r):
    assert r.status_code == 200, r.text
    z = zipfile.ZipFile(io.BytesIO(r.content))
    return {n: z.read(n).decode() for n in z.namelist()}


def test_export_script_has_every_policy_and_roles_that_name_one(client, env):
    tag, (a, _), (ca, _), make = env
    make(a, f"sys/policies/acl/ps-{tag}", {"policy": HCL})
    make(a, f"auth/jwt/role/ps-{tag}", ROLE | {"token_policies": [f"ps-{tag}"]})
    files = _zip(client.post("/api/policies/export-script", json={"conn_id": ca}))
    assert f"policies/ps-{tag}.hcl" in files
    assert "policies/default.hcl" not in files
    assert f"role 'auth/jwt/role/ps-{tag}'" in files["apply.sh"]


def test_promote_writes_differences_and_deletes_only_when_asked(client, env):
    tag, (a, b), (ca, cb), make = env
    make(a, f"sys/policies/acl/ps-{tag}-new", {"policy": HCL})
    make(b, f"sys/policies/acl/ps-{tag}-old", {"policy": HCL})
    body = {"left": ca, "right": cb, "roles": False}
    files = _zip(client.post("/api/policies/promote", json=body))
    assert f"policies/ps-{tag}-new.hcl" in files
    assert f"ps-{tag}-old" in files["README.md"] and "left alone" in files["README.md"]
    assert f"delete_policy 'ps-{tag}-old'" not in files["apply.sh"]
    files = _zip(client.post("/api/policies/promote", json=body | {"deletes": True}))
    assert f"delete_policy 'ps-{tag}-old'" in files["apply.sh"]


def test_promote_maps_a_mount(client, env):
    tag, (a, b), (ca, cb), make = env
    make(a, f"auth/jwt/role/ps-{tag}", ROLE | {"token_policies": ["default"]})
    make(b, f"sys/auth/jwt-{tag}", {"type": "jwt"})
    files = _zip(client.post("/api/policies/promote", json={"left": ca, "right": cb, "mounts": {"jwt": f"jwt-{tag}"}}))
    assert f"role 'auth/jwt-{tag}/role/ps-{tag}'" in files["apply.sh"]
    assert f"role 'auth/jwt/role/ps-{tag}'" not in files["apply.sh"]


def test_promote_with_nothing_to_do_is_409(client, env):
    _, _, (ca, _), _ = env
    r = client.post("/api/policies/promote", json={"left": ca, "right": ca})
    assert r.status_code == 409 and r.json()["detail"]["message"] == "Nothing to promote"


def test_connection_names_are_one_line_in_the_script():
    from lockstep.api.promotion import one_line
    assert one_line("a\nrm -rf /\r\x07b") == "a rm -rf / b"


# --------------------------------------------------------------------------- safety constraints

def _limited(client, vs, ids, make, tag, hcl):
    """A connection to Vault A with a token that has only `hcl`."""
    a = vs[0]
    make(a, f"sys/policies/acl/ps-{tag}-lim", {"policy": hcl})
    tok = a.post("auth/token/create", json={"policies": [f"ps-{tag}-lim"], "no_default_policy": False}).json()["auth"]["client_token"]
    return client.post("/api/connections", json={"preset_id": 0, "auth": {"method": "token", "token": tok}}).json()["id"]


def test_roles_that_cant_be_read_are_held_out_and_noted(client, env):
    tag, (a, b), (_, cb), make = env
    for v in (a, b):
        make(v, f"sys/auth/jwt-{tag}", {"type": "jwt"})
    make(a, f"auth/jwt-{tag}/role/ps-bad", ROLE | {"token_policies": ["default"]})
    make(a, f"auth/jwt-{tag}/role/ps-ok", ROLE | {"token_policies": ["default"]})
    make(b, f"auth/jwt-{tag}/role/ps-bad", ROLE | {"token_policies": ["default"], "token_ttl": 60})
    lim = _limited(client, env[1], env[2], make, tag, f'''
path "sys/policies/acl" {{ capabilities = ["list"] }}
path "sys/policies/acl/*" {{ capabilities = ["read"] }}
path "auth/jwt-{tag}/role" {{ capabilities = ["list"] }}
path "auth/jwt-{tag}/role/*" {{ capabilities = ["read"] }}
path "auth/jwt-{tag}/role/ps-bad" {{ capabilities = ["deny"] }}
''')
    files = _zip(client.post("/api/policies/promote", json={"left": lim, "right": cb, "deletes": True,
                                                              "mounts": {}}))
    assert f"Couldn't read: role auth/jwt-{tag}/role/ps-bad" in files["README.md"]
    assert f"auth/jwt-{tag}/role/ps-bad" not in files["apply.sh"]
    assert f"role 'auth/jwt-{tag}/role/ps-ok'" in files["apply.sh"]


def test_mount_without_partner_and_kind_mismatch_are_skipped_with_a_note(client, env):
    tag, (a, b), (ca, cb), make = env
    make(a, f"sys/policies/acl/ps-{tag}-new", {"policy": HCL})
    make(b, f"sys/auth/k8s-{tag}", {"type": "kubernetes"})
    files = _zip(client.post("/api/policies/promote", json={"left": ca, "right": cb, "mounts": {"jwt": f"nope-{tag}"}}))
    assert "Skipped: auth/jwt has no partner on the target" in files["README.md"]
    files = _zip(client.post("/api/policies/promote", json={"left": ca, "right": cb, "mounts": {"jwt": f"k8s-{tag}"}}))
    assert "Skipped: auth/jwt: " in files["README.md"] and f"auth/k8s-{tag}/role" not in files["apply.sh"]


def test_deletes_remove_roles_and_never_built_in_policies(client, env):
    tag, (a, b), (ca, cb), make = env
    make(b, f"auth/jwt/role/ps-{tag}-old", ROLE | {"token_policies": ["default"]})
    files = _zip(client.post("/api/policies/promote", json={"left": ca, "right": cb, "deletes": True}))
    assert f"delete_role 'auth/jwt/role/ps-{tag}-old'" in files["apply.sh"]
    assert "delete_policy 'default'" not in files["apply.sh"] and "delete_policy 'root'" not in files["apply.sh"]
    files = _zip(client.post("/api/policies/promote", json={"left": ca, "right": cb}))
    assert f"delete_role 'auth/jwt/role/ps-{tag}-old'" not in files["apply.sh"]


def test_unreadable_vault_is_400_and_empty_export_is_409(client, env, monkeypatch):
    tag, _, ids, make = env
    nothing = _limited(client, env[1], ids, make, tag, 'path "sys/health" { capabilities = ["read"] }')
    r = client.post("/api/policies/export-script", json={"conn_id": nothing})
    assert r.status_code == 400 and "sys/mounts" in r.json()["detail"]["message"]
    from lockstep.api import promotion
    from lockstep.policy.promote import Plan

    async def empty(v):
        return Plan()
    monkeypatch.setattr(promotion, "read_export", empty)
    r = client.post("/api/policies/export-script", json={"conn_id": ids[0]})
    assert r.status_code == 409 and r.json()["detail"]["message"] == "Nothing to export"


def test_missing_rights_show_in_the_readme(client, env):
    tag, (a, _), (_, cb), make = env
    make(a, f"sys/policies/acl/ps-{tag}-new", {"policy": HCL})
    lim = _limited(client, env[1], env[2], make, tag,
                   f'path "sys/policies/acl" {{ capabilities = ["list"] }}\npath "sys/policies/acl/ps-{tag}-new" {{ capabilities = ["read"] }}')
    files = _zip(client.post("/api/policies/promote", json={"left": lim, "right": cb, "roles": False}))
    assert "Couldn't read: left: read on sys/policies/acl/" in files["README.md"]


def test_a_source_that_cant_list_policies_is_refused_not_turned_into_deletes(client, env):
    tag, _, (_, cb), make = env
    lim = _limited(client, env[1], env[2], make, tag, 'path "sys/auth" { capabilities = ["read"] }')
    r = client.post("/api/policies/promote", json={"left": lim, "right": cb, "deletes": True})
    assert r.status_code == 400 and "Can't list the policies on the source (left)" in r.json()["detail"]["message"]


def test_two_source_mounts_to_one_target_are_refused(client, env):
    tag, (a, b), (ca, cb), make = env
    make(a, f"sys/auth/jwt-{tag}", {"type": "jwt"})
    r = client.post("/api/policies/promote", json={"left": ca, "right": cb, "mounts": {f"jwt-{tag}": "jwt"}})
    assert r.status_code == 400 and f"auth/jwt and auth/jwt-{tag} both go to auth/jwt" in r.json()["detail"]["message"]


def test_readme_names_the_namespaces_of_both_sides(client, env):
    tag, (a, _), (ca, cb), make = env
    make(a, f"sys/policies/acl/ps-{tag}-new", {"policy": HCL})
    md = _zip(client.post("/api/policies/promote", json={"left": ca, "right": cb, "roles": False}))["README.md"]
    assert "## Namespace" in md and "the root namespace" in md and "`VAULT_NAMESPACE` unset" in md


# --- CLI ---------------------------------------------------------------------------------------

@pytest.fixture
def cli(vaults, monkeypatch):
    from lockstep.cli import main
    for k, v in (("LEFT", "root-a"), ("RIGHT", "root-b"), ("VAULT", "root-a")):
        monkeypatch.setenv(f"LOCKSTEP_{k}_TOKEN", v)
    return main


def _sides(vaults, left=0, right=1):
    return ["--left-addr", vaults[left], "--right-addr", vaults[right]]


def _zip_file(path):
    z = zipfile.ZipFile(path)
    return {n: z.read(n).decode() for n in z.namelist()}


def test_cli_export_from_a_vault(cli, env, vaults, tmp_path, capsys):
    tag, (a, _), _, make = env
    make(a, f"sys/policies/acl/ps-{tag}", {"policy": HCL})
    out = tmp_path / "e.zip"
    assert cli(["policy", "export", "--vault-addr", vaults[0], "--bundle", str(out)]) == 0
    assert f"policies/ps-{tag}.hcl" in _zip_file(out)
    assert f"to {out}." in capsys.readouterr().err


def test_cli_export_to_stdout_refuses_a_tty_and_writes_a_zip_otherwise(cli, env, vaults, monkeypatch, capsysbinary):
    tag, (a, _), _, make = env
    make(a, f"sys/policies/acl/ps-{tag}", {"policy": HCL})
    args = ["policy", "export", "--vault-addr", vaults[0], "--bundle", "-"]
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    assert cli(args) == 2
    capsysbinary.readouterr()
    monkeypatch.setattr("sys.stdout.isatty", lambda: False, raising=False)
    assert cli(args) == 0
    assert f"policies/ps-{tag}.hcl" in zipfile.ZipFile(io.BytesIO(capsysbinary.readouterr().out)).namelist()


def test_cli_export_with_files_still_works_offline(cli, tmp_path):
    f = tmp_path / "pf.hcl"
    f.write_text(HCL)
    out = tmp_path / "f.zip"
    assert cli(["policy", "export", str(f), "--bundle", str(out)]) == 0
    assert "policies/pf.hcl" in _zip_file(out)


def test_cli_promote_nothing_to_do_exits_3(cli, vaults, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("LOCKSTEP_RIGHT_TOKEN", "root-a")
    out = tmp_path / "p.zip"
    assert cli(["policy", "promote", *_sides(vaults, 0, 0), "--bundle", str(out)]) == 3
    assert "Nothing to promote." in capsys.readouterr().err and not out.exists()


def test_cli_promote_map_mount_and_deletes(cli, env, vaults, tmp_path, capsys):
    tag, (a, b), _, make = env
    make(a, f"sys/policies/acl/ps-{tag}-new", {"policy": HCL})
    make(b, f"sys/policies/acl/ps-{tag}-old", {"policy": HCL})
    make(a, f"auth/jwt/role/ps-{tag}", ROLE | {"token_policies": ["default"]})
    make(b, f"sys/auth/jwt-{tag}", {"type": "jwt"})
    out = tmp_path / "p.zip"
    assert cli(["policy", "promote", *_sides(vaults), "--bundle", str(out), "--deletes",
                "--map-mount", f"jwt=jwt-{tag}"]) == 0
    files = _zip_file(out)
    assert f"policies/ps-{tag}-new.hcl" in files
    assert f"delete_policy 'ps-{tag}-old'" in files["apply.sh"]
    assert f"role 'auth/jwt-{tag}/role/ps-{tag}'" in files["apply.sh"]
    assert "Wrote " in capsys.readouterr().err
    out2 = tmp_path / "q.zip"
    assert cli(["policy", "promote", *_sides(vaults), "--bundle", str(out2), "--no-roles",
                "--map-mount", f"jwt=jwt-{tag}"]) == 0
    sh = _zip_file(out2)["apply.sh"]
    assert f"delete_policy 'ps-{tag}-old'" not in sh and "role '" not in sh


def test_cli_promote_rejects_a_map_mount_without_equals(cli, vaults, tmp_path):
    assert cli(["policy", "promote", *_sides(vaults), "--bundle", str(tmp_path / "x.zip"), "--map-mount", "jwt"]) == 2


def test_cli_export_of_an_empty_vault_exits_3(cli, vaults, tmp_path, capsys, monkeypatch):
    from lockstep.policy.promote import Plan

    async def empty(v):
        return Plan()
    monkeypatch.setattr("lockstep.api.promotion.read_export", empty)  # the dev Vaults are never empty
    out = tmp_path / "e.zip"
    assert cli(["policy", "export", "--vault-addr", vaults[0], "--bundle", str(out)]) == 3
    assert "Nothing to export." in capsys.readouterr().err and not out.exists()


def test_cli_promote_refuses_two_mounts_mapped_to_one(cli, env, vaults, tmp_path, capsys):
    tag, (a, _), _, make = env
    make(a, f"sys/auth/jwt-{tag}", {"type": "jwt"})
    out = tmp_path / "p.zip"
    assert cli(["policy", "promote", *_sides(vaults), "--bundle", str(out), "--map-mount", f"jwt-{tag}=jwt"]) == 2
    assert "both go to auth/jwt" in capsys.readouterr().err and not out.exists()

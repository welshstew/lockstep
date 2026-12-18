"""`config compare --tofu-state` and `policy diff` run as checks: waivers, reports, gauges, and a
state without its secrets to run them on."""

import datetime as dt
import json
import os
import subprocess
import sys

import pytest
from lockstep import configdrift, ownership, tofu
from lockstep.cli import drift, main, pushgateway
from lockstep.cli.config_report import POLICIES, Check, ConfigWaiver, load_baseline, render
from test_configdrift import MARKER, res, state
from test_tofu import vault_a_policies  # noqa: F401  (the fixture)

TODAY = dt.date(2027, 1, 15)
MOUNT = {"kind": "mounts", "path": "kv-old", "status": "unmanaged"}
ROLE = {"kind": "roles", "path": "auth/jwt/role/ci", "status": "different", "address": "vault_jwt_auth_backend_role.ci",
        "fields": [{"field": "token_ttl", "state": "STATE-VALUE", "vault": "VAULT-VALUE"},
                   {"field": "token_policies", "state": "STATE-VALUE", "vault": "VAULT-VALUE"}]}
UNREADABLE = {"kind": "roles", "path": "auth/jwt/role/r", "status": "error", "reason": "couldn't be read"}


def waiver(path, **kw):
    return ConfigWaiver(**{"path": path, "owner": "team", "reason": "moving", "expires": "2027-01-31"} | kw)


def check(*objects, waivers=None, baseline=None, **kw):
    return Check(configdrift.Result(objects=list(objects)), baseline, waivers, today=TODAY, **kw)


def test_a_waiver_accepts_one_object_until_it_expires():
    c = check(MOUNT, ROLE, waivers=[waiver("kv-*", expires=TODAY)])  # still good on its last day
    assert (c.waived, c.failed, c.fails_run) == ([MOUNT], [ROLE], True)
    c = check(MOUNT, waivers=[waiver("kv-*", expires=TODAY - dt.timedelta(days=1))])
    assert c.failed == [MOUNT] and c.waived == []
    c = check(waivers=[waiver("kv-*", expires="2026-01-01")])  # nothing differs, but it has to be cleared up
    assert c.fails_run and "renew or remove" in c.summary_lines()[1]
    assert "matches nothing now" in check(MOUNT, waivers=[waiver("kv-*"), waiver("gone")]).summary_lines()[1]


def test_a_waiver_for_a_status_or_a_field_accepts_only_that():
    assert check(MOUNT, waivers=[waiver("kv-old", status="missing")]).failed == [MOUNT]
    assert check(MOUNT, waivers=[waiver("kv-old", status="unmanaged")]).failed == []
    assert check(ROLE, waivers=[waiver("auth/**", field="token_ttl")]).failed == [ROLE]  # token_policies differs too
    c = check(ROLE, waivers=[waiver("auth/**", field="token_ttl", expires="2027-03-01"), waiver("auth/**", field="token_pol*")])
    assert c.failed == [] and c.waiver(ROLE).expires == dt.date(2027, 1, 31)  # the first to expire
    assert check(MOUNT, waivers=[waiver("kv-old", field="type")]).failed == [MOUNT]


def test_what_cant_be_read_is_never_waived():
    assert check(UNREADABLE, waivers=[waiver("**")]).failed == [UNREADABLE]


def test_reports_say_whats_waived_and_never_values():
    c = check(ROLE, MOUNT, waivers=[waiver("auth/**"), waiver("x", expires="2026-01-01")])
    md, sarif, junit = (render(c, f, "prod") for f in ("markdown", "sarif", "junit"))
    assert not any("VALUE" in x for x in (md, sarif, junit))
    assert "waived until 2027-01-31" in md and "**Expired waiver:** `x`" in md and "**1 new**, 1 waived" in md
    by = {r["ruleId"]: r for r in json.loads(sarif)["runs"][0]["results"]}
    assert "moving (owner team" in by["config-drift/different"]["suppressions"][0]["justification"]
    assert "suppressions" not in by["config-drift/unmanaged"]
    assert 'failures="2"' in junit and "expired on 2026-01-01" in junit  # the mount, and the waiver
    assert "waived until" in render(c, "text", "prod")


def test_what_was_waived_isnt_accepted_by_a_baseline(tmp_path):
    f = tmp_path / "drift.json"
    f.write_text(render(check(ROLE, MOUNT, waivers=[waiver("auth/**")]), "json", "prod"))
    c = check(ROLE, MOUNT, baseline=load_baseline(str(f)))
    assert (c.failed, c.accepted) == ([ROLE], [MOUNT])


def test_gauges():
    prom = render(check(ROLE, MOUNT, waivers=[waiver("auth/**")]), "prometheus", "prod", labels={"vault": "prod"}, seconds=1.5)
    assert 'lockstep_config_drift_objects{vault="prod",status="unmanaged"} 1' in prom.replace('status="unmanaged",vault="prod"', 'vault="prod",status="unmanaged"')
    assert 'lockstep_config_drift_new_objects{vault="prod"} 1' in prom
    assert 'lockstep_config_check_failed{vault="prod"} 1' in prom


def test_waivers_file_and_its_signature(tmp_path, monkeypatch, capsys):
    from lockstep.plansign import generate
    f = tmp_path / "waivers.yaml"
    f.write_text("# why\nwaivers:\n  - {path: kv-old, field: x, owner: t, reason: r, expires: 2099-01-31}\n")
    private, public = generate()[:2]
    monkeypatch.setenv("LOCKSTEP_PLAN_SIGNING_KEY", private)
    assert main(["waivers", "sign", str(f)]) == 2  # it isn't for `compare`
    assert main(["waivers", "sign", "--config", str(f)]) == 0
    monkeypatch.delenv("LOCKSTEP_PLAN_SIGNING_KEY")
    monkeypatch.setenv("LOCKSTEP_PLAN_TRUSTED_KEYS", json.dumps([{"name": "lead", "key": public}]))
    st = tmp_path / "state.json"
    st.write_text(json.dumps(state()))
    cmd = ["config", "compare", "--tofu-state", str(st), "--vault-addr", "http://127.0.0.1:1", "--require-signed"]
    monkeypatch.setenv("LOCKSTEP_VAULT_TOKEN", "t")
    capsys.readouterr()
    main([*cmd, "--waivers", str(f)])
    assert "reach" in capsys.readouterr().err  # got as far as Vault
    f.write_text(f.read_text().replace("2099", "2098"))
    assert main([*cmd, "--waivers", str(f)]) == 2
    err = capsys.readouterr().err
    assert "was changed after" in err and "waivers sign --config" in err
    assert main(cmd) == 2 and main([*cmd, "--waivers", str(f), "--baseline", str(st)]) == 2

    # LOCKSTEP_REQUIRE_SIGNED: the same, without the flag (and nothing to check without waivers)
    plain = tmp_path / "plain.yaml"
    plain.write_text("waivers:\n  - {path: kv-old, field: x, owner: t, reason: r, expires: 2099-01-31}\n")
    monkeypatch.setenv("LOCKSTEP_REQUIRE_SIGNED", "true")
    capsys.readouterr()
    assert main([*cmd[:-1], "--waivers", str(plain)]) == 2
    assert "plain.yaml isn't signed" in capsys.readouterr().err
    main(cmd[:-1])
    assert "reach" in capsys.readouterr().err  # got as far as Vault


def test_a_secrets_waiver_isnt_one_for_configuration(tmp_path):
    f = tmp_path / "w.yaml"
    f.write_text("- {path: a, key: b, owner: t, reason: r, expires: 2099-01-31}\n")
    with pytest.raises(drift.CliError, match="key"):
        drift.load_waivers_file(str(f), ConfigWaiver)


def test_config_compare_as_a_check(vaults, tmp_path, monkeypatch, capsys):
    pushes = []
    monkeypatch.setattr(pushgateway, "push", lambda *a, **kw: pushes.append((a, kw)))
    monkeypatch.setenv("LOCKSTEP_VAULT_TOKEN", "root-a")
    f, w, prom = (tmp_path / n for n in ("state.json", "w.yaml", "d.prom"))
    f.write_text(json.dumps(state(res("vault_mount", path="never-there", type="kv"))))
    w.write_text("- {path: never-there, status: missing, owner: t, reason: r, expires: 2099-01-31}\n"
                 "- {path: 'policy:other', owner: t, reason: for policy diff, expires: 2020-01-31}\n")
    cmd = ["config", "compare", "--tofu-state", str(f), "--managed-only", "--waivers", str(w), "--name", "prod",
           "--pushgateway", "http://pg:9091"]
    assert main([*cmd, "--vault-addr", vaults[0], "-o", str(prom)]) == 0
    out = capsys.readouterr().out
    assert "0 new, 1 waived" in out and "policy:other" not in out
    (_, _, labels, body), kw = pushes[0]
    assert labels == {"vault": "prod", "namespace": "", "check": "config"} and not kw
    assert "lockstep_config_check_success 1" in body and 'vault="prod"' in prom.read_text()
    assert main([*cmd, "--vault-addr", "http://127.0.0.1:1"]) == 2
    (_, _, _, body), kw = pushes[1]
    assert "lockstep_config_check_success 0" in body and kw == {"replace": False}
    assert main(["config", "compare", "--left-addr", vaults[0], "--waivers", str(w)]) == 2


@pytest.mark.parametrize("files", [False, True])
def test_policy_diff_as_a_check(vaults, vault_a_policies, tmp_path, capsys, files):  # noqa: F811
    tag, put = vault_a_policies
    put(f"t{tag}-drifted", 'path "app-config/data/y/*" { capabilities = ["read", "update"] }')
    was = 'path "app-config/data/y/*" { capabilities = ["read"] }'
    if files:
        (tmp_path / "p").mkdir()
        (tmp_path / "p" / f"t{tag}-drifted.hcl").write_text(was)
        cmd = ["--dir", str(tmp_path / "p")]
    else:
        f = tmp_path / "state.json"
        f.write_text(json.dumps(state(res("vault_policy", name=f"t{tag}-drifted", policy=was))))
        cmd = ["--tofu-state", str(f)]
    cmd = ["policy", "diff", *cmd, "--vault-addr", vaults[0], "--files-only"]
    outs = [tmp_path / n for n in ("d.json", "d.sarif", "d.xml", "d.md")]
    assert main([*cmd, *(x for o in outs for x in ("-o", str(o)))]) == 1
    base, sarif, junit, md = outs
    run = json.loads(sarif.read_text())["runs"][0]
    assert [(r["ruleId"], r["level"]) for r in run["results"]] == [("policy-drift/different", "error")]
    assert "OpenTofu" not in sarif.read_text() if files else "OpenTofu" in sarif.read_text()
    assert f'name="t{tag}-drifted"' in junit.read_text() and 'failures="1"' in junit.read_text()
    assert f"policy `t{tag}-drifted`" in md.read_text() and "app-config/data/y/*" in md.read_text()
    capsys.readouterr()
    assert main([*cmd, "--baseline", str(base)]) == 0
    out = capsys.readouterr().out
    assert "0 new, 1 known" in out and f"t{tag}-drifted  (in the baseline)" in out
    put(f"t{tag}-drifted", 'path "app-config/data/y/*" { capabilities = ["read", "delete"] }')
    assert main([*cmd, "--baseline", str(base)]) == 1  # drifted further
    w = tmp_path / "w.yaml"
    w.write_text(f"- {{path: 'policy:t{tag}-*', owner: t, reason: r, expires: 2099-01-31}}\n")
    assert main([*cmd, "--waivers", str(w)]) == 0
    assert "waived until 2099-01-31" in capsys.readouterr().out
    assert main([*cmd, "--json", "--waivers", str(w)]) == 0
    json.loads(capsys.readouterr().out)  # only JSON on standard output


def test_a_policy_that_cant_be_parsed_is_never_accepted():
    o = {"kind": "policies", "path": "policy:p", "status": "error", "reason": "can't be parsed"}
    assert check(o, waivers=[waiver("policy:*")], subject=POLICIES).failed == [o]


SECRETS = state(
    res("vault_mount", path="kv", type="kv", options={"version": "2"}, seal_wrap=False, hidden=MARKER),
    res("vault_jwt_auth_backend", path="oidc", oidc_client_id="app", oidc_client_secret=MARKER, provider_config={"k": MARKER},
        tune=[{"default_lease_ttl": "1h", "other": MARKER}], namespace="team"),
    res("vault_audit", path="file", type="socket", options={"address": "h:1", "elide_list_responses": "true", "secret": MARKER}),
    res("vault_database_secret_backend_connection", "a", backend="db", name="a", plugin_name="postgresql-database-plugin",
        postgresql=[{"connection_url": f"postgres://u:{MARKER}@h/db", "username": "u", "password": MARKER}]),
    res("vault_database_secret_backend_connection", "b", backend="db", name="b",
        postgresql=[{"connection_url": "postgres://{{username}}:{{password}}@h/db", "password_wo": MARKER}]),
    res("vault_database_secrets_mount", path="dbs", postgresql=[{"name": "c", "password": MARKER}]),
    res("vault_database_secret_backend_role", "r", backend="db", name="r", db_name="a",
        creation_statements=[f"CREATE LOGIN [{{{{name}}}}] WITH PASSWORD = '{MARKER}';"],
        revocation_statements=[f"ALTER LOGIN admin WITH PASSWORD = '{MARKER}';"]),
    res("vault_aws_secret_backend", path="aws", access_key=MARKER, secret_key=MARKER),
    res("vault_aws_secret_backend_role", backend="aws", name="r", policy_document=MARKER),
    res("vault_generic_endpoint", path="sys/policies/acl/g", data_json=MARKER),
    res("vault_kv_secret_v2", mount="kv", name="s", data_json=MARKER),
    res("vault_userpass_auth_backend_user", mount="userpass", username="u", password=MARKER),
    res("vault_kubernetes_auth_backend_config", backend="kubernetes", kubernetes_host="https://k", token_reviewer_jwt=MARKER),
    res("vault_policy", name="p", policy='path "a" { capabilities = ["read"] }'),
)


def test_a_stripped_state_reads_the_same_and_holds_no_secrets():
    out = ownership.stripped(SECRETS)
    assert MARKER not in json.dumps(out)
    assert ownership.from_state(out) == ownership.from_state(SECRETS)
    assert tofu.read_state(out) == tofu.read_state(SECRETS)

    def managed(doc):
        return [m for a, t, raw in tofu.state_resources(doc) for m in configdrift.managed_by(t, a, raw)]
    assert managed(out) == managed(SECRETS)
    assert "vault_kv_secret_v2" not in json.dumps(out)  # not even its name


def test_every_compared_type_keeps_only_what_it_compares():
    for type_, spec in configdrift._TYPES.items():
        raw = {k: MARKER for k in ("secret_thing", "password", "password_wo", "token")}
        raw |= {k: "x" for k in ("path", "backend", "name", "role_name", "mount_accessor")} | {f: "v" for f in spec.fields if "." not in f}
        doc = ownership.stripped(state(res(type_, **raw)))
        assert MARKER not in json.dumps(doc), type_
        (_, _, kept), = tofu.state_resources(doc)
        assert configdrift.managed_by(type_, "a", kept) == configdrift.managed_by(type_, "a", raw)


def test_cli_strip_state(tmp_path, capsys):
    a, b, out = (tmp_path / n for n in ("a.json", "b.json", "out.json"))
    a.write_text(json.dumps(SECRETS))
    b.write_text(json.dumps(state(res("vault_mount", "y", path="kv2", type="kv"))).replace("opentofu.org", "terraform.io"))
    assert main(["config", "strip-state", "--tofu-state", str(a), "--tofu-state", str(b), "--out", str(out)]) == 0
    assert MARKER not in out.read_text() + "".join(capsys.readouterr())
    assert [m.path for m in configdrift.read_states([str(out)], None)[0] if m.kind == "mounts"] == ["kv", "dbs", "aws", "kv2"]
    plan = tmp_path / "plan.json"
    plan.write_text('{"format_version": "1.2", "resource_changes": []}')
    assert main(["config", "strip-state", "--tofu-state", str(plan)]) == 2


@pytest.mark.skipif(not os.path.exists("/dev/stdin"), reason="no /dev/stdin")
@pytest.mark.parametrize("command", ["managed", "strip-state"])
def test_state_from_a_pipe(command):
    r = subprocess.run([sys.executable, "-m", "lockstep.cli", "config", command, "--tofu-state", "/dev/stdin"],
                       input=json.dumps(SECRETS), capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    assert '"address"' in r.stdout and MARKER not in r.stdout

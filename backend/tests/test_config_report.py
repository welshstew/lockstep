"""`config compare --tofu-state`: its reports, and a baseline of accepted drift."""

import json

import pytest
from lockstep import configdrift
from lockstep.cli import main
from test_configdrift import res, state


def check(*objects: dict, baseline=None):
    from lockstep.cli.config_report import Check
    return Check(configdrift.Result(objects=list(objects)), baseline)


DIFFERENT = {"kind": "pki", "path": "pki/roles/web|x", "status": "different", "address": "vault_pki_secret_backend_role.web",
             "fields": [{"field": "max_ttl", "state": "STATE-VALUE", "vault": "VAULT-VALUE"}]}
EQUAL = {"kind": "mounts", "path": "kv", "status": "equal", "address": "vault_mount.kv"}
SKIP = {"kind": "auth", "path": "auth/ldap", "status": "not_compared", "address": "a", "reason": "why"}
ERROR = {"kind": "roles", "path": "auth/jwt/role/r", "status": "error", "address": "a", "reason": "couldn't be read"}


def test_reports_for_ci_name_fields_and_never_values():
    import xml.etree.ElementTree as ET

    from lockstep.cli.config_report import render
    c = check(DIFFERENT, EQUAL, SKIP)
    md, sarif, junit = (render(c, f, "prod") for f in ("markdown", "sarif", "junit"))
    for out in (md, sarif, junit):
        assert "max_ttl" in out and "VALUE" not in out
    assert "pki/roles/web\\|x" in md  # a | doesn't end the table cell
    run = json.loads(sarif)["runs"][0]
    assert [(r["ruleId"], r["level"]) for r in run["results"]] == [("config-drift/different", "error")]
    suite = ET.fromstring(junit.encode()).find("testsuite")
    assert (suite.get("tests"), suite.get("failures"), suite.get("skipped")) == ("3", "1", "1")
    assert "VAULT-VALUE" in render(c, "text", "prod") and "VAULT-VALUE" in render(c, "json", "prod")


def test_a_baseline_accepts_what_it_has_and_nothing_else(tmp_path):
    from lockstep.cli.config_report import load_baseline, render
    f = tmp_path / "drift.json"
    f.write_text(render(check(DIFFERENT, ERROR), "json", "prod"))
    base = load_baseline(str(f))
    assert check(DIFFERENT, EQUAL, baseline=base).failed == []
    otherwise = DIFFERENT | {"fields": [{"field": "max_ttl", "state": "STATE-VALUE", "vault": "other"}]}
    assert check(otherwise, baseline=base).failed == [otherwise]
    assert check(ERROR, baseline=base).failed == [ERROR]  # can't be read: never accepted
    sarif = json.loads(render(check(DIFFERENT, baseline=base), "sarif", "prod"))["runs"][0]["results"][0]
    assert (sarif["level"], sarif["baselineState"]) == ("note", "unchanged")


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"objects": [1]}'])
def test_a_file_that_isnt_a_baseline(tmp_path, text):
    from lockstep.cli.config_report import load_baseline
    from lockstep.cli.connect import CliError
    f = tmp_path / "b.json"
    f.write_text(text)
    with pytest.raises(CliError):
        load_baseline(str(f))


def test_cli_reports_and_baseline(vaults, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LOCKSTEP_VAULT_TOKEN", "root-a")
    f, base, md, xml = (tmp_path / n for n in ("state.json", "drift.json", "d.md", "d.xml"))
    f.write_text(json.dumps(state(res("vault_mount", path="never-there", type="kv"))))
    cmd = ["config", "compare", "--tofu-state", str(f), "--vault-addr", vaults[0], "--managed-only"]
    assert main([*cmd, "-o", str(base), "-o", str(md), "-o", str(xml)]) == 1
    assert "never-there" in md.read_text() and xml.read_text().startswith("<?xml")
    assert main([*cmd, "--baseline", str(base)]) == 0
    assert "0 new, 1 known" in capsys.readouterr().out
    assert main([*cmd, "--baseline", str(f)]) == 2
    assert main(["config", "compare", "--left-addr", vaults[0], "-o", str(md)]) == 2

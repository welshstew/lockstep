"""Vault Enterprise: the edition and licence in the configuration overview. The parsing is tested on
a recorded sys/license/status response; the live tests need Vault Enterprise as Vault B
(make test-enterprise, with a licence in .env)."""

from datetime import datetime, timezone

import pytest

from conftest import is_enterprise_b
from lockstep.api.vaultconfig import edition, licence_of, licence_warning

# sys/license/status from Vault Enterprise 2.2.2 (dev server, autoloaded licence), ids made up
STATUS = {"data": {"autoloading_used": True, "autoloaded": {
    "license_id": "00000000-made-up-licence-id", "customer_id": "made-up-customer", "issuer": "hashicorp",
    "start_time": "2026-12-02T00:00:00Z", "expiration_time": "2027-02-01T00:00:00Z", "termination_time": "2027-02-01T00:00:00Z",
    "features": ["Namespaces", "HSM", "Sentinel", "Performance Replication"], "performance_standby_count": 9999}}}
NOW = datetime(2026, 12, 2, 12, tzinfo=timezone.utc)


def test_edition_from_the_version():
    assert edition("2.2.2+ent") == "Enterprise"
    assert edition("2.2.2+ent.hsm") == "Enterprise HSM"
    assert edition("1.19.26+ent.hsm.fips1403") == "Enterprise HSM FIPS 140-3"
    assert edition("2.2.2") is None and edition(None) is None and edition("2.7.3") is None  # Community, OpenBao


def test_licence_from_its_status():
    lic = licence_of(STATUS, NOW)
    assert lic == {"expires": "2027-02-01T00:00:00+00:00", "terminates": "2027-02-01T00:00:00+00:00",
                   "features": ["HSM", "Namespaces", "Performance Replication", "Sentinel"], "days_left": 60, "state": "ok"}
    assert "made-up" not in str(lic)  # never the licence or customer id
    assert licence_warning(lic) is None
    assert licence_of({"data": {}}) is None


def test_licence_running_out_and_expired():
    soon = licence_of(STATUS, datetime(2027, 1, 20, tzinfo=timezone.utc))
    assert soon["state"] == "warn" and soon["days_left"] == 12
    assert licence_warning(soon) == "Its Vault Enterprise licence expires in 12 days (2027-02-01)."
    late = {"data": {"autoloaded": {**STATUS["data"]["autoloaded"], "termination_time": "2027-02-08T00:00:00Z"}}}
    gone = licence_of(late, datetime(2027, 2, 3, tzinfo=timezone.utc))
    assert gone["state"] == "expired" and gone["days_left"] < 0
    assert licence_warning(gone) == "Its Vault Enterprise licence expired on 2027-02-01; Vault stops working on 2027-02-08."
    assert licence_warning({"error": "can't read"}) is None


enterprise = pytest.mark.skipif(not is_enterprise_b(), reason="Vault B isn't Vault Enterprise (run make test-enterprise)")


@enterprise
@pytest.mark.usefixtures("vaults")
def test_overview_shows_the_licence(client):
    root = client.post("/api/connections", json={"preset_id": 1, "auth": {"method": "token", "token": "root-b"}}).json()["id"]
    o = client.get("/api/config/overview", params={"conn_id": root}).json()
    assert o["product"] == "Vault Enterprise" and o["edition"].startswith("Enterprise")
    lic = o["licence"]
    assert lic["expires"] and lic["days_left"] is not None and "Namespaces" in lic["features"]
    assert "license_id" not in str(o)
    a = client.post("/api/connections", json={"preset_id": 0, "auth": {"method": "token", "token": "root-a"}}).json()["id"]
    out = client.post("/api/config/compare", json={"left": a, "right": root}).json()
    assert out["overview"]["left"]["licence"] is None and out["overview"]["right"]["licence"]["expires"] == lic["expires"]


@enterprise
@pytest.mark.usefixtures("vaults")
def test_licence_needs_a_right_to_read(client):
    # alice in namespace team-a has ns-admin, which doesn't grant sys/license/status
    r = client.post("/api/connections", json={"preset_id": 1, "namespace": "team-a",
                                              "auth": {"method": "userpass", "username": "alice", "password": "password"}})
    assert r.status_code == 201, r.text
    o = client.get("/api/config/overview", params={"conn_id": r.json()["id"]}).json()
    assert o["licence"]["error"]


@enterprise
def test_cli_prints_the_licence(vaults, monkeypatch, capsys, tmp_path):
    for var in ("VAULT_ADDR", "VAULT_TOKEN", "VAULT_NAMESPACE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("LOCKSTEP_LEFT_TOKEN", "root-a")
    monkeypatch.setenv("LOCKSTEP_RIGHT_TOKEN", "root-b")
    monkeypatch.chdir(tmp_path)
    from lockstep.cli import main
    main(["config", "compare", "--left-addr", vaults[0], "--right-addr", vaults[1]])
    out = capsys.readouterr().out
    assert "Vault Enterprise 2." in out and "Licence (right): expires 20" in out and "Licence (left)" not in out


@pytest.mark.usefixtures("vaults")
def test_expiry_scan_lists_enterprise_licences_only(client):
    # Vault A (Community) on the left; Vault B on the right: a licence line only if it's Enterprise
    sides = [{"side": "left", "conn_id": client.post("/api/connections", json={"preset_id": 0, "auth": {"method": "token", "token": "root-a"}}).json()["id"],
              "mount": "certs"},
             {"side": "right", "conn_id": client.post("/api/connections", json={"preset_id": 1, "auth": {"method": "token", "token": "root-b"}}).json()["id"],
              "mount": "certs"}]
    out = client.post("/api/expiry", json={"sides": sides}).json()
    if is_enterprise_b():
        [lic] = out["licences"]
        assert lic["side"] == "right" and lic["expires"] and lic["days_left"] is not None and lic["state"] in ("ok", "warn")
        assert "license_id" not in str(out)
    else:
        assert out["licences"] == []

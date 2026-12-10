"""The web UI's API for Vault exports: export (streamed), open, import preview and apply."""

from __future__ import annotations

import json
import logging
import secrets

import httpx
import pytest
from conftest import has_namespaces_b
from fastapi import HTTPException
from fastapi.testclient import TestClient
from lockstep import vaultexport as vx
from lockstep.config import Settings, get_settings
from lockstep.main import create_app
from test_vault_export import Mounts, Raw


def connect(c, preset: int, token: str) -> str:
    r = c.post("/api/connections", json={"preset_id": preset, "auth": {"method": "token", "token": token}})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def stream(c, body: dict) -> tuple[int, list[dict], dict | None, dict | None]:
    """(status, progress lines, result, error) of /api/vault-exports/stream."""
    r = c.post("/api/vault-exports/stream", json=body)
    if r.status_code != 200:
        return r.status_code, [], None, r.json()
    lines = [json.loads(x) for x in r.text.splitlines() if x.strip()]
    result = next((x["result"] for x in lines if "result" in x), None)
    error = next((x["error"] for x in lines if "error" in x), None)
    return 200, [x["progress"] for x in lines if "progress" in x], result, error


@pytest.fixture
def vx_mounts(vaults):
    m = Mounts(Raw(vaults[0], "root-a"), secrets.token_hex(3)).create()
    yield m
    m.remove()


@pytest.fixture
def audit_lines():
    records: list[str] = []

    class H(logging.Handler):
        def emit(self, rec):
            records.append(rec.getMessage())

    log = logging.getLogger("lockstep.audit")
    h = H()
    log.addHandler(h)
    yield records
    log.removeHandler(h)


def with_settings(**over) -> TestClient:
    app = create_app()
    base = get_settings().model_dump()
    app.dependency_overrides[get_settings] = lambda: Settings(**(base | over))
    return TestClient(app, headers={"X-Requested-With": "lockstep"})


# --------------------------------------------------------------------------- export


def test_encrypted_vault_export_opens_and_is_audited(client, vx_mounts, audit_lines):
    m = vx_mounts
    m.put("app", {"pw": "very-secret-pw"}, {"owner": "pay"})
    m.raw("POST", f"{m.one}/old", {"x": "1"})
    cid = connect(client, 0, "root-a")
    status, progress, res, err = stream(client, {"conn_id": cid, "include": [f"vx-{m.tag}-*"]})
    assert status == 200 and err is None, err
    assert res["scheme"] == "key" and res["key"].startswith("lsk1.") and res["mounts"] == 2 and res["secrets"] == 2
    assert res["filename"].startswith("lockstep-vault-export-Vault_A-") and res["filename"].endswith(".encrypted.json")
    assert {p["current"] for p in progress} == {m.one, m.two}
    assert "very-secret-pw" not in json.dumps(res["file"])
    doc = vx.load_any(res["file"], res["key"])
    assert sorted(s.mount for s in doc.sections) == [m.one, m.two]
    assert {s.mount: s.export.secrets[0].custom_metadata for s in doc.sections}[m.two] == {"owner": "pay"}
    entry = json.loads(next(x for x in audit_lines if '"vault-export"' in x))
    assert entry["outcome"] == "created" and entry["scheme"] == "key" and entry["secrets"] == 2
    assert sorted(entry["source"]["mounts"]) == [m.one, m.two]
    assert all("very-secret-pw" not in x and res["key"] not in x for x in audit_lines)


def test_plain_vault_export_where_allowed(client, vx_mounts):
    m = vx_mounts
    m.put("app", {"k": "v"})
    cid = connect(client, 0, "root-a")  # Vault A's preset allows plain exports
    status, _, res, err = stream(client, {"conn_id": cid, "include": [m.two], "encrypt": False})
    assert status == 200 and err is None, err
    assert res["key"] is None and res["file"]["format"] == vx.FORMAT and not res["filename"].endswith(".encrypted.json")
    assert vx.load_any(res["file"]).sections[0].export.secrets[0].data == {"k": "v"}


@pytest.mark.parametrize("over, encrypt, body, status", [
    ({"export_mode": "off"}, True, {}, 403),
    ({"export_mode": "encrypted"}, False, {}, 403),
    ({"export_protection": ["passphrase"]}, True, {}, 403),
    ({"export_protection": ["passphrase"]}, True, {"passphrase": "correct horse battery"}, 200),
])
def test_export_policy_applies(vaults, over, encrypt, body, status):
    with with_settings(**over) as c:
        cid = connect(c, 1, "root-b")  # Vault B: its preset has no export settings of its own
        got, _, _, err = stream(c, {"conn_id": cid, "include": ["app-config"], "encrypt": encrypt, **body})
        assert got == status, err


# --------------------------------------------------------------------------- open, preview, apply


@pytest.fixture
def opened(client, vx_mounts, vaults):
    """vx_mounts on Vault A exported and opened; Vault B connected; its vx-<tag>-* mounts removed afterwards."""
    m = vx_mounts
    m.put("app", {"pw": "marker-value-123"}, {"owner": "pay"})
    m.raw("POST", f"{m.one}/old", {"x": "1"})
    ca = connect(client, 0, "root-a")
    _, _, res, _ = stream(client, {"conn_id": ca, "include": [f"vx-{m.tag}-*"]})
    r = client.post("/api/vault-exports/open", json={"file": res["file"], "key": res["key"]})
    assert r.status_code == 200, r.text
    m.doc, m.cb, m.b = r.json()["export"], connect(client, 1, "root-b"), Mounts(Raw(vaults[1], "root-b"), m.tag)
    m.picks = [{"mount": m.two, "target_mount": m.two}, {"mount": m.one, "target_mount": m.one}]
    yield m
    m.b.remove()


def body(m, **kw) -> dict:
    return {"export": m.doc, "name": "v.json", "conn_id": m.cb, "picks": m.picks, **kw}


def test_open_tells_the_formats_apart(client, opened):
    r = client.post("/api/vault-exports/open", json={"file": {"format": "lockstep.secret-export", "version": 1}})
    assert r.status_code == 400 and "mount export" in r.json()["detail"]["message"]
    r = client.post("/api/exports/open", json={"file": opened.doc})
    assert r.status_code == 400 and "Export & import tab" in r.json()["detail"]["message"]


def test_open_needs_the_key(client, vx_mounts):
    ca = connect(client, 0, "root-a")
    _, _, res, _ = stream(client, {"conn_id": ca, "include": [vx_mounts.two]})
    r = client.post("/api/vault-exports/open", json={"file": res["file"]})
    assert r.status_code == 400 and r.json()["detail"]["needs_key"] is True
    assert r.json()["detail"]["scheme"] == "key"


def test_preview_by_section(client, opened):
    m = opened
    r = client.post("/api/vault-import/preview", json=body(m))
    assert r.status_code == 200, r.text
    got = {s["mount"]: s for s in r.json()["sections"]}
    assert got[m.two]["state"] == "skipped" and "--create-mounts" not in got[m.two]["reason"]
    assert "doesn't exist" in got[m.two]["reason"]
    r = client.post("/api/vault-import/preview", json=body(m, create_mounts=True))
    assert {s["state"] for s in r.json()["sections"]} == {"new"}
    m.b.raw("POST", "sys/mounts/" + m.two, {"type": "kv", "options": {"version": "2"}})
    r = client.post("/api/vault-import/preview", json=body(m, create_mounts=True))
    got = {s["mount"]: s for s in r.json()["sections"]}
    assert got[m.two]["state"] == "existing" and got[m.two]["plans"][0]["status"] == "ready"
    assert "marker-value-123" not in r.text  # no values without reveal


def test_two_picks_onto_one_mount_are_refused(client, opened):
    m = opened
    picks = [{"mount": m.two, "target_mount": "x"}, {"mount": m.one, "target_mount": "x"}]
    r = client.post("/api/vault-import/preview", json=body(m, picks=picks))
    assert r.status_code == 400 and m.one in r.text and m.two in r.text and "same mount" in r.text


def test_apply_creates_mounts_writes_and_restores_labels(client, opened, audit_lines):
    m = opened
    r = client.post("/api/vault-import/preview", json=body(m, create_mounts=True))
    assert [s["plans"] for s in r.json()["sections"]] == [[], []]  # new mounts: planned again on apply
    expected = [{}, {}]
    r = client.post("/api/vault-import/apply", json=body(m, create_mounts=True, expected=expected, confirm=True))
    assert r.status_code == 200, r.text
    assert [s["created"] for s in r.json()["sections"]] == [True, True]
    mounts = m.b.raw("GET", "sys/mounts")["data"]
    assert mounts[f"{m.one}/"]["options"]["version"] == "2"
    assert m.b.raw("GET", f"{m.two}/config")["data"]["max_versions"] == 7
    assert m.b.raw("GET", f"{m.two}/data/app")["data"]["data"] == {"pw": "marker-value-123"}
    assert m.b.raw("GET", f"{m.two}/metadata/app")["data"]["custom_metadata"] == {"owner": "pay"}
    assert m.b.raw("GET", f"{m.one}/data/old")["data"]["data"] == {"x": "1"}
    created = [json.loads(x) for x in audit_lines if '"mount.create"' in x]
    assert len(created) == 2 and created[0]["actor"]["identity"]
    assert all("marker-value-123" not in x for x in audit_lines)


def test_apply_needs_confirm_and_a_writable_server(vaults, opened):
    m = opened
    with with_settings(read_only=True) as c:
        cb = connect(c, 1, "root-b")
        r = c.post("/api/vault-import/apply", json=body(m, conn_id=cb, create_mounts=True, expected=[{}, {}],
                                                         confirm=True))
        assert r.status_code == 403
        r = c.post("/api/vault-import/apply", json=body(m, conn_id=cb, expected=[{}, {}], confirm=False))
        assert r.status_code in (400, 403)


def test_a_read_only_or_plan_only_preset_never_gets_a_mount(client, opened, monkeypatch):
    from lockstep.config import get_settings
    m = opened
    preset = get_settings().preset_connections[1]
    for attr, value, words in (("writable", False, "read-only"), ("approvals", 1, "approved")):
        monkeypatch.setattr(preset, attr, value)
        r = client.post("/api/vault-import/preview", json=body(m, create_mounts=True))
        got = {s["mount"]: s for s in r.json()["sections"]}
        assert got[m.two]["state"] == "skipped" and words in got[m.two]["reason"], got[m.two]
        r = client.post("/api/vault-import/apply", json=body(m, create_mounts=True, expected=[{"app": None}, {}],
                                                             confirm=True))
        assert f"{m.two}/" not in m.b.raw("GET", "sys/mounts")["data"]
        assert r.status_code == 200 and r.json()["sections"][0]["created"] is False
        monkeypatch.undo()


# --------------------------------------------------------------------------- final review fixes


def test_dot_segments_are_refused():
    """Important 1: `dev/../prod` must not pass a preset's write_paths, here or anywhere."""
    from lockstep import vaultimport as vi
    from lockstep import writepolicy
    from lockstep.session import Connection
    from pydantic import ValidationError
    for bad in ("dev/../prod", "..", "a/./b", "a//b"):
        with pytest.raises(ValidationError, match="segment"):
            vi.Pick(mount="kv", target_mount=bad)
        with pytest.raises(ValidationError, match="segment"):
            vi.Pick(mount="kv", target_mount="kv", target_namespace=bad)
    conn = Connection(id="x", name="V", url="https://v", token="t", auth_method="token")
    s = Settings(session_key="x" * 32)
    assert "segment" in writepolicy.refusal(s, conn, "dev/../../prod/data/app")  # even with no preset
    assert writepolicy.refusal(s, conn, "dev/app") is None


def test_secrets_left_out_of_a_new_mount_are_reported(client, opened, monkeypatch):
    """Important 2 (and the "Written" badge): a write the preset refuses is reported, not dropped."""
    from lockstep.config import get_settings
    m = opened
    monkeypatch.setattr(get_settings().preset_connections[1], "deny_paths", [f"{m.two}/app"])
    r = client.post("/api/vault-import/apply", json=body(m, create_mounts=True, expected=[{}, {}], confirm=True))
    two = r.json()["sections"][0]
    assert two["created"] is True
    assert [(x["path"], x["status"]) for x in two["not_written"]] == [("app", "invalid")]
    assert "protected" in two["not_written"][0]["message"]


def test_import_audit_names_namespace_and_label_writes(client, opened, audit_lines):
    """Important 3 and 4."""
    m = opened
    client.post("/api/vault-import/apply", json=body(m, create_mounts=True, expected=[{}, {}], confirm=True))
    writes = [json.loads(x) for x in audit_lines if '"sync.apply"' in x]
    assert writes and all("namespace" in w["target"] for w in writes)
    labels = [json.loads(x) for x in audit_lines if '"kv.metadata"' in x]
    assert [(e["target"]["mount"], e["target"]["path"], e["keys"]) for e in labels] == [(m.two, "app", ["owner"])]
    assert labels[0]["actor"]["identity"] and "pay" not in json.dumps(labels[0])


async def test_an_unreachable_vault_fails_the_export():
    """Promoted minor: an expired token or a Vault that's down is an error, not an empty export."""
    from contextlib import asynccontextmanager

    from lockstep.vault import VaultError

    class Fake:
        async def list_kv2_mounts(self, include_v1=False):
            raise VaultError(0, "connection refused", "sys/mounts")

    @asynccontextmanager
    async def client_for(ns):
        yield Fake()

    async def write(b):
        pass

    with pytest.raises(VaultError):
        await vx.stream_vault(client_for, include=[], exclude=[], namespaces=False, rules=None, write=write,
                              max_secrets=10, tool="t", vault="V", url=None, namespace=None, identity="i")


# --------------------------------------------------------------------------- undo and the mount audit


def undo_writes(sections: list[dict]) -> list[dict]:
    """What the UI sends to make an undo plan (frontend/src/plans.ts vaultUndoWrites)."""
    return [{"conn_id": r["target_conn_id"], "namespace": s["target_namespace"], "mount": r["target_mount"],
             "path": r["target_path"], "action": r["action"], "old_version": r["old_version"],
             "new_version": r["new_version"]}
            for s in sections for r in (s["result"] or {"results": []})["results"] if r["status"] == "applied"]


def test_undo_a_vault_import(client, opened):
    """An existing mount's secret gets its old version back; a created mount is emptied, not disabled."""
    m = opened
    m.b.raw("POST", f"sys/mounts/{m.two}", {"type": "kv", "options": {"version": "2"}})
    m.b.put("app", {"pw": "before"})
    r = client.post("/api/vault-import/apply", json=body(m, create_mounts=True, expected=[{"app": 1}, {}], confirm=True))
    sections = r.json()["sections"]
    assert [s["created"] for s in sections] == [False, True], r.text
    plan = client.post("/api/undo", json={"writes": undo_writes(sections)})
    assert plan.status_code == 200, plan.text
    out = client.post("/api/undo/apply", json={"plan": plan.json(), "conn_ids": [m.cb], "confirm": True}).json()
    assert out["outcome"] == "applied", out
    assert m.b.raw("GET", f"{m.two}/data/app")["data"]["data"] == {"pw": "before"}
    assert m.b.raw("GET", f"{m.one}/metadata/old")["data"]["versions"]["1"]["deletion_time"]
    assert f"{m.one}/" in m.b.raw("GET", "sys/mounts")["data"]


@pytest.mark.skipif(not has_namespaces_b(), reason="Vault B has no namespaces (run make test-openbao)")
def test_undo_in_a_child_namespace_stays_there(client, vaults, audit_lines):
    """Signed in at the root, an import into team-a is undone in team-a, never in the root's mount of that name."""
    path, cb = f"undo-ns-{secrets.token_hex(3)}", connect(client, 1, "root-b")
    h = {"X-Vault-Token": "root-b"}
    ns, root = f"{vaults[1]}/v1/team-a/app-config", f"{vaults[1]}/v1/app-config"
    for base in (ns, root):
        for v in ("v1", "v2"):
            httpx.post(f"{base}/data/{path}", headers=h, json={"data": {"k": v}}).raise_for_status()
    try:
        w = {"conn_id": cb, "namespace": "team-a", "mount": "app-config", "path": path, "action": "write",
             "old_version": 1, "new_version": 2}
        plan = client.post("/api/undo", json={"writes": [w]}).json()
        assert plan["entries"][0]["vault"]["namespace"] == "team-a"
        out = client.post("/api/undo/apply", json={"plan": plan, "conn_ids": [cb], "confirm": True}).json()
        assert out["outcome"] == "applied", out
        assert httpx.get(f"{ns}/data/{path}", headers=h).json()["data"]["data"] == {"k": "v1"}
        assert httpx.get(f"{root}/data/{path}", headers=h).json()["data"]["data"] == {"k": "v2"}
        entry = json.loads(next(x for x in audit_lines if '"undo.apply"' in x))
        assert entry["target"]["namespace"] == "team-a"
        r = client.post("/api/undo", json={"writes": [w | {"namespace": "../x"}]})
        assert r.status_code == 422
    finally:
        for base in (ns, root):
            httpx.delete(f"{base}/metadata/{path}", headers=h)


def test_undo_connections_reach_child_namespaces_only():
    """A connection covers its own namespace and those below it: not its parents, siblings, or look-alikes."""
    from lockstep.api.plans import PlanVault
    from lockstep.api.undo import UndoEntry, _connection_for
    from lockstep.session import Connection
    s = Settings(session_key="x" * 32)

    def conn(ns):
        return Connection(id="x", name="V", url="https://v", token="t", auth_method="token", namespace=ns)

    def entry(ns):
        return UndoEntry(vault=PlanVault(vault="https://v", preset=False, namespace=ns, mount="kv"), path="p",
                         action="delete", current_version=1)

    assert _connection_for(entry("team-a/apps"), [conn(None)], s).namespace == "team-a/apps"
    assert _connection_for(entry("team-a/apps"), [conn("team-a")], s).namespace == "team-a/apps"
    for have, want in (("team-a", None), ("team-a", "team-b"), ("team-a", "team-ab"), ("team-a/apps", "team-a")):
        with pytest.raises(HTTPException):
            _connection_for(entry(want), [conn(have)], s)


def test_undo_plans_hold_a_whole_vault_import():
    from lockstep.api.undo import CreateRequest
    w = {"conn_id": "c", "mount": "m", "action": "write", "new_version": 1}
    assert len(CreateRequest(writes=[w | {"path": f"p{i}"} for i in range(5000)]).writes) == 5000


def test_mount_creation_audit_names_the_vault_and_failures(client, opened, audit_lines, vaults):
    m = opened
    client.post("/api/vault-import/apply", json=body(m, create_mounts=True, expected=[{}, {}], confirm=True))
    ok = [json.loads(x) for x in audit_lines if '"mount.create"' in x]
    assert {(e["outcome"], e["vault"], e["url"]) for e in ok} == {("created", "Vault B", vaults[1])}
    m.b.remove()
    audit_lines.clear()
    # alice-like token: may list mounts and write KV, but not create a mount
    name = f"vx-nomount-{m.tag}"
    m.b.raw("POST", f"sys/policies/acl/{name}", {"policy": 'path "sys/mounts" { capabilities = ["read"] }'})
    token = m.b.raw("POST", "auth/token/create", {"policies": [name]})["auth"]["client_token"]
    try:
        cid = connect(client, 1, token)
        r = client.post("/api/vault-import/apply", json=body(m, conn_id=cid, create_mounts=True, expected=[{}, {}], confirm=True))
        assert all(s["error"] and not s["created"] for s in r.json()["sections"])
        bad = [json.loads(x) for x in audit_lines if '"mount.create"' in x]
        assert [(e["outcome"], e["vault"]) for e in bad] == [("denied", "Vault B")] * 2
        assert bad[0]["mount"] == m.two and bad[0]["actor"]["identity"] and bad[0]["message"]
    finally:
        m.b.raw("DELETE", f"sys/policies/acl/{name}")

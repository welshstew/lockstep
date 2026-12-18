"""Vault exports: many KV mounts (optionally across child namespaces) in one file, as mount
sections; and importing them. See docs/proposals/vault-export.md."""

import contextlib
import json
import secrets
from pathlib import Path

import pytest
from conftest import has_namespaces_b
from lockstep import exports as ex
from lockstep import vaultexport as vx
from pydantic import ValidationError
from pyrage import x25519

SCHEMAS = Path(__file__).resolve().parents[2] / "schemas"


def section(namespace: str, mount: str, secrets: list, kv_version: str = "2") -> vx.MountSection:
    doc = ex.ExportDoc(created_at="2026-12-10T12:00:00Z",
                       source=ex.ExportSource(vault="Vault A", mount=mount, namespace=namespace or None),
                       secrets=[ex.ExportSecret(path=p, version=1, data=d, custom_metadata=m) for p, d, m in secrets])
    return vx.MountSection(namespace=namespace, mount=mount, kv_version=kv_version, description="",
                           settings=vx.KvSettings(max_versions=7, cas_required=None, delete_version_after=None),
                           export=doc)


def vdoc(*sections: vx.MountSection) -> vx.VaultExportDoc:
    return vx.VaultExportDoc(created_at="2026-12-10T12:00:00Z", vault="Vault A", url="http://vault-a:8200",
                             identity="root", sections=list(sections))


def sample() -> vx.VaultExportDoc:
    return vdoc(section("", "payments-prod", [("db", {"pw": "s3"}, {"owner": "pay"})]),
                section("team-a", "app", [("x", {"k": "v"}, None)]))


# --------------------------------------------------------------------------- unit: the format


def test_round_trip_every_scheme_and_header_hides_names():
    d = sample()
    alice = x25519.Identity.generate()
    seals = [lambda p: ex.seal_key(p, envelope=vx.EncryptedVaultExport),
             lambda p: (ex.seal_passphrase(p, "a long passphrase", envelope=vx.EncryptedVaultExport),
                        "a long passphrase"),
             lambda p: (ex.seal_age(p, [str(alice.to_public())], envelope=vx.EncryptedVaultExport), str(alice))]
    for seal in seals:
        env, key = seal(vx.pack(d))
        text = json.dumps(env.dump())
        assert "payments-prod" not in text and "team-a" not in text
        assert env.format == vx.ENCRYPTED_FORMAT and env.source == vx.VaultHeader(
            vault="Vault A", mounts=2, namespaces=2, secrets=2)
        assert vx.load_any(json.loads(text), key) == d


def test_edited_header_is_refused():
    d = sample()
    alice = x25519.Identity.generate()
    cases = [ex.seal_key(vx.pack(d), envelope=vx.EncryptedVaultExport),
             (ex.seal_passphrase(vx.pack(d), "a long passphrase", envelope=vx.EncryptedVaultExport), "a long passphrase"),
             (ex.seal_age(vx.pack(d), [str(alice.to_public())], envelope=vx.EncryptedVaultExport), str(alice))]
    for env, key in cases:
        f = env.dump()
        f["source"]["secrets"] = 3
        with pytest.raises(ex.ExportError, match="changed"):
            vx.load_any(f, key)


def test_a_vault_export_needs_its_key():
    env, _ = ex.seal_key(vx.pack(sample()), envelope=vx.EncryptedVaultExport)
    with pytest.raises(ex.ExportError, match="encrypted"):
        vx.load_any(env.dump())
    with pytest.raises(ex.ExportError, match="Unsupported"):
        vx.load_any({**sample().model_dump(mode="json", by_alias=True), "version": 9})


def test_duplicate_sections_are_invalid():
    with pytest.raises(ValidationError, match="twice"):
        vdoc(section("", "a", []), section("", "a", []))
    vdoc(section("", "a", []), section("team-a", "a", []))  # another namespace is another mount


def test_mount_export_unchanged_and_carries_custom_metadata_only_when_set():
    d = ex.ExportDoc(created_at="2026-12-10T12:00:00Z", source=ex.ExportSource(vault="A", mount="m"),
                     secrets=[ex.ExportSecret(path="p", data={"k": "v"})])
    assert "custom_metadata" not in json.dumps(d.dump())
    assert vx.load_any(d.dump()) == d
    env, key = ex.encrypt(d)
    assert vx.load_any(env.dump(), key) == d
    labelled = d.model_copy(update={"secrets": [ex.ExportSecret(path="p", data={"k": "v"}, custom_metadata={"o": "x"})]})
    assert labelled.dump()["secrets"][0]["custom_metadata"] == {"o": "x"}


def test_prepare_keeps_custom_metadata_through_transforms():
    d = section("", "m", [("dev/a", {"k": "v"}, {"owner": "pay"})]).export
    rules = ex.ImportRules(transforms=[ex.Transform(op="replace", target="paths", find="dev/", with_="test/")])
    prep = ex.prepare(d, rules)
    assert [(s.path, s.custom_metadata) for s in prep.doc.secrets] == [("test/a", {"owner": "pay"})]


def test_published_schemas_match_the_code():
    assert json.loads((SCHEMAS / "lockstep-vault-export-v1.json").read_text()) == vx.schema()
    assert json.loads((SCHEMAS / "lockstep-export-v1.json").read_text()) == ex.schema()


def test_schema_command(capsys):
    from lockstep.cli import main
    assert main(["schema", "vault-export"]) == 0
    assert json.loads(capsys.readouterr().out)["$id"] == vx.SCHEMA_URL


def test_open_endpoints_refuse_a_vault_export_clearly(client):
    plain = sample().model_dump(mode="json", by_alias=True)
    env, _ = ex.seal_key(vx.pack(sample()), envelope=vx.EncryptedVaultExport)
    for f in (plain, env.dump()):
        r = client.post("/api/exports/open", json={"file": f})
        assert r.status_code == 400 and "Export & import tab" in r.json()["detail"]["message"]
    r = client.post("/api/exports/from-kv-get", json={"files": [{"name": "v.json", "content": plain}]})
    assert r.status_code == 400 and "Export & import tab" in r.json()["detail"]["message"]


# --------------------------------------------------------------------------- against the Vaults


class Raw:
    """Root access to one dev Vault for setting up tests."""

    def __init__(self, addr: str, token: str):
        import httpx
        self.addr, self.token = addr, token
        self.h = httpx.Client(base_url=f"{addr}/v1/", headers={"X-Vault-Token": token}, timeout=10)

    def __call__(self, method: str, path: str, body: dict | None = None) -> dict:
        r = self.h.request(method, path, json=body)
        r.raise_for_status()
        return r.json() if r.content else {}

    def token_for(self, policy: str) -> str:
        name = f"vx-{secrets.token_hex(3)}"
        self("PUT", f"sys/policies/acl/{name}", {"policy": policy})
        return self("POST", "auth/token/create", {"policies": [name], "ttl": "10m", "no_default_policy": True}
                    )["auth"]["client_token"]


class Mounts:
    """vx-<tag>-two (KV v2, with settings and a description) and vx-<tag>-one (KV v1) on one Vault."""

    def __init__(self, raw: Raw, tag: str):
        self.raw, self.tag = raw, tag
        self.two, self.one = f"vx-{tag}-two", f"vx-{tag}-one"

    def create(self) -> "Mounts":
        self.raw("POST", f"sys/mounts/{self.two}", {"type": "kv", "description": "Two", "options": {"version": "2"}})
        self.raw("POST", f"{self.two}/config", {"max_versions": 7, "cas_required": True, "delete_version_after": "720h"})
        self.raw("POST", f"sys/mounts/{self.one}", {"type": "kv", "options": {"version": "1"}})
        return self

    def put(self, path: str, data: dict, custom_metadata: dict | None = None) -> None:
        self.raw("POST", f"{self.two}/data/{path}", {"data": data, "options": {"cas": 0}})
        if custom_metadata:
            self.raw("POST", f"{self.two}/metadata/{path}", {"custom_metadata": custom_metadata})

    def remove(self) -> None:
        for m in (self.two, self.one):
            self.raw.h.delete(f"sys/mounts/{m}")


@pytest.fixture
def vx_mounts(vaults):
    m = Mounts(Raw(vaults[0], "root-a"), secrets.token_hex(3)).create()
    yield m
    m.remove()


@contextlib.asynccontextmanager
async def vault(addr: str, token: str, namespace: str | None = None):
    from lockstep.config import Settings
    from lockstep.vault import VaultClient
    async with VaultClient(addr, Settings(session_key=secrets.token_hex(32)), token=token, namespace=namespace) as v:
        yield v


async def test_kv_read_returns_custom_metadata(vx_mounts):
    vx_mounts.put("app", {"k": "v"}, {"owner": "pay"})
    vx_mounts.put("plain", {"k": "v"})
    async with vault(vx_mounts.raw.addr, "root-a") as v:
        assert (await v.kv_read(vx_mounts.two, "app")).custom_metadata == {"owner": "pay"}
        assert (await v.kv_read(vx_mounts.two, "plain")).custom_metadata is None


async def test_kv_settings(vx_mounts):
    async with vault(vx_mounts.raw.addr, "root-a") as v:
        got = await v.kv_settings(vx_mounts.two)
        assert (got.max_versions, got.cas_required) == (7, True)
        assert got.delete_version_after in ("720h", "720h0m0s")
        assert await v.kv_settings(vx_mounts.one) is None


async def test_kv_settings_denied_is_none(vx_mounts):
    token = vx_mounts.raw.token_for(f'path "{vx_mounts.two}/data/*" {{ capabilities = ["read"] }}\n'
                                    f'path "{vx_mounts.two}/metadata/*" {{ capabilities = ["read", "list"] }}')
    async with vault(vx_mounts.raw.addr, token) as v:
        assert await v.kv_settings(vx_mounts.two) is None


async def test_stream_labels_only_when_asked(vx_mounts):
    vx_mounts.put("app", {"k": "v"}, {"owner": "pay"})
    src = ex.ExportSource(vault="A", mount=vx_mounts.two)
    async with vault(vx_mounts.raw.addr, "root-a") as v:
        plain = await ex.build(v, mount=vx_mounts.two, prefix="", rules=None, source=src)
        assert plain.secrets[0].custom_metadata is None
        buf = bytearray()

        async def write(b: bytes) -> None:
            buf.extend(b)

        await ex.stream(v, mount=vx_mounts.two, prefix="", rules=None, source=src, write=write)
        assert b"custom_metadata" not in buf
        buf.clear()
        await ex.stream(v, mount=vx_mounts.two, prefix="", rules=None, source=src, write=write, custom_metadata=True)
        assert ex.ExportDoc.model_validate_json(bytes(buf)).secrets[0].custom_metadata == {"owner": "pay"}


async def test_child_namespaces_on_a_vault_without_them(vaults):
    async with vault(vaults[0], "root-a") as v:  # Vault A is Vault Community
        assert await v.child_namespaces() == []


# --------------------------------------------------------------------------- building a Vault export


def test_select_mounts():
    assert vx.select_mounts(["a", "app-1", "app-2", "kv"], ["app-*"], ["app-2"]) == ["app-1"]
    assert vx.select_mounts(["b", "a"], [], []) == ["a", "b"]
    assert vx.select_mounts(["a", "b"], [], ["a"]) == ["b"]


def ns_factory(addr: str, token: str, login: str | None = None):
    return lambda rel: vault(addr, token, namespace=vx.join_ns(login, rel))


async def build(addr: str, token: str, include: list[str], namespaces: bool = False, **kw) -> vx.VaultExportDoc:
    return await vx.build_vault(ns_factory(addr, token), include=include, exclude=[], namespaces=namespaces,
                                rules=None, max_secrets=5000, tool="test", vault="Vault A", url=addr,
                                namespace=None, identity="root", **kw)


async def test_build_vault_two_mounts(vx_mounts):
    m = vx_mounts
    m.put("app", {"k": "v"}, {"owner": "pay"})
    m.raw("POST", f"{m.one}/old", {"x": "1"})
    d = await build(m.raw.addr, "root-a", [f"vx-{m.tag}-*"])
    s = {x.mount: x for x in d.sections}
    assert sorted(s) == [m.one, m.two]
    assert s[m.two].kv_version == "2" and s[m.two].settings.max_versions == 7 and s[m.two].description == "Two"
    assert s[m.two].export.secrets[0].custom_metadata == {"owner": "pay"}
    assert s[m.one].kv_version == "1" and s[m.one].settings is None
    assert s[m.one].export.secrets[0].data == {"x": "1"}
    assert d.denied == vx.VaultDenied() and vx.header_of(d).secrets == 2


async def test_plain_stream_is_valid_json_and_matches_build(vx_mounts):
    m = vx_mounts
    m.put("app", {"k": "v"})
    buf = bytearray()

    async def write(b: bytes) -> None:
        buf.extend(b)

    built = await vx.stream_vault(ns_factory(m.raw.addr, "root-a"), include=[f"vx-{m.tag}-*"], exclude=[m.one],
                                  namespaces=False, rules=None, write=write, max_secrets=5000, tool="t",
                                  vault="Vault A", url=m.raw.addr, namespace=None, identity="root")
    d = vx.VaultExportDoc.model_validate_json(bytes(buf))
    assert [x.mount for x in d.sections] == [m.two] and built.header == vx.header_of(d)
    assert [(i.mount, i.kv_version, i.built.secrets) for i in built.sections] == [(m.two, "2", 1)]


async def test_without_sys_mounts_still_exports(vx_mounts):
    m = vx_mounts
    m.put("app", {"k": "v"})
    token = m.raw.token_for(f'path "sys/internal/ui/mounts" {{ capabilities = ["read"] }}\n'
                            f'path "sys/internal/ui/mounts/*" {{ capabilities = ["read"] }}\n'
                            f'path "{m.two}/data/*" {{ capabilities = ["read"] }}\n'
                            f'path "{m.two}/metadata/*" {{ capabilities = ["read", "list"] }}')
    d = await build(m.raw.addr, token, [f"vx-{m.tag}-*"])
    assert [x.mount for x in d.sections] == [m.two] and d.sections[0].settings is None
    assert d.sections[0].export.secrets[0].data == {"k": "v"}


async def test_denied_mount_is_recorded(vx_mounts):
    m = vx_mounts
    m.put("app", {"k": "v"})
    token = m.raw.token_for(f'path "sys/mounts" {{ capabilities = ["read"] }}\n'
                            f'path "{m.two}/*" {{ capabilities = ["read", "list"] }}')
    d = await build(m.raw.addr, token, [f"vx-{m.tag}-*"])
    assert [x.mount for x in d.sections] == [m.two] and d.denied.mounts == [m.one]


@pytest.mark.skipif(not has_namespaces_b(), reason="Vault B has no namespaces (run make test-openbao)")
async def test_namespaces_walked_recursively(vaults):
    d = await build(vaults[1], "root-b", ["app-config"], namespaces=True)
    spaces = ["team-a", "team-a/apps", "team-c", "exampleproduct", "exampleorg", "exampleorg/examplegroup",
              "exampleorg/examplegroup/exampleproduct"]  # three deep, in the seed
    assert {(x.namespace, x.mount) for x in d.sections} == {("", "app-config"), *((ns, "app-config") for ns in spaces)}
    assert {x.export.source.namespace for x in d.sections} == {None, *spaces}


# --------------------------------------------------------------------------- lockstep export


@pytest.fixture
def vx_cli(vx_mounts, monkeypatch, tmp_path):
    for var in ("VAULT_ADDR", "VAULT_TOKEN", "LOCKSTEP_EXPORT_KEY", "LOCKSTEP_VAULT_TOKEN", "LOCKSTEP_VAULT_ADDR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VAULT_TOKEN", "root-a")
    vx_mounts.put("app", {"k": "v"}, {"owner": "pay"})
    vx_mounts.raw("POST", f"{vx_mounts.one}/old", {"x": "1"})
    return vx_mounts


def export_args(m, *extra) -> list[str]:
    return ["export", "--vault-addr", m.raw.addr, *extra]


def test_cli_vault_export_encrypted(vx_cli, capsys):
    from lockstep.cli import main
    m = vx_cli
    assert main(export_args(m, "--mount", f"vx-{m.tag}-*", "-o", "v.json", "--key-file", "v.key")) == 0
    assert "Exported 2 secrets (2 keys) from 2 mounts of" in capsys.readouterr().out
    raw = json.loads(Path("v.json").read_text())
    assert raw["format"] == vx.ENCRYPTED_FORMAT and raw["source"]["mounts"] == 2
    assert oct(Path("v.json").stat().st_mode & 0o777) == "0o600"
    d = vx.load_any(raw, Path("v.key").read_text().strip())
    assert sorted(s.mount for s in d.sections) == [m.one, m.two]


def test_lone_literal_mount_is_still_a_mount_export(vx_cli, capsys):
    from lockstep.cli import main
    assert main(export_args(vx_cli, "--mount", vx_cli.two, "-o", "m.json", "--key-file", "m.key")) == 0
    assert json.loads(Path("m.json").read_text())["format"] == ex.ENCRYPTED_FORMAT
    assert "Exported 1 secret (1 keys) from" in capsys.readouterr().out


def test_literal_mount_with_exclude_or_namespaces_is_a_vault_export(vx_cli):
    from lockstep.cli import main
    m = vx_cli
    assert main(export_args(m, "--mount", m.two, "--exclude-mount", "nothing", "--no-encrypt", "-o", "a.json")) == 0
    assert json.loads(Path("a.json").read_text())["format"] == vx.FORMAT
    assert main(export_args(m, "--mount", m.two, "--namespaces", "--no-encrypt", "-o", "b.json")) == 0
    assert [s["mount"] for s in json.loads(Path("b.json").read_text())["sections"]] == [m.two]


def test_prefix_with_vault_export_is_refused(vx_cli, capsys):
    from lockstep.cli import main
    assert main(export_args(vx_cli, "--all-mounts", "--prefix", "x", "-o", "v.json")) == 2
    assert "--prefix applies to one mount" in capsys.readouterr().err


def test_mount_or_all_mounts_required(vx_cli, capsys):
    from lockstep.cli import main
    assert main(export_args(vx_cli, "-o", "v.json")) == 2
    assert "--mount or --all-mounts" in capsys.readouterr().err
    assert main(export_args(vx_cli, "--all-mounts", "--mount", "x", "-o", "v.json")) == 2


def test_cut_off_mount_exits_1(vx_cli, capsys):
    from lockstep.cli import main
    m = vx_cli
    m.put("more", {"k": "v"})
    rc = main(export_args(m, "--mount", f"vx-{m.tag}-*", "--max-secrets", "1", "--no-encrypt", "-o", "v.json"))
    assert rc == 1 and f"{m.two}: cut off at 1 secret" in capsys.readouterr().out


def test_no_encrypt_warning_names_counts(vx_cli, capsys):
    from lockstep.cli import main
    m = vx_cli
    assert main(export_args(m, "--mount", f"vx-{m.tag}-*", "--no-encrypt", "-o", "v.json")) == 0
    assert "Warning: this file holds 2 secrets from 2 mounts in plain text." in capsys.readouterr().out
    assert json.loads(Path("v.json").read_text())["sections"][1]["export"]["secrets"][0]["custom_metadata"] == {
        "owner": "pay"}


# --------------------------------------------------------------------------- lockstep import


@pytest.fixture
def vx_both(vx_cli, vaults, monkeypatch):
    """vx_cli's mounts on Vault A, exported to v.json (key in v.key); Vault B's vx-<tag>-* mounts
    removed afterwards."""
    from lockstep.cli import main
    m = vx_cli
    assert main(export_args(m, "--mount", f"vx-{m.tag}-*", "-o", "v.json", "--key-file", "v.key")) == 0
    m.b = Mounts(Raw(vaults[1], "root-b"), m.tag)
    m.b.extra = []
    monkeypatch.setenv("VAULT_TOKEN", "root-b")
    yield m
    m.b.remove()
    for x in m.b.extra:
        m.b.raw.h.delete(f"sys/mounts/{x}")


def import_args(m, *extra) -> list[str]:
    return ["import", "v.json", "--vault-addr", m.b.raw.addr, "--key-file", "v.key", *extra]


def b_mount(m, path: str, version: str = "2", **secrets_) -> None:
    m.b.raw("POST", f"sys/mounts/{path}", {"type": "kv", "options": {"version": version}})
    if path not in (m.two, m.one):
        m.b.extra.append(path)
    for p, d in secrets_.items():
        m.b.raw("POST", f"{path}/data/{p}" if version == "2" else f"{path}/{p}", {"data": d} if version == "2" else d)


def test_round_trip_into_an_empty_vault(vx_both, capsys, monkeypatch):
    from lockstep.cli import main
    m = vx_both
    assert main(import_args(m, "--create-mounts", "--dry-run")) == 0
    out = capsys.readouterr().out
    assert f"{m.two}: new mount (KV v2)" in out and f"{m.one}: new mount (KV v2)" in out
    assert "2 to write, 0 already the same, 2 mounts to create." in out and "Dry run: nothing written." in out
    assert f"{m.two}/" not in m.b.raw("GET", "sys/mounts")["data"]
    assert main(import_args(m, "--create-mounts", "--yes")) == 0
    mounts = m.b.raw("GET", "sys/mounts")["data"]
    assert mounts[f"{m.two}/"]["description"] == "Two" and mounts[f"{m.one}/"]["options"]["version"] == "2"
    conf = m.b.raw("GET", f"{m.two}/config")["data"]
    assert (conf["max_versions"], conf["cas_required"]) == (7, True)
    assert m.b.raw("GET", f"{m.one}/data/old")["data"]["data"] == {"x": "1"}
    monkeypatch.setenv("LOCKSTEP_LEFT_TOKEN", "root-a")
    monkeypatch.setenv("LOCKSTEP_RIGHT_TOKEN", "root-b")
    assert main(["compare", "--left-addr", m.raw.addr, "--right-addr", m.b.raw.addr, "--mount", m.two,
                 "--custom-metadata"]) == 0


def test_missing_mount_without_create_is_skipped_and_exits_1(vx_both, capsys):
    from lockstep.cli import main
    assert main(import_args(vx_both, "--yes")) == 1
    assert f"{vx_both.two}: skipped, {vx_both.two} doesn't exist (add --create-mounts to create it)" in \
        capsys.readouterr().out


def test_v1_target_is_skipped(vx_both, capsys):
    from lockstep.cli import main
    m = vx_both
    b_mount(m, m.two, version="1")
    assert main(import_args(m, "--create-mounts", "--yes")) == 1
    out = capsys.readouterr().out
    assert f"{m.two}: skipped, {m.two} is a KV v1 mount: Lockstep writes only KV v2" in out
    assert m.b.raw("GET", f"{m.one}/data/old")["data"]["data"] == {"x": "1"}  # the other section still imports


def test_map_and_only_mount(vx_both, capsys):
    from lockstep.cli import main
    m = vx_both
    renamed = f"vx-{m.tag}-renamed"
    m.b.extra.append(renamed)
    assert main(import_args(m, "--only-mount", m.two, "--map-mount", f"{m.two}={renamed}", "--create-mounts",
                            "--yes")) == 0
    assert f"{m.two} → {renamed}: new mount (KV v2)" in capsys.readouterr().out
    assert m.b.raw("GET", f"{renamed}/data/app")["data"]["data"] == {"k": "v"}
    assert f"{m.one}/" not in m.b.raw("GET", "sys/mounts")["data"]


def test_two_sections_onto_one_target_are_refused(vx_both, capsys):
    from lockstep.cli import main
    m = vx_both
    assert main(import_args(m, "--map-mount", f"{m.one}=x", "--map-mount", f"{m.two}=x", "--dry-run")) == 2
    err = capsys.readouterr().err
    assert m.one in err and m.two in err and "same mount" in err


def test_delete_missing_per_mount_only(vx_both, capsys):
    from lockstep.cli import main
    m = vx_both
    other = f"vx-{m.tag}-other"
    b_mount(m, m.two, stale={"s": "1"})
    b_mount(m, other, keep={"k": "1"})
    assert main(import_args(m, "--only-mount", m.two, "--delete-missing", "--yes")) == 0
    import httpx
    with pytest.raises(httpx.HTTPStatusError, match="404"):
        m.b.raw("GET", f"{m.two}/data/stale")  # soft-deleted
    assert m.b.raw("GET", f"{other}/data/keep")["data"]["data"] == {"k": "1"}
    assert m.b.raw("GET", f"{m.two}/data/app")["data"]["data"] == {"k": "v"}


def test_delete_missing_too_big_skips_that_section(vx_both, capsys):
    from lockstep.cli import main
    m = vx_both
    b_mount(m, m.two, a={"x": "1"}, b={"x": "2"})
    assert main(import_args(m, "--delete-missing", "--max-secrets", "1", "--create-mounts", "--yes")) == 1
    out = capsys.readouterr().out
    assert f"{m.two}: skipped," in out and "can't list them all" in out
    assert m.b.raw("GET", f"{m.one}/data/old")["data"]["data"] == {"x": "1"}


def test_mount_flags_for_each_kind(vx_both, capsys, monkeypatch):
    from lockstep.cli import main
    m = vx_both
    assert main(import_args(m, "--mount", "x", "--dry-run")) == 2
    assert "names its own mounts" in capsys.readouterr().err
    monkeypatch.setenv("VAULT_TOKEN", "root-a")
    assert main(export_args(m, "--mount", m.two, "-o", "m.json", "--key-file", "m.key")) == 0
    monkeypatch.setenv("VAULT_TOKEN", "root-b")
    assert main(["import", "m.json", "--vault-addr", m.b.raw.addr, "--key-file", "m.key", "--dry-run"]) == 2
    assert "--mount is needed" in capsys.readouterr().err


def test_existing_mount_export_imports_as_before(vx_both, capsys, monkeypatch):
    from lockstep.cli import main
    m = vx_both
    b_mount(m, m.two)
    monkeypatch.setenv("VAULT_TOKEN", "root-a")
    assert main(export_args(m, "--mount", m.two, "-o", "m.json", "--key-file", "m.key")) == 0
    monkeypatch.setenv("VAULT_TOKEN", "root-b")
    assert main(["import", "m.json", "--vault-addr", m.b.raw.addr, "--key-file", "m.key", "--mount", m.two,
                 "--yes"]) == 0
    assert "Wrote 1 secret." in capsys.readouterr().out


@pytest.mark.skipif(not has_namespaces_b(), reason="Vault B has no namespaces (run make test-openbao)")
def test_missing_namespace_is_skipped(vaults, capsys, monkeypatch, tmp_path):
    from lockstep.cli import main
    for var in ("VAULT_ADDR", "LOCKSTEP_VAULT_TOKEN", "LOCKSTEP_VAULT_ADDR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VAULT_TOKEN", "root-b")
    Path("v.json").write_text(json.dumps(vdoc(section("nope", "app-config", [("x", {"k": "v"}, None)])).dump()))
    assert main(["import", "v.json", "--vault-addr", vaults[1], "--dry-run"]) == 1
    assert "nope/app-config: skipped, namespace nope doesn't exist on the target (Lockstep never creates " \
           "namespaces)" in capsys.readouterr().out


def test_delete_missing_shows_folders_it_cannot_list(vx_both, capsys, monkeypatch):
    from lockstep.cli import main
    m = vx_both
    b_mount(m, m.two, **{"hidden/x": {"s": "1"}})
    token = m.b.raw.token_for(f'path "sys/mounts" {{ capabilities = ["read"] }}\n'
                              'path "auth/token/lookup-self" { capabilities = ["read"] }\n'
                              f'path "{m.two}/data/*" {{ capabilities = ["read", "create", "update"] }}\n'
                              f'path "{m.two}/metadata/" {{ capabilities = ["list"] }}\n'
                              f'path "{m.two}/metadata/app" {{ capabilities = ["read", "update"] }}')
    monkeypatch.setenv("VAULT_TOKEN", token)
    main(import_args(m, "--only-mount", m.two, "--delete-missing", "--dry-run"))
    assert f"warning   Couldn't list {m.two}/hidden/: nothing in it is deleted." in capsys.readouterr().out


# --------------------------------------------------------------------------- final review fixes


def test_unlistable_target_is_skipped_not_a_traceback(vx_both, capsys, monkeypatch):
    """Important 1: neither sys/mounts nor sys/internal/ui/mounts readable."""
    from lockstep.cli import main
    m = vx_both
    token = m.b.raw.token_for('path "auth/token/lookup-self" { capabilities = ["read"] }')
    monkeypatch.setenv("VAULT_TOKEN", token)
    assert main(import_args(m, "--dry-run")) == 1
    assert f"{m.two}: skipped, {m.two} isn't visible to this token (it can't read sys/mounts)" in \
        capsys.readouterr().out


async def test_resolve_skips_when_no_listing_is_allowed():
    """Important 1: in a child namespace even sys/internal/ui/mounts can be denied."""
    from contextlib import asynccontextmanager

    from lockstep.cli import vaultimport as vi
    from lockstep.vault import VaultError

    class Fake:
        async def request(self, method, path, json=None):
            raise VaultError(403, "permission denied", path)

    @asynccontextmanager
    async def client(ns):
        yield Fake()

    t = await vi.resolve(client, "", "kv", True)
    assert (t.state, t.reason) == ("skipped", "can't list the mounts: 403 sys/internal/ui/mounts: permission denied")


@pytest.mark.parametrize("flag", ["--map-mount", "--map-namespace"])
def test_a_map_that_matches_nothing_is_refused(vx_both, capsys, flag):
    """Important 2: a typo in a map must not silently import into the source-named mount."""
    from lockstep.cli import main
    assert main(import_args(vx_both, flag, "nope=x", "--yes")) == 2
    assert f"{flag} nope=x matches nothing in the file" in capsys.readouterr().err


def test_a_namespace_map_that_merges_two_sections_is_refused(tmp_path, monkeypatch, capsys):
    """Important 6 / Review Focus 1, through --map-namespace."""
    from lockstep.cli import main
    monkeypatch.chdir(tmp_path)
    Path("v.json").write_text(json.dumps(vdoc(section("team-a", "kv", [("x", {"k": "v"}, None)]),
                                              section("team-c", "kv", [("y", {"k": "v"}, None)])).dump()))
    assert main(["import", "v.json", "--vault-addr", "http://localhost:1", "--map-namespace", "team-c=team-a",
                 "--dry-run"]) == 2
    err = capsys.readouterr().err
    assert "team-a/kv and team-c/kv would both go to the same mount, team-a/kv" in err


def test_the_prompt_names_deletions(vx_both, capsys, monkeypatch):
    """Important 3."""
    from lockstep.cli import main
    m = vx_both
    b_mount(m, m.two, stale={"s": "1"})
    asked = []
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda q: asked.append(q) or "n")
    assert main(import_args(m, "--only-mount", m.two, "--delete-missing")) == 1
    assert asked and "Write 1 secret and delete 1" in asked[0]


def test_labels_are_restored_when_the_values_already_match(vx_both, capsys):
    """Important 4: a secret whose data is unchanged still gets its labels."""
    from lockstep.cli import main
    m = vx_both
    b_mount(m, m.two, app={"k": "v"})
    assert main(import_args(m, "--only-mount", m.two, "--dry-run")) == 0
    assert "1 label to restore" in capsys.readouterr().out
    assert main(import_args(m, "--only-mount", m.two, "--yes")) == 0
    assert m.b.raw("GET", f"{m.two}/metadata/app")["data"]["custom_metadata"] == {"owner": "pay"}
    capsys.readouterr()
    assert main(import_args(m, "--only-mount", m.two, "--dry-run")) == 0
    assert "label to restore" not in capsys.readouterr().out


async def test_a_new_mount_waits_while_kv_v2_upgrades():
    """Important 5: right after sys/mounts, KV v2 can answer 400 "Upgrading from non-versioned
    to versioned data" for a moment (real storage); create_mount waits and then sets the settings."""
    from lockstep.cli import vaultimport as vi
    from lockstep.vault import VaultError

    calls = []

    class Fake:
        async def request(self, method, path, json=None):
            calls.append((method, path))
            if path == "m/config" and sum(c[1] == "m/config" for c in calls) <= 2:
                raise VaultError(400, "Upgrading from non-versioned to versioned data. This backend will be "
                                      "unavailable for a brief period and will resume service shortly.", path)
            return {}

    sec = section("", "m", [("x", {"k": "v"}, None)])
    await vi.create_mount(Fake(), "m", sec, {}, pause=0)
    assert calls[0] == ("POST", "sys/mounts/m") and ("POST", "m/config") in calls


@pytest.mark.skipif(not has_namespaces_b(), reason="Vault B has no namespaces (run make test-openbao)")
def test_namespace_round_trip_into_existing_namespaces(vaults, capsys, monkeypatch, tmp_path):
    """Important 6: sections land in the namespace of the same name, not the login namespace."""
    import httpx
    from lockstep.cli import main
    for var in ("VAULT_ADDR", "LOCKSTEP_VAULT_TOKEN", "LOCKSTEP_VAULT_ADDR", "LOCKSTEP_EXPORT_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VAULT_TOKEN", "root-b")
    new = f"vxns-{secrets.token_hex(3)}"
    spaces = ("", "team-a", "team-a/apps", "team-c")

    def raw(ns: str, method: str, path: str):
        r = httpx.request(method, f"{vaults[1]}/v1/{path}", timeout=10,
                          headers={"X-Vault-Token": "root-b", **({"X-Vault-Namespace": ns} if ns else {})})
        r.raise_for_status()
        return r.json() if r.content else {}

    try:
        assert main(["export", "--vault-addr", vaults[1], "--mount", "app-config", "--namespaces", "-o", "v.json",
                     "--key-file", "v.key"]) == 0
        assert main(["import", "v.json", "--vault-addr", vaults[1], "--key-file", "v.key",
                     "--map-mount", f"app-config={new}", "--create-mounts", "--yes"]) == 0
        for ns in spaces:
            want = raw(ns, "LIST", "app-config/metadata/")["data"]["keys"]
            assert raw(ns, "LIST", f"{new}/metadata/")["data"]["keys"] == want, ns
    finally:
        for ns in spaces:
            try:
                raw(ns, "DELETE", f"sys/mounts/{new}")
            except httpx.HTTPError:
                pass


# --------------------------------------------------------------------------- phase 2: shared import core


def test_chosen_refuses_unknown_and_merged_picks():
    from lockstep import vaultimport as vi
    d = vdoc(section("team-a", "kv", [("x", {"k": "v"}, None)]), section("team-c", "kv", [("y", {"k": "v"}, None)]))
    ok = vi.chosen(d, [vi.Pick(namespace="team-a", mount="kv", target_namespace="", target_mount="kv-a")])
    assert [(s.namespace, ns, m) for s, ns, m in ok] == [("team-a", "", "kv-a")]
    with pytest.raises(vi.ImportMapError, match="team-b/kv isn't in the file"):
        vi.chosen(d, [vi.Pick(namespace="team-b", mount="kv", target_namespace="team-b", target_mount="kv")])
    with pytest.raises(vi.ImportMapError, match="team-a/kv and team-c/kv would both go to the same mount, team-a/kv"):
        vi.chosen(d, [vi.Pick(namespace="team-a", mount="kv", target_namespace="team-a", target_mount="kv"),
                      vi.Pick(namespace="team-c", mount="kv", target_namespace="team-a", target_mount="kv")])


def test_cli_maps_refuse_dot_segments(vx_both, capsys):
    from lockstep.cli import main
    m = vx_both
    assert main(import_args(m, "--map-mount", f"{m.two}=dev/../prod", "--dry-run")) == 2
    assert "segment" in capsys.readouterr().err

# Vault Export, Phase 1 (CLI) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `lockstep export` writes a Vault export (many KV mounts, optionally across child namespaces, with labels and KV mount settings) and `lockstep import` reads it, previewing by mount and optionally creating missing KV v2 mounts.

**Architecture:** A new module `lockstep/vaultexport.py` holds the format and the multi-mount builder; each mount section wraps an unchanged `lockstep.secret-export` document produced by the existing `exports.stream`. Encryption reuses the export envelope's code, generalised over the readable header. The CLI side lives in a new `cli/vaultimport.py`; `cli/transfer.py` routes to it, and the per-section import reuses `api/exports.plan_import`, `import_changes` and `api/sync.apply_changes` unchanged.

**Tech Stack:** Python 3.14, Pydantic 2, httpx, pytest against the dev stack's Vault A and B (`podman compose up -d vault-a vault-b seed`); OpenBao or Vault Enterprise as Vault B for namespaces (`make test-openbao`, `make test-enterprise`).

**Spec:** `docs/proposals/vault-export.md`, with `GLOSSARY.md` (mount export, Vault export, mount section, codify) and `docs/adr/0001-vault-export-moves-values-codify-moves-structure.md`.

**Amendment, ruled with the user on 2026-12-10:** Lockstep never writes KV v1 (every write path refuses it: no check-and-set). So `--create-mounts` always creates **KV v2**, a v1 source section imports into a v2 mount, and an existing **v1 target mount is skipped** with a message. Task 6 amends the proposal's "KV versions that differ" and "Missing mounts" bullets to say this.

## Global Constraints

- Terms exactly as in `GLOSSARY.md`: **mount export**, **Vault export**, **mount section**. No "full export", "backup", "dump", "snapshot" in help text or docs.
- A plain single `--mount NAME` export, and importing any existing mount export, behave exactly as today (same output lines, same file).
- Never print a secret value unless `--show-values`; never put mount or namespace names in the readable header.
- Files are written mode 600 (`_write_private`, `_Output`), as today.
- Import never creates namespaces, never changes an existing mount's settings, never disables a mount, never writes a KV v1 mount.
- No internal hostnames, Tailscale names or home-directory paths in committed files: `scripts/publish-github.sh` refuses them (its pattern list is the reference).
- Tests: `cd backend && uv run pytest -q -p no:cacheprovider --ignore=tests/test_oidc.py` (OIDC tests fail locally: Python can't resolve `dex.localhost`). Lint: `uvx ruff check --output-format concise <files>`.
- Tests create their own mounts named `vx-<6 hex>-…` and remove them; they never depend on mounts left by earlier runs (CI's Vaults are freshly seeded: see the kubernetes-mount failure fixed in #188).
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`; work on branch `vault-export-phase1`, PR on Gitea; the user merges.

## Review Focus

1. **Two sections mapped onto one target** (`--map-mount a=x --map-mount b=x`, or a namespace map that merges two) → refused before anything is read or written, naming both. Test in Task 5.
2. **A token without `sys/mounts`** (Lockstep falls back to `sys/internal/ui/mounts`, which lists only usable mounts, and `<mount>/config` may be denied) → the export still works; that section's `settings` is `null` and the summary says the settings couldn't be read; import then creates the mount with Vault's defaults. Test in Task 3.
3. **`--mount` with a literal name plus `--namespaces` or `--exclude-mount`** → a Vault export, not a mount export (only a lone literal `--mount` keeps today's behaviour). Test in Task 4.
4. **A Vault export given to code that only knows mount exports** (`/api/exports/open`, `/api/exports/from-kv-get`, the web UI) → a clear 400 "Vault exports are imported with `lockstep import` for now", never a 500 or a validation dump. Test in Task 1.
5. **`--delete-missing` on a target mount with more secrets than `--max-secrets`** → that section is skipped with today's "can't list them all" message; the other sections still import; exit 1. Test in Task 5.

---

### Task 1: The format, its schema, and encryption over either header

**Files:**
- Create: `backend/src/lockstep/vaultexport.py`
- Modify: `backend/src/lockstep/exports.py` (`ExportSecret`, `prepare`, `_seal`/`seal_*`, `decrypt`, `load`, `schema`)
- Modify: `backend/src/lockstep/cli/__init__.py:163` (schema kinds), `:473-480` (schema dispatch)
- Create: `schemas/lockstep-vault-export-v1.json`; regenerate `schemas/lockstep-export-v1.json`
- Test: `backend/tests/test_vault_export.py` (new)

**Interfaces:**
- Produces, in `exports.py`:
  - `ExportSecret.custom_metadata: dict[str, str] | None = None` (omitted from `dump()` when `None`); `prepare()` carries it through to the rebuilt secrets.
  - `open_plain(env, key_text: str) -> bytes`: decrypts any envelope (key, passphrase, age) to the plain JSON bytes; `decrypt()` becomes `ExportDoc.model_validate_json(open_plain(...))` plus today's age header check.
  - `seal_key(packed, envelope=EncryptedExport)`, `seal_passphrase(packed, passphrase, envelope=EncryptedExport)`, `seal_age(packed, recipients, envelope=EncryptedExport)`: same as today when `envelope` is omitted.
  - `Packed.source: EncryptedSource | VaultHeader`.
- Produces, in `vaultexport.py`:
  - `FORMAT = "lockstep.vault-export"`, `ENCRYPTED_FORMAT = "lockstep.vault-export.encrypted"`, `SCHEMA_URL = "https://getlockstep.cloud/schemas/lockstep-vault-export-v1.json"`.
  - `class KvSettings(BaseModel)`: `max_versions: int | None`, `cas_required: bool | None`, `delete_version_after: str | None`.
  - `class MountSection(BaseModel)`: `namespace: str = ""` (relative to the namespace exported from; `""` is that namespace), `mount: str`, `kv_version: Literal["1", "2"]`, `description: str = ""`, `settings: KvSettings | None` (None: couldn't be read, or KV v1), `export: ExportDoc`.
  - `class VaultDenied(BaseModel)`: `mounts: list[str]`, `namespaces: list[str]` (each `ns/mount` or `ns`).
  - `class VaultExportDoc(BaseModel)`: `$schema`, `format`, `version: Literal[1]`, `created_at`, `tool`, `vault`, `url: str | None`, `namespace: str | None` (the login namespace), `identity`, `sections: list[MountSection]`, `denied: VaultDenied`. Validator: `(namespace, mount)` unique across sections.
  - `class VaultHeader(BaseModel)`: `vault: str`, `mounts: int`, `namespaces: int` (distinct section namespaces), `secrets: int`.
  - `class EncryptedVaultExport(EncryptedExport)`: `format: Literal["lockstep.vault-export.encrypted"]`, `source: VaultHeader`, `$schema` default `SCHEMA_URL`.
  - `header_of(doc: VaultExportDoc) -> VaultHeader`; `decrypt(env: EncryptedVaultExport, key_text: str) -> VaultExportDoc`.
  - `load_any(obj: Any, key: str | None) -> ExportDoc | VaultExportDoc`: dispatches on `format`; same messages as `exports.load` for wrong version, invalid file and missing key.
  - `schema() -> dict`: plain and encrypted forms, as `exports.schema()` does.

- [ ] **Step 1: Write the failing tests** in `backend/tests/test_vault_export.py`:

```python
def vdoc(*sections) -> vx.VaultExportDoc: ...  # helper: sections of (namespace, mount, [(path, data, custom_metadata)])

def test_round_trip_every_scheme_and_header_hides_names():
    d = vdoc(("", "payments-prod", [("db", {"pw": "s3"}, {"owner": "pay"})]), ("team-a", "app", [("x", {"k": "v"}, None)]))
    for seal in (lambda p: vx_seal_key(p), lambda p: vx_seal_pass(p, "a long passphrase"), lambda p: vx_seal_age(p, [AGE_PUB])):
        env, key = ...
        text = json.dumps(env.dump())
        assert "payments-prod" not in text and "team-a" not in text
        assert env.source == vx.VaultHeader(vault=d.vault, mounts=2, namespaces=2, secrets=2)
        assert vx.load_any(json.loads(text), key) == d

def test_edited_header_is_refused():  # key and passphrase: AEAD; age: header must match contents
    ...  # change env.source.secrets, expect ExportError "changed"

def test_duplicate_sections_are_invalid():
    with pytest.raises(ValidationError): vdoc(("", "a", []), ("", "a", []))

def test_mount_export_unchanged_and_carries_custom_metadata_only_when_set():
    d = doc(("p", {"k": "v"}))                         # test_exports.doc helper
    assert "custom_metadata" not in json.dumps(d.dump())
    assert vx.load_any(d.dump()) == d                   # load_any opens mount exports too

def test_prepare_keeps_custom_metadata_through_transforms(): ...  # replace on paths keeps it

def test_published_schemas_match_the_code():
    assert json.loads((SCHEMAS / "lockstep-vault-export-v1.json").read_text()) == vx.schema()
    assert json.loads((SCHEMAS / "lockstep-export-v1.json").read_text()) == ex.schema()

def test_schema_command(capsys):
    assert main(["schema", "vault-export"]) == 0 and json.loads(capsys.readouterr().out)["$id"] == vx.SCHEMA_URL

def test_open_endpoint_refuses_a_vault_export_clearly(client):   # Review Focus 4
    r = client.post("/api/exports/open", json={"file": vdoc().model_dump(mode="json", by_alias=True)})
    assert r.status_code == 400 and "lockstep import" in r.json()["detail"]
```

(Use the real request field names of `/api/exports/open` and `/from-kv-get`; check both refuse.)

- [ ] **Step 2: Run them** — `cd backend && uv run pytest -q tests/test_vault_export.py` — Expected: FAIL (`ModuleNotFoundError: lockstep.vaultexport`).
- [ ] **Step 3: Implement** the interfaces above. `EncryptedVaultExport.header()` inherits today's associated-data rule (everything but nonce, ciphertext, `$schema`), so the header is authenticated for key and passphrase. In `api/exports.py`, the open endpoints check `format.startswith("lockstep.vault-export")` before validating and raise `HTTPException(400, "This is a Vault export: Vault exports are imported with `lockstep import` for now.")`. Regenerate both schema files with `uv run lockstep schema export > ../schemas/lockstep-export-v1.json` and `… vault-export > ../schemas/lockstep-vault-export-v1.json`; run `python3 scripts/build_site.py` so `deploy/demo/site/schemas/` matches.
- [ ] **Step 4: Run** `uv run pytest -q tests/test_vault_export.py tests/test_exports.py tests/test_export_encryption.py tests/test_export_stream.py tests/test_kvdump.py` — Expected: PASS.
- [ ] **Step 5: Commit** — `git add backend/src/lockstep/vaultexport.py backend/src/lockstep/exports.py backend/src/lockstep/api/exports.py backend/src/lockstep/cli/__init__.py backend/tests/test_vault_export.py schemas/lockstep-vault-export-v1.json schemas/lockstep-export-v1.json deploy/demo/site/schemas/` — message `Vault export: the format, its schema, encryption over either header`.

---

### Task 2: Reading labels and KV settings from Vault

**Files:**
- Modify: `backend/src/lockstep/vault.py` (`KvSecret`, `kv_read`; new methods)
- Modify: `backend/src/lockstep/exports.py` (`stream`: `custom_metadata` parameter)
- Test: `backend/tests/test_vault_export.py`

**Interfaces:**
- Produces:
  - `KvSecret.custom_metadata: dict[str, str] | None = None`, filled by `kv_read` from the KV v2 read response's `data.metadata.custom_metadata` (no extra request).
  - `VaultClient.kv_settings(mount: str) -> KvSettings | None`: `GET <mount>/config` for KV v2 → `KvSettings`; KV v1, or `VaultError.denied` → `None`. Other errors raise.
  - `VaultClient.child_namespaces() -> list[str]`: the direct children of the client's namespace via `LIST sys/namespaces`, names without the trailing `/`. `[]` when the Vault has no namespaces (Vault Community answers 404). A denial raises `VaultError`; the caller (Task 3) records it in `denied.namespaces`.
  - `exports.stream(..., custom_metadata: bool = False)`: when true, each `ExportSecret` gets the secret's `custom_metadata` (None when empty). Default false keeps mount exports byte-identical to today.

- [ ] **Step 1: Write the failing tests** (Vault A, via the `vaults` fixture and a `vx_mounts` fixture that enables `vx-<tag>-two` (KV v2, description "Two", then `POST vx-<tag>-two/config {"max_versions": 7, "cas_required": true, "delete_version_after": "720h"}`) and `vx-<tag>-one` (KV v1), and disables both afterwards):

```python
async def test_kv_read_returns_custom_metadata(vx_mounts): ...
    # put two/app {"k": "v"}, metadata custom_metadata {"owner": "pay"}; kv_read(...).custom_metadata == {"owner": "pay"}

async def test_kv_settings(vx_mounts):
    assert await v.kv_settings(two) == KvSettings(max_versions=7, cas_required=True, delete_version_after="720h0m0s")
    assert await v.kv_settings(one) is None

async def test_kv_settings_denied_is_none(vx_mounts, token_without_config): ...   # Review Focus 2 (half)

async def test_stream_labels_only_when_asked(vx_mounts): ...   # default: no custom_metadata key in output

async def test_child_namespaces_on_a_vault_without_them(vaults):   # Vault A is Community
    assert await v.child_namespaces() == []
```

(`delete_version_after` comes back from Vault normalised, e.g. `"720h0m0s"`: assert what Vault returns, and store it as returned.)

- [ ] **Step 2: Run** — Expected: FAIL (`AttributeError: kv_settings`).
- [ ] **Step 3: Implement.** `child_namespaces` treats 404 and "unsupported path" (Vault Community answers 404 on `sys/namespaces`) as no namespaces.
- [ ] **Step 4: Run** `uv run pytest -q tests/test_vault_export.py tests/test_export_stream.py tests/test_exports.py` — Expected: PASS.
- [ ] **Step 5: Commit** — message `Vault client: labels on read, KV mount settings, child namespaces`.

---

### Task 3: Building a Vault export

**Files:**
- Modify: `backend/src/lockstep/vaultexport.py`
- Test: `backend/tests/test_vault_export.py`

**Interfaces:**
- Consumes: Task 1's models; Task 2's `kv_settings`, `child_namespaces`, `stream(custom_metadata=True)`; `VaultClient.list_kv2_mounts(include_v1=True)`.
- Produces:
  - `select_mounts(paths: list[str], include: list[str], exclude: list[str]) -> list[str]`: `include` empty means all; globs with `fnmatch.fnmatchcase` on the mount path; exclude wins; sorted.
  - `@dataclass SectionInfo`: `namespace: str`, `mount: str`, `kv_version: str`, `settings: KvSettings | None`, `built: exports.Built` (what `stream` returned for it).
  - `@dataclass VaultBuilt`: `created_at: str`, `header: VaultHeader`, `sections: list[SectionInfo]`, `denied: VaultDenied`, `settings_unread: list[str]` (`ns/mount` whose settings were denied).
  - `async def stream_vault(client_for_ns: Callable[[str], AsyncContextManager[VaultClient]], *, include, exclude, namespaces: bool, rules, write: Write, max_secrets: int, tool: str, vault: str, url: str | None, namespace: str | None, identity: str) -> VaultBuilt`: walks namespaces depth-first when `namespaces` (relative paths `a`, `a/b`), lists KV mounts in each, selects, and for each writes `{"namespace":…,"mount":…,"kv_version":…,"description":…,"settings":…,"export":` + `exports.stream(... custom_metadata=True)` + `}`; ends with `"denied":{…}}`. A namespace whose mounts or children can't be listed goes into `denied.namespaces`; a mount whose root folder listing is denied (its section's `skipped.denied_folders == [""]`-equivalent, i.e. nothing listable) goes into `denied.mounts` and has no section.
  - `async def build_vault(...) -> VaultExportDoc` (in memory, for tests), mirroring `exports.build`.
  - `exports.Packer.done_header(created_at: str, header: VaultHeader) -> Packed` (the compressed bytes with a Vault header).

- [ ] **Step 1: Write the failing tests:**

```python
def test_select_mounts():
    assert vx.select_mounts(["a", "app-1", "app-2", "kv"], ["app-*"], ["app-2"]) == ["app-1"]
    assert vx.select_mounts(["b", "a"], [], []) == ["a", "b"]

async def test_build_vault_two_mounts(vx_mounts):
    # two/app {"k": "v"} with custom_metadata {"owner": "pay"}; one/old {"x": "1"}
    d = await vx.build_vault(..., include=[f"vx-{tag}-*"], exclude=[], namespaces=False, ...)
    s = {x.mount: x for x in d.sections}
    assert s[two].kv_version == "2" and s[two].settings.max_versions == 7 and s[two].description == "Two"
    assert s[two].export.secrets[0].custom_metadata == {"owner": "pay"}
    assert s[one].kv_version == "1" and s[one].settings is None and s[one].export.secrets[0].data == {"x": "1"}

async def test_plain_stream_is_valid_json_and_matches_build(vx_mounts): ...

async def test_without_sys_mounts_still_exports(vx_mounts, ui_only_token):   # Review Focus 2
    # policy: list+read on vx-<tag>-two/* only; no sys/mounts, no config
    d = await vx.build_vault(... token=ui_only_token ...)
    assert [x.mount for x in d.sections] == [two] and d.sections[0].settings is None

async def test_denied_mount_is_recorded(vx_mounts, half_token): ...  # sees both in sys/mounts, can list only one

@pytest.mark.skipif(not has_namespaces_b(), reason="Vault B has no namespaces (run make test-openbao)")
async def test_namespaces_walked_recursively(vaults):
    # the seed gives Vault B team-a, team-a/apps and team-c, each with app-config
    d = await vx.build_vault(... Vault B root, include=["app-config"], namespaces=True ...)
    assert {(x.namespace, x.mount) for x in d.sections} >= {("", "app-config"), ("team-a", "app-config"),
                                                            ("team-a/apps", "app-config"), ("team-c", "app-config")}
```

(Check the seed for which namespaces really hold `app-config` and assert exactly those.)

- [ ] **Step 2: Run** — Expected: FAIL (`AttributeError: select_mounts`).
- [ ] **Step 3: Implement.** One client per namespace: the CLI passes a factory that copies the connection with `namespace = join(login_ns, rel)`.
- [ ] **Step 4: Run** `uv run pytest -q tests/test_vault_export.py` — Expected: PASS (the namespace test skips without OpenBao/Enterprise; run it once with `make test-openbao` before the final review and note the result in the ledger).
- [ ] **Step 5: Commit** — message `Vault export: build across mounts and namespaces`.

---

### Task 4: `lockstep export` writes a Vault export

**Files:**
- Modify: `backend/src/lockstep/cli/transfer.py` (`add_parsers`, `run_export`)
- Test: `backend/tests/test_vault_export.py`

**Interfaces:**
- Consumes: Task 3's `stream_vault`, `VaultBuilt`; Task 1's `EncryptedVaultExport`, sealing with `envelope=`.
- Produces: options on `export`: `--mount GLOB` becomes repeatable (`action="append"`, no longer `required`), `--all-mounts`, `--exclude-mount GLOB` (repeatable), `--namespaces`, `--max-secrets N` (default `settings.max_tree_secrets`). `is_vault_export(args) -> bool`: true unless exactly one `--mount` with no `*?[` and none of `--all-mounts`, `--exclude-mount`, `--namespaces`. Exactly-one-of-`--mount`/`--all-mounts` is required ("give --mount or --all-mounts"). `--prefix` with a Vault export → `CliError("--prefix applies to one mount: it can't be used with a Vault export.")`.
- Output lines (stdout, or stderr with `-o -`), Vault export:
  - `Exported {n} secrets ({k} keys) from {m} mounts{ in {j} namespaces} of {addr} to {file}{ (encrypted…)}.` (singulars as today's `_count`)
  - per section with anything skipped: `  {ns/}{mount}: left out by the rules …`, `not exported, unreadable: …`, `cut off at {N} secrets (--max-secrets)`.
  - `Denied mounts: a, b` / `Denied namespaces: x` / `Settings couldn't be read (created with Vault's defaults on import): …`
  - `--no-encrypt` warning: `Warning: this file holds {n} secrets from {m} mounts in plain text.`
- Exit: 0, or 1 if anything was denied, unreadable or cut off.

- [ ] **Step 1: Write the failing tests** (`cli_env`-style fixture from `test_exports.py` plus `vx_mounts`):

```python
def test_cli_vault_export_encrypted(vx_cli, capsys):
    rc = main(["export", "--vault-addr", A, "--mount", f"vx-{tag}-*", "-o", "v.json", "--key-file", "v.key"])
    assert rc == 0
    assert "Exported 2 secrets (2 keys) from 2 mounts of" in capsys.readouterr().out
    raw = json.loads(Path("v.json").read_text())
    assert raw["format"] == "lockstep.vault-export.encrypted" and raw["source"]["mounts"] == 2
    assert oct(Path("v.json").stat().st_mode & 0o777) == "0o600"

def test_lone_literal_mount_is_still_a_mount_export(vx_cli): ...      # format lockstep.secret-export.encrypted
def test_literal_mount_with_namespaces_is_a_vault_export(vx_cli): ...  # Review Focus 3
def test_prefix_with_vault_export_is_refused(vx_cli, capsys): ...       # rc 2, message above
def test_mount_or_all_mounts_required(vx_cli, capsys): ...
def test_cut_off_mount_exits_1(vx_cli, capsys):                          # --max-secrets 1 with 2 secrets in a mount
    assert main([... "--all-mounts", "--max-secrets", "1", "--no-encrypt", "-o", "v.json"]) == 1
def test_no_encrypt_warning_names_counts(vx_cli, capsys): ...
```

(`--all-mounts` on the shared dev Vault reads every seeded mount: fine, but assert only on the test's own sections.)

- [ ] **Step 2: Run** — Expected: FAIL (`unrecognized arguments: --all-mounts`).
- [ ] **Step 3: Implement**, keeping the single-mount path of `run_export` unchanged (move it into `_export_mount(args, …)` and add `_export_vault(args, …)`).
- [ ] **Step 4: Run** `uv run pytest -q tests/test_vault_export.py tests/test_exports.py` — Expected: PASS, and `test_cli_export_*` in `test_exports.py` unchanged.
- [ ] **Step 5: Commit** — message `lockstep export: --all-mounts, mount globs, --namespaces write a Vault export`.

---

### Task 5: `lockstep import` reads a Vault export

**Files:**
- Create: `backend/src/lockstep/cli/vaultimport.py`
- Modify: `backend/src/lockstep/cli/transfer.py` (`add_parsers` import options; `_load_source` returns either kind; `run_import` routes)
- Test: `backend/tests/test_vault_export.py`

**Interfaces:**
- Consumes: Task 1's `load_any`, `VaultExportDoc`; `exports.prepare`; `api/exports.plan_import`, `import_changes`, `ImportScopeError`; `api/sync._Ctx.direct`, `apply_changes`; `api/compare.FileSide`, `Side`; `VaultClient.kv_metadata_write`.
- Produces:
  - import options: `--mount` no longer `required` (required for a mount export: `CliError("--mount is needed to import a mount export.")`; refused for a Vault export: `"A Vault export names its own mounts: use --map-mount OLD=NEW."`), `--only-mount GLOB` (repeatable), `--map-mount OLD=NEW` (repeatable), `--map-namespace OLD=NEW` (repeatable), `--create-mounts`, `--max-secrets N`. `--prefix` refused for a Vault export.
  - `@dataclass Target`: `namespace: str` (relative to the login namespace), `mount: str`, `state: Literal["existing", "new", "skipped"]`, `reason: str = ""`.
  - `targets(doc: VaultExportDoc, only: list[str], maps: list[tuple[str,str]], ns_maps: list[tuple[str,str]]) -> list[tuple[MountSection, str, str]]`: applies `--only-mount` (on the source mount path), then `--map-namespace` (exact match on the relative namespace, `""` allowed as OLD), then `--map-mount` (exact). Raises `CliError` naming both sections when two map to the same `(namespace, mount)` (Review Focus 1).
  - `async def resolve(v_for_ns, section, ns, mount, create: bool) -> Target`: namespace missing (`GET sys/namespaces/<rel>` in the parent answers 404) → skipped "namespace {ns} doesn't exist on the target (Lockstep never creates namespaces)"; mount listed as KV v2 → existing; KV v1 → skipped "{mount} is a KV v1 mount: Lockstep writes only KV v2"; another type → skipped "{mount} isn't a KV mount"; absent → new if `create`, else skipped "{mount} doesn't exist (add --create-mounts to create it)".
  - `async def create_mount(v, mount: str, section: MountSection) -> None`: `POST sys/mounts/{mount}` `{"type": "kv", "description": section.description, "options": {"version": "2"}}`, then, if `section.settings`, `POST {mount}/config` with its non-None fields. Audit line `{"event": "mount.create", "mount": …, "namespace": …}` on `lockstep.audit`.
  - `async def run_vault_import(args, doc: VaultExportDoc) -> int`.
- Preview format (stdout):
  ```
  From: v.json (Vault A, 2 mounts, 3 secrets, exported 2026-…)
  To:   http://… (namespace team-a)
  
  vx-ab12cd-two: existing mount
    new       app  k (add)
  vx-ab12cd-one → vx-ab12cd-old: new mount (KV v2)
    new       old  x (add)
  team-c/app-config: skipped, namespace team-c doesn't exist on the target (Lockstep never creates namespaces)
  
  2 to write, 0 already the same, 1 mount to create, 1 section skipped.
  ```
  Per-secret lines are today's (`_print_preview`'s loop, factored into `_print_plans(plans, args)` and reused). A new mount's lines come from the prepared section (every secret `new`), without reading the target. Prompt: `Write {n} secrets and create {m} mounts in {addr}? [y/N]`.
- Apply order per section: create the mount (new), re-plan with `plan_import` (fresh reads), `import_changes` with the preview's expected versions (new mount: all `None`), `apply_changes`, then for each applied write whose secret has `custom_metadata`, `kv_metadata_write(mount, path, {"custom_metadata": …})`. A section whose `plan_import` raises `ImportScopeError` is reported and skipped (Review Focus 5). Exit 0 only if every section was existing/new, every change applied, and no metadata write failed.

- [ ] **Step 1: Write the failing tests:**

```python
def test_round_trip_into_an_empty_vault(vx_cli, capsys):
    # export vx-<tag>-* from A, import into B with --create-mounts --map-mount none needed (B lacks them)
    assert main(["import", "v.json", "--vault-addr", B, "--key-file", "v.key", "--create-mounts", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert f"vx-{tag}-two: new mount (KV v2)" in out and "Dry run: nothing written." in out
    assert main([... "--create-mounts", "--yes"]) == 0
    # B now has vx-<tag>-two (max_versions 7, cas_required, description "Two") and vx-<tag>-one as KV v2
    # compare A and B with custom metadata: equal
    assert main(["compare", "--left-addr", A, "--right-addr", B, "--left-mount", two, "--right-mount", two,
                 "--custom-metadata"]) == 0

def test_missing_mount_without_create_is_skipped_and_exits_1(vx_cli, capsys): ...
def test_v1_target_is_skipped(vx_cli, capsys): ...           # B has vx-<tag>-two as KV v1 → skipped message
def test_map_and_only_mount(vx_cli, capsys): ...
def test_two_sections_onto_one_target_are_refused(vx_cli, capsys): ...   # Review Focus 1
def test_delete_missing_per_mount_only(vx_cli, capsys): ...  # extra secret in B's mapped mount soft-deleted; a mount not in the file untouched
def test_delete_missing_too_big_skips_that_section(vx_cli, capsys): ...  # Review Focus 5: --max-secrets 1
def test_mount_flags_for_each_kind(vx_cli, capsys): ...      # --mount refused for Vault export; needed for mount export
def test_existing_mount_export_imports_as_before(vx_cli, capsys): ...

@pytest.mark.skipif(not has_namespaces_b(), reason="Vault B has no namespaces (run make test-openbao)")
def test_missing_namespace_is_skipped(vaults, capsys): ...   # section for namespace "nope" → skipped message
```

(Compare's CLI option names: use the real ones from `lockstep compare --help`.)

- [ ] **Step 2: Run** — Expected: FAIL (`unrecognized arguments: --create-mounts`).
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `uv run pytest -q tests/test_vault_export.py tests/test_exports.py` — Expected: PASS.
- [ ] **Step 5: Commit** — message `lockstep import: Vault exports, grouped preview, --create-mounts, mount and namespace maps`.

---

### Task 6: Docs, changelog, proposal amendment

**Files:**
- Modify: `docs/cli.md` ("Export and import": a "Vault exports" subsection with the two example blocks from the proposal and the options), `docs/usage.md` (one paragraph pointing to the CLI for Vault exports), `CHANGELOG.md` (Unreleased → Added), `docs/proposals/vault-export.md` (status "phase 1 done"; the KV v1 amendment in §5), `TODO.md` (phase 1 checked)
- Test: none new; the full suite.

- [ ] **Step 1: Write the docs.** Use the glossary's terms. The CHANGELOG entry: `**Vault exports:** \`lockstep export --all-mounts\` (or mount globs, \`--namespaces\`) writes every KV mount in one encrypted file, with each secret's custom metadata and each mount's KV settings; \`lockstep import\` previews it by mount, maps mounts and namespaces, and \`--create-mounts\` creates missing KV v2 mounts. Never creates namespaces or writes KV v1. See [Vault exports](docs/cli.md#vault-exports).`
Also measure and document memory: export 100,000 small secrets' worth of the in-memory packer (a unit test-sized script over `exports.Packer`, not a Vault) and give the figure in `docs/cli.md`.

- [ ] **Step 2: Check** `PUBLISH_DRY_RUN=1 scripts/publish-github.sh …` finds no internal hosts (or grep for the script's patterns) → `uv run pytest -q -p no:cacheprovider --ignore=tests/test_oidc.py` → all pass.
- [ ] **Step 3: Commit** — message `Docs: Vault exports`.

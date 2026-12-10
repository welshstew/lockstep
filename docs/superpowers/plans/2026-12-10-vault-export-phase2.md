# Vault export, phase 2 (web UI) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make and import Vault exports on the Export & import tab, with the server's export-protection rules, write policies and audit applying as they do to mount exports.

**Architecture:** The import logic that phase 1 put in `cli/vaultimport.py` moves to a shared `lockstep/vaultimport.py`, which the CLI and a new API module (`api/vaultexports.py`) both use. The API follows `api/exports.py`. The server keeps nothing: the browser holds the opened Vault export and sends it with each request. The frontend adds a mode to the Export panel and a Vault-export branch to the Import panel in `TransferView.tsx`.

**Tech Stack:** FastAPI, pydantic, React 19 + TypeScript, Playwright (dev/e2e).

**Spec:** docs/proposals/vault-export.md (§6 phase 2), GLOSSARY.md, docs/adr/0001-vault-export-moves-values-codify-moves-structure.md. Phase 1 is on branch `vault-export-phase1` (PR #192); this branch stacks on it.

## Global Constraints

- Import never creates namespaces, never changes an existing mount's settings, never disables a mount, never writes KV v1 (ADR 0001 + the phase 1 amendment).
- Export: `writepolicy.export_mode` and `writepolicy.export_protection` apply exactly as for mount exports (off → 403; encrypted-only → no plain; allowed protections).
- Import: `require_writable`; each write goes through `apply_changes` (preset `write_paths`/`deny_paths`/read-only/approvals already enforced there); `delete_missing` deletes only what the preview listed, at the version it saw.
- Creating a mount: refused (403) when the preset is read-only (`writepolicy.refusal(…, mount, "write")`) or requires approved plans for access (`writepolicy.needs_plan(…, "access")`); audit-logged (`event: "mount.create"`, with actor).
- Secret values never appear in a preview without `reveal`, and never in the audit log.
- Product name: Lockstep; no "Vault" in product naming. No internal hosts in committed files.

## Review Focus

1. A preset that requires approved plans: import preview shows writes as blocked, and `create_mounts` is refused for that Vault, never silently created.
2. A section whose target namespace doesn't exist, or whose target is KV v1: shown as skipped with the reason; the other sections still import.
3. Two sections chosen onto one target (by editing target mount/namespace in the table) → 400 naming both, before any Vault call.
4. The Vault-export open endpoint gets a mount export (or vice versa): a clear 400 telling the user where to open it, never a 500.
5. A plain Vault export on a server whose mode is `encrypted` → 403; an encrypted one with a protection the preset doesn't allow → 403.

---

### Task 1: Shared import core

**Files:**
- Create: `backend/src/lockstep/vaultimport.py` (move from `cli/vaultimport.py`: `Target`, `MountSettingsError`, `targets`, `resolve`, `create_mount`, `labels_to_restore`, `write_labels`)
- Modify: `backend/src/lockstep/cli/vaultimport.py` (keeps the CLI flow and printing; imports the core)
- Test: `backend/tests/test_vault_export.py`

**Interfaces:**
- Produces: `class ImportMapError(ValueError)`; `targets(doc, only, maps, ns_maps) -> list[tuple[MountSection, str, str]]` raising `ImportMapError` (CLI turns it into `CliError`); `chosen(doc, picks: list[Pick]) -> list[tuple[MountSection, str, str]]` where `Pick(namespace, mount, target_namespace, target_mount)` (pydantic) — unknown source section or two picks on one target → `ImportMapError`; `resolve(client, ns, mount, create) -> Target`; `create_mount(v, mount, section, namespace, pause=0.5, tries=40)`; `labels_to_restore(v, mount, prep, plans) -> list[str]`; `write_labels(v, mount, prep, paths) -> list[tuple[str, str]]` (path, error).

- [ ] Write `test_chosen_refuses_unknown_and_merged_picks` (unknown source → "isn't in the file"; two picks onto `team-a/kv` → message naming both sources). Run: FAIL (no `chosen`).
- [ ] Move the core and add `chosen`; the CLI test suite stays green.
- [ ] Run `uv run pytest -q tests/test_vault_export.py` → all pass. Commit.

### Task 2: Vault export API

**Files:** Create `backend/src/lockstep/api/vaultexports.py`; modify `api/exports.py` (`_check` takes the connection id; `_seal` takes an envelope), `vaultexport.py` (`stream_vault(..., progress=None)` called with `(done_sections, mount_where)`; `file_name(header, created_at, encrypted)`), `main.py`/router registration. Test: `backend/tests/test_vault_export_api.py`.

**Interfaces:** `POST /api/vault-exports/stream` body `VaultExportRequest{conn_id, include: list[str] = [], exclude: list[str] = [], namespaces: bool = False, rules, encrypt, passphrase, recipients, teams}`; NDJSON `{"progress": {"mounts": n, "current": "ns/mount"}}` lines then `{"result": {filename, file, scheme, key, mounts, namespaces, secrets, keys, sections: [{namespace, mount, secrets, skipped}], denied, settings_unread}}` or `{"error": …}`. Audit `event: "vault-export"` with actor, source vault/url, mounts (names), namespaces flag, scheme, counts, outcome.

- [ ] Tests first: encrypted export opens with its key via `vx.load_any` and holds both test mounts; export mode off → 403; plain when mode is `encrypted` → 403; protection not allowed → 403; audit line has `"event": "vault-export"` and no values. Run: FAIL (404).
- [ ] Implement; run the new tests and `tests/test_exports.py`. Commit.

### Task 3: Vault import API

**Files:** `api/vaultexports.py`, `api/exports.py` (the 400 for a Vault export now says to open it on the Export & import tab), test `backend/tests/test_vault_export_api.py`.

**Interfaces:**
- `POST /api/vault-exports/open {file, key}` → `{export: VaultExportDoc, encrypted}`; a mount export → 400 `{message, needs_key: false}`; wrong/missing key → 400 with `needs_key`, `scheme`.
- `POST /api/vault-import/preview {export, name, conn_id, picks: list[Pick], rules, create_mounts, delete_missing, reveal}` → `{sections: [{namespace, mount, target_namespace, target_mount, state, reason, prepared, plans, warnings, labels}]}`.
- `POST /api/vault-import/apply {… same …, expected: list[dict[str, int|None]] (per pick, path → version), confirm}` → `{sections: [{target_namespace, target_mount, created, error, result: ApplyOut|null, labels_restored, labels_failed}]}`.

- [ ] Tests first: preview groups by pick with states existing/new/skipped; merged picks → 400; apply with `create_mounts` creates a KV v2 mount with the section's settings, writes, restores labels; read-only server → 403; a preset read-only Vault → create refused (section error, nothing created); values absent from preview JSON without reveal. Run: FAIL.
- [ ] Implement; run tests. Commit.

### Task 4: The Export & import tab

**Files:** `frontend/src/types.ts`, `frontend/src/api.ts`, `frontend/src/components/FileLoader.tsx`, `frontend/src/components/TransferView.tsx`, `frontend/src/styles.css`; e2e `dev/e2e/tests/test_vault_export.py`.

- Export panel: "What to export" radio — "This mount" (today) / "Many mounts (a Vault export)"; for the latter, "Mounts" globs (empty = every KV mount), "Leave out mounts" globs, "Include child namespaces"; progress "Exported n mounts… (current)"; done summary with per-mount problems, denied mounts/namespaces and unread settings.
- FileLoader: a `lockstep.vault-export*` file goes to `/api/vault-exports/open`; it calls `onVault` if given, otherwise shows "A Vault export can't be compared: import it on the Export & import tab."
- Import panel with a Vault export: target = a side's connection (its mount is ignored); a table of sections (include checkbox, source, target namespace, target mount); "Create missing mounts (as KV v2)"; delete-missing and rules as today; preview grouped by mount (header state + `PlanList`), one confirm, results per mount.

- [ ] Write the e2e test first (export many mounts from Vault A, encrypted; open it on Import; map `app-config` to a new mount; create missing mounts; import; check Vault B). 
- [ ] Implement; `npm run build` passes; run the e2e test. Commit.

### Task 5: Docs

`docs/usage.md` (Vault exports on the tab), `docs/cli.md` (drop "the web UI doesn't open those files yet"), CHANGELOG, proposal status "phase 2 done", TODO. Commit.

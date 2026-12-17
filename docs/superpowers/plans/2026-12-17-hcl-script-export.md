# Policies and roles as HCL and a script: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Download a Vault's policies and the auth roles that use them, or the differences between two Vaults (with optional deletes), as `policies/*.hcl` plus one `apply.sh` that needs only the `vault` CLI.

**Architecture:** The existing policy bundle (`policy/bundle.py`) becomes the one format: roles move from JSON files into `apply.sh` as JSON heredocs piped to `vault write <path> -`, written with every known field, and a deletes section is added. A new pure module `policy/promote.py` turns what was read (one Vault, or a policy and role comparison of two) into a `Plan` that `build_bundle` writes. The API, CLI and UI call the same readers.

**Tech Stack:** Python 3.14 / FastAPI / pytest (backend), React + TypeScript (frontend), Playwright (e2e), POSIX `sh` + `vault` CLI (the script), podman/docker compose (the round-trip check).

**Spec:** `docs/proposals/hcl-script-export.md`

## Global Constraints

- `apply.sh` needs only the `vault` CLI and a POSIX shell: no `bash`, no `jq`, no Python. (Ruling from recon: the stock `hashicorp/vault` image has busybox `sh` and `diff` but no `bash`, so `#!/bin/sh`, no `<(...)`, `diff -u -L a -L b`.)
- `./apply.sh --dry-run` writes nothing; order is policies → roles → deletes (roles, then policies).
- Roles are written with every field in `FIELDS[kind]` (`policy/roles.py`), defaults included.
- Role kinds: `kubernetes`, `jwt` (covers `oidc` mounts), `approle`. No role IDs or secret IDs, ever.
- Built-in policies are never exported or deleted: `codify.BUILT_IN_POLICIES` (`root`, `default`, `default-ceiling`).
- Deletes only when asked (`deletes=True` / `--deletes` / **Include deletes**), each listed by name in README and dry run.
- Promotion: source = left, target = right. Mapped names are written under the target's name; profile rewrites are applied to the source's `path "..."` strings (policies) and to role values (as `compare_roles` already does).
- What couldn't be read for lack of rights is listed in the README, never silently dropped.
- UI copy: "Download as HCL and script…", "Include deletes". CHANGELOG: Unreleased → Added (export, promote) and Changed (roles in the bundle are now lines in `apply.sh`, not `roles/<mount>/<name>.json`).
- Repo rules: no internal hosts in committed files; stage explicit paths; never `backend/uv.lock` or `.claude/`.

## Review Focus

1. A role on the target with a non-default field (e.g. `token_ttl=3600`) whose source has the default: after `apply.sh` it must read back at the default. (Task 1 unit test; Task 6 round trip.)
2. A role naming a policy that the target lacks and the bundle doesn't write, or a kept role whose policy is deleted: a warning in README and dry run, not an error. (Task 2 test.)
3. Role values containing `$(...)`, backquotes, quotes, `$HOME` or a newline followed by `JSON`: they must reach Vault exactly, with nothing run or expanded. (Task 1 test `test_role_values_reach_vault_unexpanded`.)
4. A source auth mount with no target partner, or a mount pair of different kinds: skipped with a README line, not a crash. (Task 2 test.)
5. Policies a profile ignores and pairs in error: neither written nor deleted, listed. (Task 2 test.)

---

### Task 1: The bundle format: inline roles, every field, deletes, POSIX sh

**Files:**
- Modify: `backend/src/lockstep/policy/roles.py` (add `full_body`)
- Modify: `backend/src/lockstep/policy/bundle.py` (`APPLY_SH`, `ROLES_SH`, `build_bundle`, README)
- Modify: `backend/tests/test_roles.py:150-165` (bundle test expects the new format)
- Create: `backend/tests/test_bundle_script.py`
- Modify: `dev/e2e/tests/test_policies.py:232`

**Interfaces:**
- Produces:
  - `roles.full_body(kind: Kind, body: dict) -> dict`: `normalise(kind, body)` with every missing `FIELDS[kind]` key filled with its default; keys sorted.
  - `bundle.Deletes(BaseModel)`: `policies: list[str] = []`, `roles: list[tuple[str, str]] = []` (mount, name).
  - `build_bundle(policies, *, version, terraform=None, existing=None, source="", roles=None, existing_roles=None, deletes: Deletes | None = None, notes: list[str] | None = None, target: str = "") -> bytes`. `notes` are README bullet lines (skipped, left alone, warnings, couldn't read); `target` names where it's meant to go in the README.

- [ ] **Step 1: Write the failing tests** in `backend/tests/test_bundle_script.py`:

```python
def test_role_is_written_with_every_field_defaults_included():
    b = full_body("kubernetes", {"bound_service_account_names": ["a"], "bound_service_account_namespaces": ["n"], "token_policies": ["p"]})
    assert b["token_ttl"] == 0 and b["alias_name_source"] == "serviceaccount_uid" and set(b) == set(FIELDS["kubernetes"])

def test_roles_are_lines_in_apply_sh_not_json_files():
    z = _zip(build_bundle([P], version="t", roles=[K8S_ROLE]))
    assert not [n for n in z.namelist() if n.startswith("roles/")]
    sh = z.read("apply.sh").decode()
    assert sh.startswith("#!/bin/sh\n") and "<(" not in sh
    assert "role 'auth/kubernetes/role/payments' <<'JSON'" in sh and '"token_ttl": 0' in sh

def test_deletes_come_last_roles_before_policies():
    sh = _sh(build_bundle([P], version="t", roles=[K8S_ROLE], deletes=Deletes(policies=["legacy-batch"], roles=[("kubernetes", "old")])))
    assert sh.index("vault policy write") < sh.index("role 'auth/") < sh.index("delete_role 'auth/kubernetes/role/old'") < sh.index("delete_policy 'legacy-batch'")

def test_no_deletes_section_without_deletes():
    assert "# --- deletes" not in _sh(build_bundle([P], version="t"))

def test_readme_lists_deletes_and_notes():
    md = _zip(build_bundle([P], version="t", deletes=Deletes(policies=["legacy-batch"]), notes=["Only on the target, left alone: policy x"], target="prod")).read("README.md").decode()
    assert "## Deletes" in md and "`legacy-batch`" in md and "left alone: policy x" in md and "prod" in md
```

Also, in the same file, a test that runs the script for real with a fake `vault` on `PATH` (a small `sh` script that records its arguments and stdin to a log; `policy read` fails for `new`, prints a fixed text for `change`):

```python
def test_dry_run_writes_nothing_and_counts(tmp_path):
    log = _run(tmp_path, build_bundle([P], version="t", roles=[K8S_ROLE], deletes=Deletes(policies=["legacy-batch"])), "--dry-run")
    assert "write" not in log.calls and "delete" not in log.calls
    assert "delete   legacy-batch" in log.out and "1 delete" in log.out

def test_real_run_pipes_role_json_to_vault_write(tmp_path):
    log = _run(tmp_path, build_bundle([P], version="t", roles=[K8S_ROLE]))
    assert ["write", "auth/kubernetes/role/payments", "-"] in log.calls
    assert json.loads(log.stdin["auth/kubernetes/role/payments"])["token_ttl"] == 0

def test_role_values_reach_vault_unexpanded(tmp_path):
    weird = RoleSpec(kind="jwt", mount="jwt", name="x", body={"role_type": "jwt", "user_claim": "sub",
                     "bound_claims": {"k": "JSON\n$(touch pwned)`id` '\"$HOME"}})
    log = _run(tmp_path, build_bundle([], version="t", roles=[weird]))
    assert json.loads(log.stdin["auth/jwt/role/x"]) == full_body("jwt", weird.body)
    assert not (tmp_path / "pwned").exists()
```

`_run` unzips into `tmp_path`, runs `sh apply.sh` with `/bin/sh` and the fake `vault` first on `PATH`, and returns calls, captured stdin per path and stdout.

- [ ] **Step 2: Run to verify they fail**

Run: `cd backend && .venv/bin/pytest tests/test_bundle_script.py -q`
Expected: FAIL (`full_body`/`Deletes` don't exist; roles still JSON files).

- [ ] **Step 3: Implement** `full_body` in `roles.py` and the new `APPLY_SH` in `bundle.py`:
  - `#!/bin/sh`, `set -eu`; `diff` via a temp file (`mktemp`, removed on exit) with `-L "vault: $name" -L "$f"`.
  - Shell functions `role PATH` (reads stdin into a temp file; `vault read "$1" >/dev/null 2>&1` → `replace`, else `new`; unless dry, `vault write "$1" - < "$tmp"`), `delete_role PATH`, `delete_policy NAME`; each prints the same 9-wide status column as policies (`same`, `change`, `new`, `replace`, `delete`, `written`, `deleted`).
  - Generated role blocks: `role 'auth/<mount>/role/<name>' <<'JSON'` + `json.dumps(full_body(...), indent=2, sort_keys=True)` + `JSON`. The quoted delimiter stops all expansion, and `json.dumps` escapes newlines, so no body line can equal `JSON`. Single-quote the path (mount and name are validated by `RoleSpec`'s patterns).
  - A `# --- deletes (Include deletes)` section only when `deletes` has entries; roles first, then policies.
  - Final line: counts for the dry run (`N to write, M roles, K deletes`).
  - README: "Deletes" section listing every delete; "Notes" section with `notes`; "from <source>" / "for <target>"; roles listed as script lines; say `sh apply.sh` works where bash isn't installed.
  - Keep the Terraform/OpenTofu part as is.

- [ ] **Step 4: Update the two existing tests** to the new format: `tests/test_roles.py` asserts `"role 'auth/{mount}/role/payments-dev'" in apply.sh` and `'"token_ttl": 7200'` in it instead of the JSON file; `dev/e2e/tests/test_policies.py:232` asserts `"role 'auth/jwt/role/deploy-payments'"` in `apply.sh`.

- [ ] **Step 5: Run**

Run: `cd backend && .venv/bin/pytest tests/test_bundle_script.py -q` then `make test` (needs the stack)
Expected: new tests PASS; full suite as before (only `test_k8s_auth` environmental failures).

- [ ] **Step 6: Commit** `git add backend/src/lockstep/policy/roles.py backend/src/lockstep/policy/bundle.py backend/tests/test_bundle_script.py backend/tests/test_roles.py dev/e2e/tests/test_policies.py && git commit -m "Policy bundle: roles as lines in apply.sh, every field written, deletes, POSIX sh"`

---

### Task 2: What to write: `policy/promote.py`

**Files:**
- Create: `backend/src/lockstep/policy/promote.py`
- Create: `backend/tests/test_promote.py`

**Interfaces:**
- Consumes: `BundlePolicy`, `Deletes` (Task 1); `RoleSpec`, `kind_of`, `normalise`, `compare_roles`, `rewrite` (`policy/roles.py`); `PolicyProfile` (`policy/compare.py`); `codify.Source`, `codify.BUILT_IN_POLICIES`. Policy pairs arrive as plain dicts (`PolicyPair.model_dump()` from `api/policies.py`: keys `left`, `right`, `status`, `mapped`, `left_text`, `note`), so the policy layer never imports the API layer.
- Produces:
  - `@dataclass Plan`: `policies: list[BundlePolicy]`, `roles: list[RoleSpec]`, `deletes: Deletes`, `notes: list[str]`; property `empty -> bool` (nothing to write or delete).
  - `rewrite_paths(text: str, profile: PolicyProfile | None) -> str`: applies `profile.rewrites` (find → replace) only inside the quoted string of each `path "..."` stanza; everything else byte-for-byte.
  - `plan_export(s: codify.Source) -> Plan`: every policy in `s.policies` (built-ins excluded), every role in `s.roles` on a mount whose type `kind_of` knows (types from `s.auth`) and whose `token_policies` names at least one exported policy; roles naming none → note "Left out (names no exported policy): auth/m/role/n"; `s.missing` → notes "Couldn't read: …".
  - `@dataclass MountPair`: `source: str`, `target: str | None`, `kind: Kind | None`, `left: dict[str, dict]` (name → normalised role), `right: dict[str, dict]`, `error: str = ""`.
  - `plan_promotion(pairs: list[dict], mounts: list[MountPair], target_policies: set[str], profile: PolicyProfile | None, deletes: bool) -> Plan`.

Rules for `plan_promotion` (from the spec):
- Policy pair `different` or `left_only`: write `BundlePolicy(name=right or the mapped name or left, text=rewrite_paths(left_text, profile))`. `right_only`: delete if `deletes`, else note "Only on the target, left alone: policy X". `error`: note, nothing else. `equal`: nothing. Built-ins: never.
- Mount pair with `target is None`: note "Skipped: auth/<source> has no partner on the target". With `error` (kinds differ): note it, skip.
- Roles via `compare_roles(left, right, profile)`: `different`/`left_only` → `RoleSpec(kind, mount=target, name=right or mapped or left, body=rewrite(left[name], profile))`; `right_only` → delete if `deletes`, else note.
- Warnings: every written role's `token_policies` not in (`target_policies` − deleted) ∪ written names ∪ {"default"} → note "Warning: auth/m/role/n names policy p, which the target won't have". Same for roles kept on the target (right side, not written, not deleted) naming a deleted policy.

- [ ] **Step 1: Write failing tests** in `backend/tests/test_promote.py` (pure, no Vault):

```python
def test_rewrite_paths_touches_only_path_strings():
    t = '# /dev/ stays here\npath "secret/data/dev/*" {\n  capabilities = ["read"]\n}\n'
    assert rewrite_paths(t, PROFILE_DEV_PROD) == '# /dev/ stays here\npath "secret/data/prod/*" {\n  capabilities = ["read"]\n}\n'

def test_changed_and_new_policies_are_written_under_the_targets_name(): ...   # pairs: different (app-dev→app-prod mapped), left_only
def test_target_only_policy_is_deleted_only_with_deletes(): ...               # legacy-batch: Deletes(policies=["legacy-batch"]) vs note "left alone"
def test_equal_error_and_builtin_policies_are_left_out(): ...
def test_roles_go_to_the_target_mount_with_rewrites(): ...                    # MountPair("k8s-staging","k8s-prod",...) → RoleSpec.mount == "k8s-prod", values rewritten
def test_mount_without_partner_or_of_another_kind_is_skipped_with_a_note(): ...
def test_role_naming_a_policy_the_target_wont_have_warns(): ...
def test_kept_role_naming_a_deleted_policy_warns(): ...
def test_whole_vault_export_takes_roles_that_name_an_exported_policy(): ...   # plan_export: one role names "default" only → note "Left out"
def test_nothing_to_do_is_empty(): ...
```

Each test asserts on the `Plan` fields with the exact names and notes above.

- [ ] **Step 2: Run** `cd backend && .venv/bin/pytest tests/test_promote.py -q` — Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `promote.py`. For `rewrite_paths`, a regex over `path\s+"((?:[^"\\]|\\.)*)"` replacing inside group 1 is enough; JSON-format policies (`{"path": {...}}`) get the rewrites applied to their path keys via `json` load/dump.
- [ ] **Step 4: Run** the same command — Expected: PASS.
- [ ] **Step 5: Commit** `git add backend/src/lockstep/policy/promote.py backend/tests/test_promote.py && git commit -m "Promotion plan: what to write and delete between two Vaults"`

---

### Task 3: Readers and HTTP API

**Files:**
- Modify: `backend/src/lockstep/policy/promote.py` (async readers)
- Modify: `backend/src/lockstep/api/policies.py` (two endpoints)
- Create: `backend/tests/test_policy_script.py` (against the seeded Vaults, like `tests/test_roles.py`)

**Interfaces:**
- Consumes: Task 2; `codify.read(v, {"policies", "roles"})` and its `Source.auth`; `run_compare(lv, rv, profile)` (`api/policies.py`); `auth_mounts`, `read_roles` (`api/roles.py`).
- Produces:
  - `async read_export(v: VaultClient) -> Plan`
  - `async read_promotion(lv, rv, profile, *, roles: bool = True, mounts: dict[str, str] | None = None, deletes: bool = False) -> Plan` — `mounts` maps source mount → target mount; unmapped mounts pair by the same path; only mounts of known kinds.
  - `POST /api/policies/export-script` body `{conn_id}` → zip `lockstep-policies-<stamp>.zip`.
  - `POST /api/policies/promote` body `{left, right, profile?: PolicyProfile, roles: bool = true, mounts: {src: dst} = {}, deletes: bool = false}` → zip; `409 {"message": "Nothing to promote"}` when `plan.empty`.
  - Both pass `source`/`target` connection names and `plan.notes` to `build_bundle`.

- [ ] **Step 1: Failing tests** in `backend/tests/test_policy_script.py` using the fixtures `tests/test_roles.py` uses (seeded Vault A/B connections, a unique tag for objects):
  - `test_export_script_has_every_policy_and_roles_that_name_one`: create `ps-<tag>` on A and a JWT role naming it; zip has `policies/ps-<tag>.hcl` and `role 'auth/jwt/role/ps-<tag>'` in `apply.sh`; no `policies/default.hcl`.
  - `test_promote_writes_differences_and_deletes_only_when_asked`: policy `ps-<tag>-new` only on A, `ps-<tag>-old` only on B; without deletes the README lists `ps-<tag>-old` as left alone; with deletes `apply.sh` has `delete_policy 'ps-<tag>-old'`.
  - `test_promote_maps_a_mount`: JWT role on A's `jwt`, B gets a `jwt-<tag>` mount; `mounts={"jwt": "jwt-<tag>"}` → `role 'auth/jwt-<tag>/role/...'`.
  - `test_promote_with_nothing_to_do_is_409`: same Vault on both sides.
  Clean up created objects in `finally`.
- [ ] **Step 2: Run** `make test` (or the compose `tests` service with `-k policy_script`) — Expected: the new tests FAIL (404).
- [ ] **Step 3: Implement** the readers and endpoints (same session/settings/`client_for` pattern as `/bundle`; `VaultError` → `vault_http_error`; `codify.CodifyError` → 400 with its message).
- [ ] **Step 4: Run** — Expected: PASS, the rest of the suite unchanged.
- [ ] **Step 5: Commit** `git add backend/src/lockstep/policy/promote.py backend/src/lockstep/api/policies.py backend/tests/test_policy_script.py && git commit -m "API: export a Vault's policies and roles, or promote the differences, as HCL and a script"`

---

### Task 4: CLI

**Files:**
- Modify: `backend/src/lockstep/cli/policy.py` (parsers, `run_export_cli`, new `run_promote_cli`)
- Modify: `backend/src/lockstep/cli/__main__.py` if dispatch is there
- Test: `backend/tests/test_policy_script.py` (CLI tests beside the API ones)

**Interfaces:**
- Consumes: `read_export`, `read_promotion` (Task 3); `build_bundle` (Task 1); `add_side_args`, `resolve_targets`, `connect`, `connect_both`, `revoke` as `run_codify`/`run_compare_cli` use them.
- Produces:
  - `lockstep policy export [FILE ...] --bundle ZIP [vault side args]`: with files, as today; with none, reads the Vault (`--vault-addr`, `$VAULT_ADDR`, ...).
  - `lockstep policy promote --bundle ZIP [--deletes] [--no-roles] [--map-mount SRC=DST ...]` + `policy compare`'s `--profile/--profile-name/--map/--rewrite` and left/right side args. `--bundle -` writes the zip to stdout (refuse a TTY, as `config codify --out -` does).
  - Exit codes: 0 written, 3 nothing to promote (prints "Nothing to promote."), 2 error.
  - Summary line on stderr: `Wrote N policies, M roles, K deletes to ZIP.` plus each note.

- [ ] **Step 1: Failing tests**: `test_cli_export_from_a_vault` (runs `main(["policy", "export", "--vault-addr", A, "--bundle", str(zip)])` with the token env, checks a seeded policy is in the zip), `test_cli_promote_nothing_to_do_exits_3`, `test_cli_promote_map_mount_and_deletes`.
- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.** Reuse `_ver()` for the version; `--map-mount` parsed like `--map` (`A=B`, error on a missing `=`).
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** `git add backend/src/lockstep/cli/policy.py backend/src/lockstep/cli/__main__.py backend/tests/test_policy_script.py && git commit -m "CLI: policy export from a Vault, and policy promote"`

---

### Task 5: Web UI

**Files:**
- Modify: `frontend/src/api.ts` (`policyExportScript(connId)`, `policyPromote(body)`, sharing the zip-download helper `policyBundle` uses)
- Modify: `frontend/src/components/PolicyCompare.tsx` (button + dialog)
- Modify: `frontend/src/components/Codify.tsx` (second download)
- Test: `dev/e2e/tests/test_policies.py`, `dev/e2e/tests/test_config.py`

**Interfaces:**
- Consumes: the two endpoints (Task 3); `/api/roles/mounts` per side for the dialog's mount list.
- Produces UI:
  - Policies → Compare across Vaults, after a comparison with differences: button **Download as HCL and script…** opens a `<dialog>` (same pattern as `PolicyBuild`'s `ExportDialog`): checkbox **With auth roles** (on), the source's Kubernetes/JWT/OIDC/AppRole mounts each with a `<select>` of target mounts of the same kind (default: same path; "— skip —"), checkbox **Include deletes** (off) with a line under it naming how many policies would be deleted (from the comparison's `right_only` count), **Download zip**. A 409 shows "Nothing to promote." in the dialog.
  - Ruling: the whole-Vault download goes in Config → **Download as OpenTofu** (`Codify.tsx`), as a second button **Download policies and roles as HCL and script**, because that is where "export, instead of OpenTofu" is asked for; the spec's "Policies, one side" placement is replaced by this.

- [ ] **Step 1: Failing e2e tests**:
  - `test_policies.py::test_download_differences_as_hcl_and_script`: compare A with B, open the dialog, tick **Include deletes**, download; zip has `apply.sh` and at least one `policies/*.hcl`; `apply.sh` contains `delete_policy` iff a right-only policy exists in the comparison.
  - `test_config.py::test_download_policies_and_roles_as_hcl_and_script`: from the codify card on Vault A, download; zip has `policies/lockstep-limited.hcl`.
- [ ] **Step 2: Run** `make e2e` (or `-k` for the two) — Expected: FAIL (buttons missing).
- [ ] **Step 3: Implement.** `cd frontend && npx tsc --noEmit -p .` must pass.
- [ ] **Step 4: Run** the two e2e tests, then the full `make e2e` — Expected: PASS (same skips as before).
- [ ] **Step 5: Commit** `git add frontend/src/api.ts frontend/src/components/PolicyCompare.tsx frontend/src/components/Codify.tsx dev/e2e/tests/test_policies.py dev/e2e/tests/test_config.py && git commit -m "UI: download policies and roles, or the differences, as HCL and a script"`

---

### Task 6: Round trip with the real `vault` CLI

**Files:**
- Modify: `compose.yaml` (service `vault-script`: same image and pin as `vault-codify`, profile `codify`, dev root token `root-script`)
- Create: `dev/seed/script_check.py` (commands: `mounts SRC_ADDR SRC_TOKEN` enables on `$VAULT_ADDR` every kubernetes/jwt/oidc/approle auth mount the source has, same path and type; `drift` changes the target as below)
- Create: `scripts/script-check.sh`
- Modify: `Makefile` (`script-check` target), `.gitea/workflows/e2e.yml` and `.github/workflows/e2e.yml` (run it after `codify-check.sh`)

**Interfaces:**
- Consumes: CLI from Task 4; `codify_check.py fill` (fills `vault-codify` with policies and Kubernetes, JWT and AppRole roles).

Flow of `scripts/script-check.sh` (same structure, `run`, `COMPOSE` and cleanup trap as `codify-check.sh`):
1. Fresh `vault-codify` and `vault-script`; `codify_check.py fill` on `vault-codify`.
2. `lockstep policy export --vault-addr http://vault-codify:8200 --bundle -` → zip.
3. `script_check.py mounts` on `vault-script`.
4. In a container of the `vault-script` image (`--entrypoint sh`, the zip on stdin, `unzip` with busybox), `sh apply.sh --dry-run` then `sh apply.sh` against `http://vault-script:8200`.
5. `lockstep policy promote` (left `vault-codify`, right `vault-script`, `--deletes`) must exit 3.
6. `script_check.py drift` on `vault-script`: change one policy's text, add policy `extra` and a Kubernetes role `extra` naming it, set `token_ttl=3600` on a role whose source has the default.
7. Promote with `--deletes` → exit 0; apply it as in 4; promote again → exit 3; `vault policy read extra` must fail.

- [ ] **Step 1:** Write the script and helpers. Red/green for the check itself: temporarily make `full_body` return `normalise(...)` only (no defaults), run it, and confirm it fails at the second "promote again" (the `token_ttl=3600` role); restore `full_body`.
- [ ] **Step 2: Run** `make script-check` — Expected: exits 0, last line `script check: clean`.
- [ ] **Step 3:** Also run with OpenBao: `CODIFY_IMAGE=quay.io/openbao/openbao:2.7.3 make script-check` (the `vault-script` service uses `${CODIFY_IMAGE:-...}` too, and OpenBao's image ships `bao`; `script-check.sh` symlinks `vault` to `bao` when `vault` is missing). Expected: exit 0.
- [ ] **Step 4: Commit** `git add compose.yaml dev/seed/script_check.py scripts/script-check.sh Makefile .gitea/workflows/e2e.yml .github/workflows/e2e.yml && git commit -m "script-check: apply.sh round trip with the real vault CLI"`

---

### Task 7: Docs and CHANGELOG

**Files:**
- Modify: `docs/cli.md` (`policy export` without files, `policy promote`), `docs/usage.md` (the dialog, the codify-card button, the line at 674 about `roles/<mount>/<name>.json`), `CHANGELOG.md` (Unreleased: Added ×2, Changed ×1), `docs/proposals/hcl-script-export.md` (Status: built; placement ruling; POSIX sh ruling)

- [ ] **Step 1:** Write them; `grep -rn "roles/<mount>/<name>.json\|roles/.*\.json" docs README.md` returns nothing stale.
- [ ] **Step 2:** Run the internal-address check from `scripts/publish-github.sh` (`PUBLISH_DRY_RUN=1`) → nothing found.
- [ ] **Step 3: Commit** `git add docs/cli.md docs/usage.md CHANGELOG.md docs/proposals/hcl-script-export.md && git commit -m "Docs: policies and roles as HCL and a script"`

---

Then: push the branch `hcl-script-export` to Gitea and open one PR (no stacked PRs); the user merges.

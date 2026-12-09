# OpenTofu, phase 1: plan review and state drift — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Phase 1 of both OpenTofu proposals: a shared, allow-listed reader for `tofu show -json` output; `lockstep policy review --plan` (meaning only, no Vault); `lockstep policy diff --tofu-state` with *Unmanaged*; and the dev seed's userpass users on `vault_userpass_auth_backend_user`.

**Architecture:** `lockstep/tofu.py` turns plan or state JSON into small allow-listed objects (policies and the three role kinds), never keeping any other field. `lockstep/policy/review.py` classifies plan changes using the existing meaning-aware `compare_texts` and role `normalise`/`lint`. The CLI glue lives in `lockstep/cli/policy.py`, reusing the `policy diff` machinery for state drift.

**Tech Stack:** Python 3.13+, pydantic, argparse CLI, pytest (run in the compose `tests` container), OpenTofu 1.13.10 + `hashicorp/vault` 5.13.0 (seed image) for fixtures.

**Spec:** `docs/proposals/opentofu-plan-review.md` (phase 1) and `docs/proposals/opentofu-state-and-codify.md` (phase 1, and part D's seed follow-up).

## Global Constraints

- Never output, log or keep a value of any field outside the allow-list: plan and state JSON hold other resources' secrets in plain text.
- Accept both providers: `provider_name` ending in `/hashicorp/vault` (`registry.opentofu.org/...` and `registry.terraform.io/...`).
- Exit codes like `compare`: 0 nothing matched, 1 matched (differences / `--fail-on` hit), 2 couldn't run.
- `--fail-on` choices `widen` (default), `finding`, `change`, `never`. Command name: `lockstep policy review` (decided; proposal open question 1).
- Plain British English in user-facing text, as in the rest of the CLI; `root` and `default` left out of drift like `policy diff` does today.
- Tests: `make test` (backend suite in the `tests` container against the seeded dev Vaults).
- Seed pins stay: OpenTofu 1.13.10 image, `hashicorp/vault` 5.13.0.

## Review Focus

1. **The wrong file:** state JSON given to `--plan` (or a plan to `--tofu-state`) → exit 2, "this is OpenTofu state, not a plan (made with `tofu show -json plan.out`)". Test in Task 1.
2. **Not JSON / empty / truncated file** → exit 2 with the file name and a one-line reason, no traceback. Test in Task 1.
3. **Resources inside modules** (`module.app.vault_policy.x`, nested modules) must be found. Test in Task 1.
4. **Replacements** (`["delete","create"]` or `["create","delete"]`) are one change from before to after, not a deletion plus a creation. Test in Task 2.
5. **A secret value** from a `vault_kv_secret_v2` in the plan must never appear in text, Markdown, JSON output or an error message. Test in Task 3.

---

## File Structure

- Create `backend/src/lockstep/tofu.py` — read `tofu show -json` (plan or state) into allow-listed objects.
- Create `backend/src/lockstep/policy/review.py` — classify plan changes; models for the review result.
- Modify `backend/src/lockstep/cli/policy.py` — `policy review` subcommand, renderers, `--tofu-state` for `policy diff`.
- Modify `backend/src/lockstep/cli/__init__.py:164,478` — `schema policy-review`.
- Create `backend/tests/fixtures/tofu/` — `main.tf`, `make-fixtures.sh`, generated `plan.json`, `state.json`.
- Create `backend/tests/test_tofu.py` — reader, review and CLI tests (no Vault), plus the `--tofu-state` test (dev Vault).
- Modify `dev/seed/tofu/access/auth.tf` — userpass users as `vault_userpass_auth_backend_user`.
- Modify `docs/cli.md`, `CHANGELOG.md`, `TODO.md`.

---

### Task 1: Fixtures and the allow-listed reader (`lockstep/tofu.py`)

**Files:**
- Create: `backend/tests/fixtures/tofu/main.tf`, `backend/tests/fixtures/tofu/make-fixtures.sh`, `backend/tests/fixtures/tofu/plan.json`, `backend/tests/fixtures/tofu/state.json`
- Create: `backend/src/lockstep/tofu.py`
- Test: `backend/tests/test_tofu.py`

**Interfaces:**
- Produces:
  - `class TofuError(ValueError)`
  - `@dataclass(frozen=True) class TofuObject: address: str; type: str; key: str; namespace: str | None; values: dict[str, Any]`
    - `key` is `"policy:<name>"` for `vault_policy`, `"auth/<backend>/role/<role_name>"` for roles.
    - `values`: for `vault_policy` only `name`, `policy`; for roles only `backend`, `role_name` and the keys of `roles.FIELDS[kind]` present in the resource.
  - `@dataclass(frozen=True) class TofuChange: address: str; type: str; key: str; namespace: str | None; actions: tuple[str, ...]; before: TofuObject | None; after: TofuObject | None; unknown: tuple[str, ...]`
  - `ROLE_KINDS: dict[str, str]` — resource type → role kind, the inverse of `roles.TF_RESOURCE`.
  - `def load(path: str) -> tuple[Literal["plan", "state"], dict]`
  - `def read_state(doc: dict) -> list[TofuObject]`
  - `def read_plan(doc: dict) -> tuple[list[TofuChange], dict[str, str]]` (second item: `{"tool_version": ..., "format_version": ...}`)

- [ ] **Step 1: Write the fixture config and generator**

`main.tf`, with `var.changed` (bool) flipping between the "before" and "after" worlds:
- `vault_policy` `widen` (`["read"]` → `["read","update"]`), `narrow` (`["read","update"]` → `["read"]`), `reformat` (same rules, different whitespace and order), `gone` (only before; `count`), `fresh` (only after; `count`), `deny` (`["read"]` → `["deny"]`);
- `module "team"` (local `./team` with one `vault_policy` `team_app`, unchanged);
- `vault_jwt_auth_backend_role` `deploy` on mount `jwt` (bound_claims `{repository = "acme/payments"}` → `{}`), `vault_kubernetes_auth_backend_role` `app` on mount `kubernetes` (service accounts `["app"]` → `["*"]`);
- `vault_kv_secret_v2` `other` with `data_json = jsonencode({ password = "MARKER-SECRET-<before|after>" })`.

`make-fixtures.sh`: runs the seed image's `tofu` on the compose network against `vault-a` (`root-a`): apply with `changed=false`, `tofu show -json > state.json`, `tofu plan -var changed=true -out plan.out`, `tofu show -json plan.out > plan.json`, then `tofu destroy`. Policy names are prefixed `fixture-` so nothing collides with the seed.

- [ ] **Step 2: Generate and commit the fixtures**

Run: `backend/tests/fixtures/tofu/make-fixtures.sh` (with `make up` running)
Expected: `plan.json` and `state.json` written; `grep -c MARKER-SECRET plan.json` ≥ 1 (the leak the reader must ignore).

- [ ] **Step 3: Write the failing reader tests**

```python
FIX = Path(__file__).parent / "fixtures" / "tofu"

def test_reads_policies_and_roles_from_state():
    kind, doc = tofu.load(str(FIX / "state.json"))
    assert kind == "state"
    objs = {o.key: o for o in tofu.read_state(doc)}
    assert "policy:fixture-widen" in objs and "policy:fixture-team-app" in objs   # inside module.team
    assert objs["policy:fixture-team-app"].address.startswith("module.team.")
    assert "auth/jwt/role/fixture-deploy" in objs
    assert set(objs["policy:fixture-widen"].values) == {"name", "policy"}

def test_reads_plan_changes_and_drops_everything_else():
    kind, doc = tofu.load(str(FIX / "plan.json"))
    changes, meta = tofu.read_plan(doc)
    assert kind == "plan" and meta["tool_version"].startswith("1.")
    keys = {c.key for c in changes}
    assert "policy:fixture-widen" in keys and "policy:fixture-team-app" not in keys   # no-op left out
    assert all(c.type in ("vault_policy", *tofu.ROLE_KINDS) for c in changes)
    assert "MARKER-SECRET" not in repr(changes)

def test_terraform_provider_name_is_read_too():   # registry.terraform.io
def test_state_given_as_plan_and_plan_as_state_are_refused():   # TofuError, message names the other kind
def test_not_json_empty_and_unknown_documents_are_refused(tmp_path):   # TofuError naming the file
def test_unknown_policy_text_is_reported():   # synthetic after_unknown {"policy": true} → change.unknown == ("policy",)
```

- [ ] **Step 4: Run them to see them fail**

Run: `podman compose --profile test run --rm --build --no-deps tests pytest -q tests/test_tofu.py`
Expected: FAIL, `ModuleNotFoundError: lockstep.tofu`.

- [ ] **Step 5: Implement `lockstep/tofu.py`**

`load` reads at most 256 MB, raises `TofuError(f"{path}: {reason}")` for unreadable/not-JSON/not-an-object, and classifies: `resource_changes` or `planned_values` present → plan; `values` present and no `resource_changes` → state; else `TofuError("… doesn't look like `tofu show -json` output")`. `read_state` walks `values.root_module.resources` and `child_modules` recursively, `mode == "managed"` only. `read_plan` skips actions `["no-op"]` and `["read"]`; for any entry, check `provider_name.endswith("/hashicorp/vault")` and the type before touching `change`. `unknown` lists only allow-listed fields true in `after_unknown`. Namespace from the resource's `namespace` (empty → `None`).

- [ ] **Step 6: Run the tests to see them pass**

Run: `podman compose --profile test run --rm --build --no-deps tests pytest -q tests/test_tofu.py`
Expected: PASS.

- [ ] **Step 7: Commit**

`git add backend/src/lockstep/tofu.py backend/tests/test_tofu.py backend/tests/fixtures/tofu && git commit -m "OpenTofu: read tofu show -json plans and state, allow-listed"`

---

### Task 2: The review (`lockstep/policy/review.py`)

**Files:**
- Create: `backend/src/lockstep/policy/review.py`
- Test: `backend/tests/test_tofu.py`

**Interfaces:**
- Consumes: `TofuChange`, `TofuObject`, `ROLE_KINDS` (Task 1); `compare_texts` (policy/compare.py); `normalise`, `lint`, `Finding`, `LABELS` (policy/roles.py).
- Produces (pydantic models):
  - `Kind = Literal["widens", "narrows", "mixed", "formatting", "unknown"]`
  - `class PolicyReview: address: str; name: str; namespace: str | None; actions: list[str]; kind: Kind; created: bool; deleted: bool; rules: list[dict]` (the `compare_texts` rules with `change != "same"`)
  - `class RoleReview: address: str; key: str; role_kind: str; actions: list[str]; kind: Kind; fields: list[dict]` (`{"field", "label", "before", "after"}`) `; findings: list[Finding]`
  - `class Review: tool_version: str; policies: list[PolicyReview]; roles: list[RoleReview]; findings: list[str]`
  - `def review(changes: list[TofuChange], meta: dict[str, str]) -> Review`
  - `def fails(r: Review, fail_on: str) -> bool`

- [ ] **Step 1: Write the failing tests** (synthetic `TofuChange`s built with a small helper `ch(type, before, after, actions)`)

```python
def test_capability_gained_widens_and_lost_narrows():   # ["read"]→["read","update"] widens; reverse narrows
def test_formatting_only_is_its_own_kind():   # same rules, other whitespace/order → "formatting", rules == []
def test_deny_added_narrows_and_removed_widens():
def test_extra_fields_changed_is_mixed():   # allowed_parameters changed → "mixed"
def test_created_policy_widens_and_deleted_narrows():   # created=True / deleted=True
def test_replacement_is_one_change():   # actions ("delete","create") with before+after → one PolicyReview, created=deleted=False
def test_unknown_text_is_unknown():
def test_role_losing_bound_claims_widens_with_the_lint_error():
    # jwt before {"bound_claims": {"repository": "acme/payments"}, "role_type": "jwt", ...} after {} →
    # kind == "widens"; any(f.level == "error" and f.field == "bound_claims" for f in r.findings)
def test_role_star_service_account_widens():   # ["app"]→["*"]
def test_role_gaining_a_policy_widens_and_losing_one_narrows():
def test_deleted_policy_still_named_by_a_role_in_the_plan_is_a_finding():
def test_fails_matrix():
    # widen: widens/mixed/unknown → True; narrows/formatting → False
    # finding: any role finding at warn/error or a plan finding → True
    # change: anything but formatting → True; never → False
```

- [ ] **Step 2: Run them to see them fail**

Run: `podman compose --profile test run --rm --build --no-deps tests pytest -q tests/test_tofu.py -k "widen or narrow or formatting or mixed or role or fails or replacement or unknown"`
Expected: FAIL, `ModuleNotFoundError: lockstep.policy.review`.

- [ ] **Step 3: Implement `review()` and `fails()`**

Policy kind from each non-same rule, with `old = set(left or [])`, `new = set(right or [])`:

```text
gain  if ("deny" in old and "deny" not in new and new) or ("deny" not in new and new - old - {"deny"})
loss  if ("deny" in new and "deny" not in old) or (old - new - {"deny"} and "deny" not in new)
extra-fields change (left_extra != right_extra) → both gain and loss ("mixed")
gain only → widens · loss only → narrows · both → mixed · no non-same rules → formatting
```

Creation and deletion: `compare_texts` returns no rules when one side is missing, so build them from `compare.normalise(parse_policy(text))` directly: each path becomes `{"path", "left": None, "right": caps, "change": "right_only"}` for a created policy (`widens`, `created=True`), and the mirror image for a deleted one (`narrows`, `deleted=True`). A text that doesn't parse → `unknown` with the parse error as a finding. Unknown `policy` (in `after_unknown`) → `unknown`, no rules.

Role kind: normalise both sides with `roles.normalise(kind, values)`; `fields` are keys whose normalised values differ, labelled from `LABELS`. Widens if: role created; `token_policies` gained a name; a binding field (`bound_service_account_names`, `bound_service_account_namespaces`, `bound_audiences`, `bound_claims`, `bound_subject`, `audience`, `token_bound_cidrs`, `secret_id_bound_cidrs`) went from set to unset, or gained `"*"`, or gained list entries; `bind_secret_id` went `True`→`False`. Narrows if deleted, or only the reverse. Both → mixed. Findings: `lint(kind, normalise(after))` for non-deleted roles. Plan findings: a deleted policy (no after) named in any after-role's `token_policies`: `"<role key> still names <policy>, which this plan deletes"`.

- [ ] **Step 4: Run the tests to see them pass**

Run: `podman compose --profile test run --rm --build --no-deps tests pytest -q tests/test_tofu.py`
Expected: PASS.

- [ ] **Step 5: Commit**

`git add backend/src/lockstep/policy/review.py backend/tests/test_tofu.py && git commit -m "Policy review: classify OpenTofu plan changes to policies and roles"`

---

### Task 3: `lockstep policy review --plan` (CLI, renderers, schema, docs)

**Files:**
- Modify: `backend/src/lockstep/cli/policy.py` (parser after `diff`, `run()` dispatch, new `run_review_cli`, `render_review_text`, `render_review_markdown`)
- Modify: `backend/src/lockstep/cli/__init__.py:161-164,478` (`policy-review` schema = `Review.model_json_schema()` with `$schema`/`title` like `profile_schema`)
- Modify: `docs/cli.md` (section after `policy diff`), `CHANGELOG.md` (Unreleased → Added)
- Test: `backend/tests/test_tofu.py`

**Interfaces:**
- Consumes: `load`, `read_plan`, `TofuError` (Task 1); `review`, `fails`, `Review` (Task 2).
- Produces:
  - CLI: `lockstep policy review --plan FILE [--fail-on widen|finding|change|never] [--format text|markdown|json] [--out FILE]`
  - `def render_review_text(r: Review, fail_on: str) -> str`, `def render_review_markdown(r: Review, fail_on: str) -> str`

- [ ] **Step 1: Write the failing CLI tests** (against `fixtures/tofu/plan.json`, `capsys`)

```python
def test_cli_review_text(capsys):
    assert main(["policy", "review", "--plan", str(FIX / "plan.json")]) == 1   # widen by default
    out = capsys.readouterr().out
    assert "widens" in out and "fixture-widen" in out
    assert 'path "app-config/data/widen/*"  [read] → [read, update]' in out
    assert "formatting only, same access" in out and "fixture-reformat" in out
    assert "bound_claims" in out or "Bound claims" in out
    assert "Exit 1: access widens (--fail-on widen)." in out

def test_cli_review_fail_on_never_and_formats(tmp_path, capsys):   # --fail-on never → 0; --format json parses and
    # has "policies"; --format markdown --out file writes a file starting "## "
def test_cli_review_never_prints_a_secret(tmp_path, capsys):   # every format, and stderr: "MARKER-SECRET" absent
def test_cli_review_wrong_file_exits_2(capsys):   # --plan state.json → 2, stderr mentions "not a plan"
def test_schema_policy_review(capsys):   # main(["schema","policy-review"]) == 0, '"policies"' in output
```

- [ ] **Step 2: Run them to see them fail**

Run: `podman compose --profile test run --rm --build --no-deps tests pytest -q tests/test_tofu.py -k cli_review`
Expected: FAIL (`invalid choice: 'review'`).

- [ ] **Step 3: Implement the subcommand, renderers and schema**

Text layout as in the proposal's section 2.4: one block per item, kind padded to 9 (`widens   `, `narrows  `, `mixed    `, `format   ` for formatting with `formatting only, same access`, `unknown  ` with `decided at apply`, `changes  ` for roles), the address and the `(name)`/`(key)`, path lines like `policy diff` (`path "<p>"  [a] → [b]`, `—` for none), role field lines `<label>  <before> → <after>`, findings with `⚠`, then a header line `lockstep policy review: N changes in access (<file>, OpenTofu <version>)` first and an `Exit 1: …` / nothing line last. Markdown: `## Vault access changes in this plan`, a table (kind, resource, summary), then details per item in `<details>`. `TofuError` → `CliError` (exit 2).

- [ ] **Step 4: Run the tests to see them pass**

Run: `podman compose --profile test run --rm --build --no-deps tests pytest -q tests/test_tofu.py`
Expected: PASS.

- [ ] **Step 5: Docs and changelog**

`docs/cli.md`: "### Reviewing an OpenTofu plan" with the `tofu plan -out` / `tofu show -json` / `lockstep policy review` lines, the output example, `--fail-on`, formats, exit codes, and "reads only `vault_policy` and Kubernetes/JWT/AppRole role resources; everything else in the plan, secret values included, is skipped". `CHANGELOG.md` Unreleased → **Added**: one bullet.

- [ ] **Step 6: Commit**

`git add backend/src/lockstep/cli/policy.py backend/src/lockstep/cli/__init__.py backend/tests/test_tofu.py docs/cli.md CHANGELOG.md && git commit -m "lockstep policy review --plan: access changes in an OpenTofu plan"`

---

### Task 4: `lockstep policy diff --tofu-state` (drift with *Unmanaged*)

**Files:**
- Modify: `backend/src/lockstep/cli/policy.py` (`diff` parser: `--dir` and `--tofu-state` in a required mutually exclusive group, `--tofu-state` repeatable; `run_diff_cli`)
- Modify: `docs/cli.md`, `CHANGELOG.md`
- Test: `backend/tests/test_tofu.py`

**Interfaces:**
- Consumes: `load`, `read_state`, `TofuError` (Task 1); existing `compare_sets`, `_report_pairs`, `SidePolicies`.
- Produces: `def read_policy_states(paths: list[str], namespace: str | None) -> tuple[dict[str, str | None], dict[str, str], list[str]]` (same shape as `read_policy_dir`).

- [ ] **Step 1: Write the failing test** (dev Vault, like `test_cli_policy_diff_against_a_directory`; a synthetic state JSON written to `tmp_path` with names tagged `t{tag}-`)

```python
def test_cli_policy_diff_against_opentofu_state(two_vaults, vaults, monkeypatch, tmp_path, capsys):
    # Vault: t-same (equal meaning), t-drifted (Vault has update too), t-unmanaged; state: t-same, t-drifted, t-gone
    # state also holds a vault_kv_secret_v2 with "MARKER-SECRET" and a policy in namespace "team-x" (skipped)
    base = ["policy", "diff", "--tofu-state", str(state), "--vault-addr", vaults[0],
            "--ignore", "default", "--ignore", "lockstep-*", "--ignore", "ns-*"]
    assert main(base) == 1
    out = capsys.readouterr().out
    assert f"unmanaged          t{tag}-unmanaged" in out
    assert f"missing from Vault t{tag}-gone" in out
    assert f"different          t{tag}-drifted" in out
    assert "MARKER-SECRET" not in out and "1 policy in another namespace left out" in out
    assert main([*base, "--show-equal"]) == 1 and f"in step            t{tag}-same" in capsys.readouterr().out
    assert main(["policy", "diff", "--tofu-state", str(FIX / "plan.json"), "--vault-addr", vaults[0]]) == 2
```

- [ ] **Step 2: Run it to see it fail**

Run: `podman compose --profile test run --rm --build --no-deps tests pytest -q tests/test_tofu.py -k tofu_state`
Expected: FAIL (`unrecognized arguments: --tofu-state`).

- [ ] **Step 3: Implement**

`read_policy_states`: for each path `load` (state required, else `TofuError` "… is a plan, not state"), `read_state`, keep `vault_policy` objects whose namespace equals the connection's (`--vault-namespace`, `None` for root); count the others into a warning `"<n> polic(y|ies) in another namespace left out"`; the same name from two states → `CliError("Two states manage policy …")`. In `run_diff_cli`, use it when `args.tofu_state`, with labels `{"equal": "in step", "different": "different", "left_only": "missing from Vault", "right_only": "unmanaged", "error": "error"}`; `--files-only` keeps its meaning ("only what the state manages").

- [ ] **Step 4: Run the tests to see them pass**

Run: `podman compose --profile test run --rm --build --no-deps tests pytest -q tests/test_tofu.py tests/test_policies.py -k "diff"`
Expected: PASS (the existing `--dir` test too).

- [ ] **Step 5: Docs and changelog, then commit**

`docs/cli.md`: extend the `policy diff` section with `--tofu-state` (from `tofu show -json`, repeatable, the four statuses, why *unmanaged* matters, namespaces). `CHANGELOG.md` Unreleased → Added.
`git add backend/src/lockstep/cli/policy.py backend/tests/test_tofu.py docs/cli.md CHANGELOG.md && git commit -m "lockstep policy diff --tofu-state: drift against OpenTofu state, with unmanaged policies"`

---

### Task 5: Seed userpass users on `vault_userpass_auth_backend_user`

**Files:**
- Modify: `dev/seed/tofu/access/auth.tf` (both user resources)

**Interfaces:**
- Consumes: provider 5.13.0's `vault_userpass_auth_backend_user` (`mount`, `username`, `password_wo`, `password_wo_version`, `token_policies`, `token_ttl` in seconds, `namespace`).

- [ ] **Step 1: Record the current seeded state**

Run: reset Vaults and seed with the current image, then dump (the before/after dump from PR #180: policies, userpass users, roles, entity, namespaces) for the Vault pair and Vault + OpenBao.
Expected: two JSON dumps.

- [ ] **Step 2: Replace `vault_generic_endpoint.user` and `.namespace_user`**

`password_wo = var.dev_password`, `password_wo_version = 1`, `token_policies` from the locals, svc-ci `token_ttl = 900`; remove the "There's no userpass user resource" comment. `tofu fmt` and `tofu validate` clean.

- [ ] **Step 3: Rebuild the seed, re-seed, dump and diff**

Run: `podman compose build seed`, reset, seed, dump, diff against Step 1.
Expected: no differences in users, policies or roles on either pair; `make test` passes.

- [ ] **Step 4: Commit**

`git add dev/seed/tofu/access/auth.tf && git commit -m "Seed: userpass users as vault_userpass_auth_backend_user with a write-only password"`

---

### Task 6: Wrap up

**Files:**
- Modify: `TODO.md` (both entries: phase 1 done, what's next), `docs/proposals/opentofu-plan-review.md` and `docs/proposals/opentofu-state-and-codify.md` (status line: "phase 1 done")

- [ ] **Step 1: Full checks**

Run: `make test`, `ruff check` on changed Python, `make scan`.
Expected: all pass.

- [ ] **Step 2: Commit, push, open the Gitea PR**

`git add TODO.md docs/proposals/opentofu-*.md docs/superpowers/plans/2026-12-08-opentofu-phase1.md && git commit -m "OpenTofu phase 1: status"`, push `opentofu-phase1`, PR against `main`.

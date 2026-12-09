# OpenTofu plan review, phase 2: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `lockstep policy review --plan` learns what a plan means on a real Vault (secrets whose answers change, who holds each changed policy, policies that won't exist), covers the other things that hand out policies and logins, writes SARIF, and runs from the GitHub Action with a `tofu-plan` input.

**Architecture:** The offline review from phase 1 stays as it is and stays the default. `tofu.py` gets a per-type table instead of its policy/role special cases, so new resource types are rows. `policy/review.py` ranks the new types with the same widens/narrows/mixed vocabulary, reusing `RoleReview`. A new `policy/review_vault.py` adds the Vault context to a finished `Review` (read-only: policies, roles, groups, mounts, secret names). The renderers move out of `cli/policy.py` into `cli/review_report.py`, which also writes SARIF. The Action's `run` gets a review mode that writes `review.md`, `review.sarif` and `review.json`.

**Tech stack:** Python 3.13, FastAPI app code reused from the CLI, pydantic v2, pytest (the dev stack's Vault A for the Vault tests), GitHub composite action.

**Spec:** `docs/proposals/opentofu-plan-review.md` (sections 2–4 and phase 2 of section 6). Phase 1's plan, `docs/superpowers/plans/2026-12-08-opentofu-phase1.md`, describes the code this builds on.

**Branch:** `opentofu-review-phase2` from `main`, in the main checkout (the dev stack runs from it, as for phase 1).

## Global constraints

- **Allow-list.** Only `hashicorp/vault` provider resources of a type in `tofu.TYPES` are read, and only the fields their row lists. Nothing else from a plan reaches any output, log line, error or exception. The fixture's `MARKER-SECRET` must stay absent from every output, in every format, with and without a Vault.
- **Read-only.** With a Vault connection the review reads policies, auth mounts and roles, identity groups, KV v2 mounts and secret names (`list`). It never reads a secret's value. A token with the read-only policy is enough. What it can't read becomes a note, not a failure.
- **Offline by default.** Vault context only when `--vault-addr` or `$LOCKSTEP_VAULT_ADDR` is given. `$VAULT_ADDR` alone, as `tofu` itself uses, never turns it on. This is a ruling: the spec's example passes `--vault-addr "$VAULT_ADDR"` explicitly, and pipelines that set `VAULT_ADDR` for `tofu plan` must not start contacting Vault from an upgrade.
- **Exit codes:** 0 nothing `--fail-on` counts, 1 something it counts, 2 couldn't review (a bad plan, or Vault asked for and unreachable, or login failed).
- Text is plain English in the repo's style: "widens", "narrows", "mixed", "formatting only", "can't judge". No "Vault" in the product name. No internal hosts or local paths in committed files (the patterns `scripts/publish-github.sh` refuses).
- `ruff check backend` is clean for new code. The full suite is green at each task's end: `cd backend && uv run pytest -q`.
- Commits go on the branch only. Stage explicit paths. Every commit ends with the `Co-Authored-By` line.

## Review focus

1. **`VAULT_ADDR` is set for `tofu`, but `--vault-addr` isn't given.** The review stays offline and says nothing about Vault. Test in Task 6.
2. **The token can't see everything:** it can't read some role mounts or identity groups, or list some folders. The review is still written, the gaps are listed as notes, and the exit code follows `--fail-on`, not 2. Tests in Tasks 4 and 5.
3. **A resource in another namespace than the connection's.** That change gets the meaning-only review, with a note naming it. Nothing is read from the wrong namespace. Test in Task 4.
4. **A plan that configures several `vault` providers (aliases).** Lockstep can't tell which Vault each resource is for, so the Vault context is skipped for the whole plan, with a note. Test in Task 6.
5. **A mount larger than `LOCKSTEP_MAX_TREE_SECRETS`.** Counts are labelled "at least" and a note says the tree was cut short. Test in Task 5.

---

### Task 1: The reader learns the other grants and auth methods

**Files:**
- Modify: `backend/src/lockstep/tofu.py`
- Modify: `backend/tests/fixtures/tofu/main.tf`, then regenerate `plan.json` and `state.json` with `make-fixtures.sh` (`make up` first)
- Test: `backend/tests/test_tofu.py`

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) class TypeSpec: kind: str; fields: frozenset[str]; key: Callable[[dict, str], str]`
  - `TYPES: dict[str, TypeSpec]`. The existing three role types keep kinds `kubernetes|jwt|approle` with their current fields (`backend`, `role_name` and `FIELDS[kind]`). `vault_policy` has kind `policy`. The new rows:

    | type | kind | fields | key |
    |---|---|---|---|
    | `vault_identity_group` | `identity-group` | name, type, policies, member_entity_ids, member_group_ids, external_policies | `identity/group/<name>` |
    | `vault_identity_group_policies` | `identity-group-policies` | group_name, group_id, policies, exclusive | `identity/group/<group_name or group_id>` |
    | `vault_userpass_auth_backend_user` | `userpass` | mount, username, token_policies, token_ttl, token_max_ttl, token_period, token_bound_cidrs | `auth/<mount>/users/<username>` |
    | `vault_ldap_auth_backend_group` | `ldap-group` | backend, groupname, policies | `auth/<backend>/groups/<groupname>` |
    | `vault_token_auth_backend_role` | `token-role` | role_name, allowed_policies, allowed_policies_glob, disallowed_policies, disallowed_policies_glob, orphan, renewable, token_policies, token_ttl, token_max_ttl, token_explicit_max_ttl, token_period, path_suffix | `auth/token/roles/<role_name>` |
    | `vault_auth_backend` | `auth-method` | path, type, local, description | `sys/auth/<path or type>` |
    | `vault_jwt_auth_backend` | `auth-method` | path, type, local, description, bound_issuer, oidc_discovery_url, jwks_url, oidc_client_id, default_role | `sys/auth/<path or "jwt">` |

    Fields come from the `hashicorp/vault` 5.13.0 schema (`tofu providers schema -json`, checked while writing this plan). The key's missing parts fall back to the resource address, as `_key` does today. Leading and trailing `/` are stripped from mounts and paths.
  - `ROLE_KINDS` stays (the three role types) for `policy/review.py`. New: `GRANT_KINDS = {"identity-group", "identity-group-policies", "userpass", "ldap-group", "token-role"}` and `AUTH_KIND = "auth-method"`.
  - `TofuObject` and `TofuChange` are unchanged. `TofuChange` gains `provider_key: str | None` (the entry's `provider_config_key` from `configuration`, if any), which Task 6 uses.
  - `vault_providers(doc: dict) -> int`: how many `vault` provider configurations the plan's `configuration.provider_config` declares (an alias counts as one more).
- Consumes: nothing new.

- [ ] **Step 1: Extend the fixture.** Add these to `main.tf`, changed by `var.changed`:
  - an `vault_auth_backend` `fixture-userpass` (type userpass), with a `vault_userpass_auth_backend_user` `fixture-alice` on it whose `token_policies` gain `fixture-widen` when changed. Use a `password_wo` from a variable.
  - a `vault_identity_group` `fixture-ops` whose `policies` gain `fixture-narrow`;
  - a `vault_token_auth_backend_role` `fixture-ci` whose `allowed_policies` gain `fixture-fresh`;
  - a `vault_auth_backend` `fixture-gone-auth` (type approle) with `count = var.changed ? 0 : 1`.

  Leave out `vault_ldap_auth_backend_group`, because it needs an LDAP server to apply. Task 2 tests it with a synthetic change. Then run `backend/tests/fixtures/tofu/make-fixtures.sh`.
  Expected: `wrote plan.json and state.json`; `grep -c MARKER-SECRET backend/tests/fixtures/tofu/plan.json` ≥ 1, so the marker is still there to be kept out.

- [ ] **Step 2: Write the failing tests.**

```python
def test_reads_grants_and_auth_methods_from_the_plan():
    changes, _ = tofu.read_plan(_doc("plan.json"))
    by = {c.key: c for c in changes}
    assert by["auth/fixture-userpass/users/fixture-alice"].after.values["token_policies"] == ["fixture-widen"]
    assert "password_wo" not in by["auth/fixture-userpass/users/fixture-alice"].after.values
    assert by["identity/group/fixture-ops"].type == "vault_identity_group"
    assert "fixture-fresh" in by["auth/token/roles/fixture-ci"].after.values["allowed_policies"]
    assert by["sys/auth/fixture-gone-auth"].actions == ("delete",)

def test_every_type_keeps_only_its_listed_fields():
    for c in tofu.read_plan(_doc("plan.json"))[0]:
        for o in (c.before, c.after):
            if o:
                assert set(o.values) <= tofu.TYPES[c.type].fields

def test_jwt_auth_backend_drops_its_client_secret():
    doc = _plan([_rc("vault_jwt_auth_backend.gh", "vault_jwt_auth_backend", None,
                     {"path": "jwt", "type": "jwt", "oidc_client_secret": "MARKER-SECRET",
                      "bound_issuer": "https://token.actions.githubusercontent.com"})])
    (c,), _ = tofu.read_plan(doc)
    assert c.key == "sys/auth/jwt" and "oidc_client_secret" not in c.after.values

def test_counts_vault_provider_configurations():
    assert tofu.vault_providers(_doc("plan.json")) == 1
    doc = {**_doc("plan.json"), "configuration": {"provider_config": {
        "vault": {"name": "vault"}, "vault.prod": {"name": "vault", "alias": "prod"}}}}
    assert tofu.vault_providers(doc) == 2
```

  `_plan` and `_rc` are small builders added next to `_state` and `_res`, making `{"format_version": "1.2", "resource_changes": [...]}` and one entry with `change: {actions, before, after}`. `actions` is `["create"]` when before is `None`, `["delete"]` when after is `None`, and `["update"]` otherwise.

- [ ] **Step 3: Run them.** `cd backend && uv run pytest tests/test_tofu.py -q -k "grants or listed_fields or client_secret or provider_configurations"`
  Expected: 4 failed (KeyError or AttributeError: there is no `TYPES` yet).

- [ ] **Step 4: Implement.** In `tofu.py`, replace `_known`, `_allowed` and `_key` with lookups in `TYPES`, and add `vault_providers`. Fill `provider_key` from the plan's `configuration.root_module.resources[].provider_config_key`, matched by address. Leave it `None` when absent, including resources in modules.

- [ ] **Step 5: Run the whole file.** `uv run pytest tests/test_tofu.py -q`
  Expected: all pass, the phase 1 tests included. The phase 1 plan's counts change only where the new fixture resources appear. Update those assertions, and nothing else.

- [ ] **Step 6: Commit** `tofu.py`, `test_tofu.py`, the fixture `main.tf`, `plan.json` and `state.json`: "OpenTofu reader: grants and auth methods as table rows".

---

### Task 2: Ranking the new types, and phase 1's deferred namespace minor

**Files:**
- Modify: `backend/src/lockstep/policy/review.py`
- Test: `backend/tests/test_tofu.py`

**Interfaces:**
- Consumes: `TYPES`, `GRANT_KINDS` and `AUTH_KIND` from Task 1.
- Produces:
  - `RoleReview.role_kind` now also takes `identity-group`, `identity-group-policies`, `userpass`, `ldap-group`, `token-role` and `auth-method`. The new kinds are reviewed by `_review_grant(c: TofuChange) -> RoleReview`.
  - `POLICY_FIELD: dict[str, str]` maps each grant kind to the field holding the policies it grants: `token_policies` for `userpass` and `token-role`, `policies` for the rest.
  - `granted(c: TofuChange) -> set[str]`: the policies a role or grant change hands out after the plan. `policies_of` covers the three role kinds, `POLICY_FIELD` the grants, and auth methods return nothing. Task 4 uses this.
  - `Review.notes: list[str] = []`: lines worth reading that never fail a check, whatever `--fail-on` is. The first one, from the spec's "across the plan" list, is `<policy> is created and granted in this plan (<holder keys>)`. Task 6 renders the notes in every format, after the findings.

- [ ] **Step 1: Write the failing tests.** Use the phase 1 helpers `ch` and `role`. Add a `grant(type_, values)` helper that builds a `TofuObject` with `TYPES[type_].key`.

```python
def test_grants_rank_by_the_policies_they_hand_out():
    g = lambda pols: grant("vault_identity_group", {"name": "ops", "policies": pols})
    assert one_role(ch(g(["a"]), g(["a", "b"]))).kind == "widens"
    assert one_role(ch(g(["a", "b"]), g(["a"]))).kind == "narrows"
    assert one_role(ch(g(["a"]), g(["b"]))).kind == "mixed"
    assert one_role(ch(None, g(["a"]), ("create",))).kind == "widens"

def test_more_group_members_widen():
    g = lambda m: grant("vault_identity_group", {"name": "ops", "policies": ["a"], "member_entity_ids": m})
    assert one_role(ch(g(["e1"]), g(["e1", "e2"]))).kind == "widens"

def test_token_role_ranking():
    t = lambda **kw: grant("vault_token_auth_backend_role", {"role_name": "ci", **kw})
    assert one_role(ch(t(allowed_policies=["a"]), t(allowed_policies=["a", "b"]))).kind == "widens"
    assert one_role(ch(t(allowed_policies=["a"]), t(allowed_policies=[]))).kind == "widens"   # no limit any more
    assert one_role(ch(t(disallowed_policies=["root-ish"]), t(disallowed_policies=[]))).kind == "widens"
    assert one_role(ch(t(orphan=False), t(orphan=True))).kind == "widens"
    assert one_role(ch(t(token_period=0), t(token_period=3600))).kind == "widens"

def test_auth_methods():
    a = lambda **kw: grant("vault_jwt_auth_backend", {"path": "jwt", "type": "jwt", **kw})
    assert one_role(ch(None, a(), ("create",))).kind == "widens"
    assert one_role(ch(a(), None, ("delete",))).kind == "narrows"
    r = one_role(ch(a(oidc_discovery_url="https://a.example"), a(oidc_discovery_url="https://b.example")))
    assert r.kind == "mixed" and any("now trusts https://b.example" in f.message for f in r.findings)
    assert one_role(ch(a(bound_issuer="https://a.example"), a())).kind == "widens"
    assert one_role(ch(a(description="x"), a(description="y"))).kind == "formatting"

def test_ldap_group_from_a_synthetic_change():
    g = lambda pols: grant("vault_ldap_auth_backend_group", {"backend": "ldap", "groupname": "dev", "policies": pols})
    r = one_role(ch(g(["a"]), g(["a", "b"])))
    assert r.key == "auth/ldap/groups/dev" and r.kind == "widens"

def test_deleted_policy_finding_respects_namespaces():   # phase 1's deferred minor
    gone = ch(pol("p", P("read")), None, ("delete",))
    gone = dataclasses.replace(gone, namespace="team-a")
    holder = ch(None, role("jwt", {"token_policies": ["p"]}), ("create",))   # no namespace: the provider's
    assert not rv.review([gone, holder], {}).findings

def test_created_and_granted_is_a_note_not_a_finding():
    new = ch(None, pol("fresh", P("read")), ("create",))
    holder = ch(None, role("jwt", {"token_policies": ["fresh"]}, name="gh"), ("create",))
    r = rv.review([new, holder], {})
    assert r.notes == ["fresh is created and granted in this plan (auth/jwt/role/gh)"]
    assert not rv.fails(r, "finding")
```

  `one_role(change)` returns `rv.review([change], {}).roles[0]`.

- [ ] **Step 2: Run them.** `uv run pytest tests/test_tofu.py -q -k "grants_rank or members or token_role or auth_methods or ldap_group or respects_namespaces or created_and_granted"`
  Expected: 7 failed.

- [ ] **Step 3: Implement `_review_grant`, `granted` and `POLICY_FIELD`.** Rules:
  - The policy field: names added widen, names removed narrow.
  - `member_entity_ids`, `member_group_ids`, `allowed_policies` and `allowed_policies_glob` follow phase 1's `BINDINGS` rule. More values widen and fewer narrow; from some values to none widens, because no limit is wider; from none to some narrows. Exception: for the member fields, none means no members, so none to some widens. Pin the member-field exception with the test above.
  - `disallowed_*` is the reverse: removing values widens.
  - `orphan` and `renewable`: false to true widens.
  - `LIFETIMES` (a new `path_suffix` doesn't count) is ranked as in phase 1. `token_bound_cidrs` follows the `BINDINGS` rule.
  - `external_policies`, `exclusive` and `type` changes are mixed.
  - Auth methods: create widens and delete narrows. A change of `type`, `oidc_discovery_url`, `jwks_url`, `bound_issuer` (to another value) or `oidc_client_id` is mixed, with the finding `sys/auth/<path> now trusts <new value>` (level `warn`). Removing `bound_issuer` widens. A change to `description` only is formatting. Any field not ranked above is mixed, as in phase 1.
  - `Review.notes`: for each policy the plan creates, the holders in the plan that grant it after the plan give the note above, with holder keys sorted.
  - Fix the namespace minor: in `review()`, a deleted policy only counts against holders in the same namespace. Compare `c.namespace or None` on both sides.

- [ ] **Step 4: Run the whole file.** `uv run pytest tests/test_tofu.py -q`
  Expected: all pass.

- [ ] **Step 5: Commit** `review.py` and `test_tofu.py`: "Policy review: grants, token roles and auth methods".

---

### Task 3: Renderers in their own module, `-o` outputs and SARIF

**Files:**
- Create: `backend/src/lockstep/cli/review_report.py`. It takes `KIND_LABEL`, `FAIL_REASON`, `_val`, `_caps`, `_review_items`, `render_review_text` and `render_review_markdown` from `cli/policy.py`, and adds `render_review_sarif`.
- Modify: `backend/src/lockstep/cli/policy.py` (imports, and the new `-o` option)
- Test: `backend/tests/test_tofu.py`

**Interfaces:**
- Produces:
  - `review_items(r: Review) -> list[Item]`, where `Item = NamedTuple(kind: str, address: str, lines: list[str])`. The address is carried, not re-parsed: this is phase 1's deferred Markdown minor.
  - `render(r: Review, fmt: Literal["text", "markdown", "json", "sarif"], fail_on: str, source: str) -> str`
  - `format_for_path(path: str) -> str`: `.md` and `.markdown` give markdown, `.sarif` sarif, `.json` json, anything else text.
  - `review -o FILE`, repeatable: one review, written to each file in the format its suffix gives. `--format`/`--out` stay and still write one output.
  - `--format` also takes `sarif`.
- SARIF shape (2.1.0, like `formats.sarif`):
  - **Rules:** `access/widens`, `access/mixed`, `access/unknown`, `access/narrows` and `finding`.
  - **One result per item that isn't formatting-only,** and one per finding. A role finding's result uses rule `finding`.
  - **Level:** `error` when the item is what makes `fails(r, fail_on)` true (for `widen`: widens, mixed and unknown; for `finding`: findings; for `change`: any). Otherwise `warning` for widens, mixed and unknown, and `note` for narrows.
  - **Location:** `physicalLocation.artifactLocation.uri` = the plan's file name, with `uriBaseId: "PLAN"` and a region at line 1. A plan has no lines, and GitHub code scanning needs a physical location. `logicalLocations: [{fullyQualifiedName: address, kind: "resource"}]`.
  - `partialFingerprints.lockstepFinding/v1` = sha256 of `[address, ruleId, message]`.
  - `automationDetails.id` = `lockstep/policy-review/`.

- [ ] **Step 1: Write the failing tests.**

```python
def test_sarif_one_result_per_change_and_finding(tmp_path):
    out = tmp_path / "r.sarif"
    assert main(["policy", "review", "--plan", str(FIX / "plan.json"), "-o", str(out)]) == 1
    doc = json.loads(out.read_text())
    res = doc["runs"][0]["results"]
    assert {r["ruleId"] for r in res} >= {"access/widens", "access/narrows", "finding"}
    widen = next(r for r in res if r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "vault_policy.widen")
    assert widen["level"] == "error"
    assert all(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "plan.json" for r in res)
    assert "MARKER-SECRET" not in out.read_text()

def test_several_outputs_from_one_review(tmp_path):
    outs = [tmp_path / n for n in ("r.md", "r.sarif", "r.json", "r.txt")]
    main(["policy", "review", "--plan", str(FIX / "plan.json"), *sum((["-o", str(o)] for o in outs), [])])
    assert outs[0].read_text().startswith("## Vault access changes")
    assert json.loads(outs[2].read_text())["fails"] is True
    assert outs[3].read_text().startswith("lockstep policy review:")

def test_markdown_keeps_addresses_with_spaces_and_pipes():
    r = rv.review([ch(pol("p", P("read")), pol("p", P("read, update")), address='vault_policy.x["a b|c"]')], {})
    md = review_report.render(r, "markdown", "widen", "plan.json")
    assert '`vault_policy.x["a b\\|c"]`' in md
```

  The `ch` helper gains an `address=` keyword if it lacks one.

- [ ] **Step 2: Run them.** `uv run pytest tests/test_tofu.py -q -k "sarif or several_outputs or spaces_and_pipes"`
  Expected: 3 failed (`-o` isn't an option yet; the import fails).

- [ ] **Step 3: Implement.** Move the code as listed, without changing behaviour. In the Markdown table, escape `|` in addresses as `\|`. Add the SARIF writer and `-o`. `run_review_cli` builds the review once and writes each output.

- [ ] **Step 4: Run the whole suite.** `uv run pytest -q`
  Expected: green.

- [ ] **Step 5: Commit** `review_report.py`, `policy.py` and `test_tofu.py`: "Policy review: SARIF, several outputs, renderers in their own module".

---

### Task 4: Vault context, part 1: who's affected and policies that won't exist

**Files:**
- Create: `backend/src/lockstep/policy/review_vault.py`
- Modify: `backend/src/lockstep/api/roles.py` (move the body of `granting` into a reusable function; the endpoint's output stays the same)
- Modify: `backend/src/lockstep/policy/review.py` (model fields)
- Test: `backend/tests/test_tofu.py`, plus the existing `/api/roles/granting` tests, unchanged

**Interfaces:**
- Consumes: `granted(c)` from Task 2. `auth_mounts`, `read_roles`, `normalise`, `policies_of` (api/roles). `read_groups` (api/identity). `VaultClient.policy_names()`.
- Produces:
  - In `api/roles.py`: `async def holders(v: VaultClient) -> tuple[dict[str, list[str]], list[str]]`, returning (policy → holders, notes). A holder is a key in the reader's style (`auth/<mount>/role/<name>` or `identity/group/<name>`). The notes are what couldn't be read (`auth/<mount>: can't list roles`, `identity groups: <missing>`). `granting` calls it and reshapes its result into today's response.
  - In `review.py`:
    - `PolicyReview.granted_by: list[str] = []`.
    - `class VaultContext(BaseModel)` with `addr: str`, `namespace: str | None`, `product: str`, `version: str | None` and `notes: list[str]`.
    - `Review.vault: VaultContext | None = None`.
  - In `review_vault.py`: `async def add_vault_context(r: Review, changes: list[TofuChange], v: VaultClient, *, addr: str, namespace: str | None, mounts: list[str], max_secrets: int) -> None`. It fills `granted_by`, the missing-policy findings and `r.vault`. Task 5 adds secrets to the same function.
- Rules:
  - **Holders:**
    - Vault's holders, plus the plan's own role and grant changes that hand the policy out after the plan, are written `<key> (this plan)`.
    - Holders the plan deletes are dropped.
    - Sorted, with this plan's holders first.
    - The `default` policy is never looked up: every token has it. Its line reads `every token`.
  - **Missing policies.** For each role or grant change with an after state, each name in `granted(c)` that's in neither Vault's policies nor the plan's created policies, or that the plan deletes, gives the finding `<key> names <p>, which won't exist after this plan`. Phase 1's deleted-policy finding is folded into this one, so there's no duplicate line. `default` and `root` are skipped. A token that can't list policies gives a note, not findings.
  - **Namespaces.** A change whose `namespace` is set and differs from the connection's gets no Vault context. Instead it gets a note: `<address>: in namespace <ns>, not <connection's>: meaning only`.
  - **Coverage note,** always present with a Vault: `who's affected covers Kubernetes, JWT/OIDC and AppRole roles and identity groups; userpass users, LDAP groups, token roles and entities in Vault aren't looked up`. Holders of those kinds that are in the plan are still listed.

- [ ] **Step 1: Write the failing tests.** They run against the dev stack's Vault A (the `vaults` fixture). Use the `vault_a_policies` fixture's `put`, and a role written with `httpx` and removed afterwards.

```python
@pytest.mark.asyncio
async def test_who_holds_a_changed_policy(vaults, vault_a_policies):
    tag, put = vault_a_policies
    put(f"rv-{tag}", P("read"))
    with role_on_vault_a("kubernetes", f"rv-{tag}-app", token_policies=[f"rv-{tag}"]):
        changes = [ch(pol(f"rv-{tag}", P("read")), pol(f"rv-{tag}", P("read, update"))),
                   ch(None, role("jwt", {"token_policies": [f"rv-{tag}", f"nope-{tag}"]}, name=f"rv-{tag}-gh"), ("create",))]
        r = rv.review(changes, {})
        async with vault_a_client() as v:
            await add_vault_context(r, changes, v, addr=vaults[0], namespace=None, mounts=[], max_secrets=5000)
    assert r.policies[0].granted_by == [f"auth/jwt/role/rv-{tag}-gh (this plan)", f"auth/kubernetes/role/rv-{tag}-app"]
    assert any(f"names nope-{tag}, which won't exist" in f for f in r.findings)
    assert r.vault.product and any("aren't looked up" in n for n in r.vault.notes)

@pytest.mark.asyncio
async def test_other_namespace_stays_meaning_only(vaults, vault_a_policies):
    c = dataclasses.replace(ch(pol("x", P("read")), pol("x", P("read, update"))), namespace="team-z")
    r = rv.review([c], {})
    async with vault_a_client() as v:
        await add_vault_context(r, [c], v, addr=vaults[0], namespace=None, mounts=[], max_secrets=5000)
    assert r.policies[0].granted_by == [] and any("team-z" in n and "meaning only" in n for n in r.vault.notes)

@pytest.mark.asyncio
async def test_a_token_that_cannot_read_roles_gets_notes(vaults, limited_token):
    ...   # a token whose policy only reads sys/policies/acl: the review completes, and notes name the unreadable mounts
```

  `role_on_vault_a`, `vault_a_client` and `limited_token` are fixtures or context managers in the test file. The limited token is a child token of root-a with a policy granting only `read`/`list` on `sys/policies/acl*`. It's revoked afterwards.

- [ ] **Step 2: Run them.** `uv run pytest tests/test_tofu.py -q -k "who_holds or meaning_only or cannot_read_roles"`
  Expected: 3 failed (ImportError for `add_vault_context`).

- [ ] **Step 3: Implement** `holders`, the model fields and `add_vault_context`, without secrets. Every Vault call catches `VaultError`: `denied` errors and 404s become notes, and anything else is re-raised for the CLI to report as exit 2.

- [ ] **Step 4: Run the whole suite, `/api/roles/granting` tests included.** `uv run pytest -q`
  Expected: green.

- [ ] **Step 5: Commit** `review_vault.py`, `review.py`, `api/roles.py` and `test_tofu.py`: "Policy review: who holds each changed policy, and policies that won't exist".

---

### Task 5: Vault context, part 2: what changes on real secrets

**Files:**
- Modify: `backend/src/lockstep/policy/review_vault.py` and `backend/src/lockstep/policy/review.py`
- Test: `backend/tests/test_tofu.py`

**Interfaces:**
- Consumes: `explain(policies, mount, secrets, behaviour)` and `COLUMNS` (policy/explain.py), `parse_policy` (policy/hcl.py), `behaviour_for` (wherever `api/policies.py` imports it from), `VaultClient.kv_tree`, `list_kv2_mounts`, `describe_mount` and `server_info`, and `review._glob`.
- Produces:
  - `class SecretEffect(BaseModel)` with `mount: str`, `column: str` (a `COLUMNS` id), `label: str`, `gained: int`, `lost: int`, `examples: list[str]` (at most 10 paths, gained first, sorted) and `at_least: bool` (the tree was cut short).
  - `PolicyReview.secrets: list[SecretEffect] = []`. A column with no change is left out.
- Rules:
  - **Which policies:** those of kind widens, narrows or mixed, including created and deleted ones (before or after is empty). Formatting-only and unknown are skipped.
  - **Which mounts:**
    - `--mount` values, if given (repeatable). One that isn't KV v2 gives a note, not exit 2.
    - Otherwise the KV v2 mounts from `list_kv2_mounts()` that a changed rule's path touches. A mount touches if the path starts with `<mount>/`, or if `_glob(path)` fully matches `<mount>/data/x` or `<mount>/metadata/x`.
    - At most 10 mounts per policy, with a note when there are more.
  - **Counting:**
    - Per mount, `kv_tree(mount, "", max_secrets)` is read once and shared across policies.
    - For each policy, compare `explain([before], ...)` with `explain([after], ...)` cell by cell.
    - `gained` counts the secrets whose cell goes from not allowed to allowed, and `lost` the reverse. The policy is explained on its own: the review shows what this policy's change does, not a token's total access.
    - The behaviour comes from `server_info()`.
    - Folders the tree couldn't list, and a truncated tree, give notes, and `at_least=True` when truncated.
  - **Values:** values are never read. `kv_tree` lists names only.

- [ ] **Step 1: Write the failing tests** against Vault A's seeded `app-config` mount, which has `payments/db`, `payments/api` and the other paths `dev/seed/seed.py` writes.

```python
@pytest.mark.asyncio
async def test_secrets_whose_answers_change(vaults, vault_a_policies):
    tag, put = vault_a_policies
    before, after = P("read", "app-config/data/payments/*"), P("read, update", "app-config/data/payments/*")
    c = ch(pol(f"rv-{tag}", before), pol(f"rv-{tag}", after))
    r = rv.review([c], {})
    async with vault_a_client() as v:
        await add_vault_context(r, [c], v, addr=vaults[0], namespace=None, mounts=[], max_secrets=5000)
        direct = await explain_on(v, "app-config", after)   # Explain run directly, for the expected count
    write = next(s for s in r.policies[0].secrets if s.column == "write")
    assert write.mount == "app-config" and write.gained == direct.count_allowed("write") and write.lost == 0
    assert "payments/db" in write.examples and len(write.examples) <= 10
    assert not any(s.column == "read" for s in r.policies[0].secrets)   # read didn't change

@pytest.mark.asyncio
async def test_cut_short_tree_says_at_least(vaults, vault_a_policies):
    c = ch(pol("x", P("read", "app-config/data/*")), pol("x", P("read, update", "app-config/data/*")))
    r = rv.review([c], {})
    async with vault_a_client() as v:
        await add_vault_context(r, [c], v, addr=vaults[0], namespace=None, mounts=["app-config"], max_secrets=1)
    assert all(s.at_least for s in r.policies[0].secrets) and any("cut short" in n for n in r.vault.notes)

@pytest.mark.asyncio
async def test_not_a_kv2_mount_is_a_note(vaults):
    c = ch(pol("x", P("read")), pol("x", P("read, update")))
    r = rv.review([c], {})
    async with vault_a_client() as v:
        await add_vault_context(r, [c], v, addr=vaults[0], namespace=None, mounts=["sys"], max_secrets=10)
    assert any("sys" in n and "KV v2" in n for n in r.vault.notes)
```

  `explain_on(v, mount, text)` is a test helper. It runs `explain([parse_policy(text)], mount, (await v.kv_tree(mount)).secrets)` and returns an object whose `count_allowed(col)` counts rows with `cells[col]["ok"]`.

- [ ] **Step 2: Run them.** `uv run pytest tests/test_tofu.py -q -k "answers_change or at_least or kv2_mount"`
  Expected: 3 failed.

- [ ] **Step 3: Implement** as specified, in `add_vault_context`.

- [ ] **Step 4: Run the whole file.** `uv run pytest tests/test_tofu.py -q`
  Expected: green.

- [ ] **Step 5: Commit**: "Policy review: what a change does on real secrets".

---

### Task 6: The CLI's Vault options, and the output

**Files:**
- Modify: `backend/src/lockstep/cli/policy.py` (the `review` parser and `run_review_cli`, which becomes async) and `backend/src/lockstep/cli/review_report.py` (lines for secrets, holders and the Vault notes)
- Test: `backend/tests/test_tofu.py`

**Interfaces:**
- Consumes: `add_side_args(r, "vault", locations=False)` and `add_tls_args(r)`, `resolve_targets`, `connect` and `revoke` (cli/connect.py), `add_vault_context` (Tasks 4 and 5), and `tofu.vault_providers` (Task 1).
- Produces:
  - `review --mount MOUNT`, repeatable, with the help text "KV v2 mount to count secrets on (default: the mounts the changed paths touch)".
  - The `review` description loses "No Vault connection." and gains "With --vault-addr, also what it changes on real secrets and who holds each policy (read-only)."
  - Text lines under a policy, in the spec's section 2.4 style:
    - `on app-config: write gained on 14 secrets (payments/api, payments/db, …)`, with `at least 14` when cut short and `lost` for losses;
    - `granted by: auth/kubernetes/role/payments, auth/jwt/role/gh-deploy (this plan)`, or `granted by: nothing in Vault or this plan`.
  - A footer line `Vault: <addr> (<product> <version>)`, then `· <note>` per note.
  - In Markdown, the same lines inside each item's `<details>`, and the notes as a list under a `Vault` line. SARIF results append the `on …` and `granted by` lines to their message text. JSON carries the new model fields as they are.
- Rules:
  - The Vault context runs when `--vault-addr` or `$LOCKSTEP_VAULT_ADDR` is set. Check that before calling `resolve_targets`, which otherwise falls back to `$VAULT_ADDR`.
  - With more than one `vault` provider configuration, skip the context. Add the note `this plan configures <n> Vault providers (aliases), so --vault-addr can't tell which resources it's for: meaning only`. The meaning-only review still runs, and the exit code follows `--fail-on`.
  - A Vault that can't be reached, a failed login, or a non-denied Vault error is a `CliError`, exit 2. Revoke the token afterwards, as `policy diff` does.

- [ ] **Step 1: Write the failing tests.**

```python
def test_review_stays_offline_with_only_vault_addr(monkeypatch, capsys):
    monkeypatch.setenv("VAULT_ADDR", "http://127.0.0.1:1")   # nothing listens there
    monkeypatch.delenv("LOCKSTEP_VAULT_ADDR", raising=False)
    assert main(["policy", "review", "--plan", str(FIX / "plan.json")]) == 1
    assert "Vault:" not in capsys.readouterr().out

def test_review_unreachable_vault_exits_2(capsys):
    assert main(["policy", "review", "--plan", str(FIX / "plan.json"), "--vault-addr", "http://127.0.0.1:1"]) == 2

def test_review_against_vault_a(vaults, vault_a_policies, capsys):
    rc = main(["policy", "review", "--plan", str(FIX / "plan.json"), "--vault-addr", vaults[0], "--mount", "app-config"])
    out = capsys.readouterr().out
    assert rc == 1 and "Vault: " + vaults[0] in out and "granted by:" in out
    assert "MARKER-SECRET" not in out

def test_several_vault_providers_skip_the_context(tmp_path, vaults, vault_a_policies, capsys):
    doc = json.loads((FIX / "plan.json").read_text())
    doc.setdefault("configuration", {})["provider_config"] = {"vault": {"name": "vault"},
                                                              "vault.prod": {"name": "vault", "alias": "prod"}}
    (tmp_path / "p.json").write_text(json.dumps(doc))
    assert main(["policy", "review", "--plan", str(tmp_path / "p.json"), "--vault-addr", vaults[0]]) == 1
    assert "2 Vault providers" in capsys.readouterr().out

def test_marker_never_appears_with_vault_in_any_format(vaults, vault_a_policies, tmp_path):
    outs = [tmp_path / n for n in ("r.md", "r.sarif", "r.json", "r.txt")]
    main(["policy", "review", "--plan", str(FIX / "plan.json"), "--vault-addr", vaults[0],
          *sum((["-o", str(o)] for o in outs), [])])
    assert all("MARKER-SECRET" not in o.read_text() for o in outs)
```

- [ ] **Step 2: Run them.** `uv run pytest tests/test_tofu.py -q -k "offline or unreachable or against_vault_a or several_vault or any_format"`
  Expected: 4 failed. `test_review_stays_offline_with_only_vault_addr` may already pass: it's the guard for Review focus 1, so leave it as written.

- [ ] **Step 3: Implement** the options, the async `run_review_cli` and the renderer lines.

- [ ] **Step 4: Run the whole suite and ruff.** `uv run pytest -q && uv run ruff check src tests`
  Expected: green; ruff reports nothing new (the four pre-existing findings on `main` stay as they are).

- [ ] **Step 5: Commit**: "lockstep policy review --vault-addr: secrets and holders, in every format".

---

### Task 7: The GitHub Action's `tofu-plan` input

**Files:**
- Modify: `backend/src/lockstep/cli/github_action.py`, `action.yml` and `.github/workflows/action-selftest.yml`
- Test: `backend/tests/test_github_action.py` (or the existing action test file: find it with `grep -rl github_action backend/tests`)

**Interfaces:**
- Produces:
  - New inputs:
    - `tofu-plan`: the path to `tofu show -json` output. When set, the action reviews the plan instead of comparing.
    - `vault-addr`: the Vault for the review, falling back to `left-addr`. Without either, the review is meaning only.
    - `namespace`, falling back to `left-namespace`.
  - Existing inputs, reused: `mount` (one mount for `--mount`), `fail-on` (passed to `review --fail-on`; its description gains the review's values), the auth inputs and `ca-cert`.
  - `build_review(report_dir: Path) -> tuple[list[str], dict[str, str]]`: the `policy review` arguments, with `-o review.md -o review.sarif -o review.json`, and the login environment as `LOCKSTEP_VAULT_JWT` or `LOCKSTEP_VAULT_TOKEN`. It reuses `build`'s auth handling, moved into `_login_env(prefix: str) -> tuple[list[str], dict[str, str]]`, which both call.
  - Step outputs in both modes: `sarif-file` and `comment-file` (paths), and `comment-key`. For a review that's `check_key("tofu-plan", plan path, "", "")`. `new` is the number of review items that fail the check.
  - `action.yml`: the Upload SARIF step uses `${{ steps.compare.outputs.sarif-file }}`, and the comment step gets `INPUT_COMMENT_FILE: ${{ steps.compare.outputs.comment-file }}`. `comment()` reads `INPUT_COMMENT_FILE`, falling back to `drift.md`. The Result step's messages say "check" rather than "drift", for both modes.
  - The self-test gets a job, `plan-review`, using `uses: ./`. Pin the actions it uses to the same refs the file already uses.
    - **Vault:** one Vault dev service, seeded like the existing job with an `app-config` mount, `payments/db` and the JWT role `ci`.
    - **Policies in Vault:** `fixture-widen` and `fixture-narrow`, written with their "before" text from `backend/tests/fixtures/tofu/main.tf`.
    - **Run:** the action with `tofu-plan: backend/tests/fixtures/tofu/plan.json`, `vault-addr`, `mount: app-config`, `role: ci` and `fail-on-drift: "false"`.
    - **Checks:** `exit-code` is `1`; `review.sarif` has a result with ruleId `access/widens`; the job summary contains `widens`; and on a pull request, the comment exists.
    - **Triggers:** add `backend/src/lockstep/tofu.py`, `backend/src/lockstep/policy/review*.py` and `backend/src/lockstep/cli/review_report.py` to the workflow's `paths`.
    - **Ruling:** the job uses the committed fixture plan rather than running OpenTofu. That keeps it free of downloads, and the fixture is real `tofu show -json` output.

- [ ] **Step 1: Write the failing tests.**

```python
def test_build_review_arguments(monkeypatch, tmp_path):
    monkeypatch.setenv("INPUT_TOFU_PLAN", "plan.json")
    monkeypatch.setenv("INPUT_VAULT_ADDR", "https://vault.example")
    monkeypatch.setenv("INPUT_MOUNT", "app-config")
    monkeypatch.setenv("INPUT_AUTH", "token")
    monkeypatch.setenv("INPUT_LEFT_TOKEN", "t0k")
    args, env = github_action.build_review(tmp_path)
    assert args[:4] == ["policy", "review", "--plan", "plan.json"]
    assert ["--vault-addr", "https://vault.example"] == args[args.index("--vault-addr"):args.index("--vault-addr") + 2]
    assert ["--mount", "app-config"] == args[args.index("--mount"):args.index("--mount") + 2]
    assert env == {"LOCKSTEP_VAULT_TOKEN": "t0k"} and "t0k" not in args

def test_review_without_vault_is_meaning_only(monkeypatch, tmp_path):
    monkeypatch.setenv("INPUT_TOFU_PLAN", "plan.json")
    args, env = github_action.build_review(tmp_path)
    assert "--vault-addr" not in args and env == {}

def test_run_in_review_mode_writes_outputs(monkeypatch, tmp_path):
    out = tmp_path / "gh_output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("INPUT_TOFU_PLAN", str(FIX / "plan.json"))
    monkeypatch.setenv("INPUT_REPORT_DIR", str(tmp_path / "rep"))
    assert github_action.run() == 0
    o = dict(line.split("=", 1) for line in out.read_text().splitlines())
    assert o["exit-code"] == "1" and o["sarif-file"].endswith("review.sarif") and o["comment-file"].endswith("review.md")
    assert "MARKER-SECRET" not in (tmp_path / "rep" / "review.md").read_text()
```

  `FIX` is the fixture directory, as in `test_tofu.py`.

- [ ] **Step 2: Run them.** Expected: 3 failed.

- [ ] **Step 3: Implement** `github_action.py`, `action.yml` and the self-test job.

- [ ] **Step 4: Run the whole suite, and lint the workflow YAML.**
  Run: `uv run pytest -q && uv run python -c "import yaml; [yaml.safe_load(open(f)) for f in ('../action.yml', '../.github/workflows/action-selftest.yml')]"`
  Expected: green, and no YAML error. The self-test job itself only runs on GitHub, after the next publish. Say so in the final report.

- [ ] **Step 5: Commit**: "GitHub Action: tofu-plan input reviews an OpenTofu plan".

---

### Task 8: Documentation and status

**Files:**
- Modify:
  - `docs/cli.md` (the `policy review` section);
  - the Action's documentation (find where its inputs are listed: `grep -rln "fail-on-drift" docs README.md`);
  - `CHANGELOG.md` (Unreleased: Added);
  - `TODO.md` (phase 2: checked; phase 3 still open);
  - `docs/proposals/opentofu-plan-review.md` (the status line: "phases 1 and 2 done", plus what phase 2 left out: `--vault-for` and holders of the newer kinds looked up in Vault).

- [ ] **Step 1: Write the docs.**
  - **`docs/cli.md`:** `--vault-addr`, `--mount`, `-o`, the SARIF format, the offline-by-default rule, the notes, what "who's affected" covers, and the several-providers rule. Use a real example output from Task 6's test run against Vault A, trimmed.
  - **The Action's docs:** a `tofu-plan` example workflow (plan, show, review) with `permissions: id-token: write, security-events: write, pull-requests: write`.
  - **The changelog:** one entry per user-visible addition.

- [ ] **Step 2: Check the docs.**
  Run: `PUBLISH_DRY_RUN=1 scripts/publish-github.sh <remote> <name> <email>` (its internal-address check), or the same `git grep` it runs
  Expected: nothing.
  Then run `scripts/build-site.sh`, if the docs pages are generated from these files.
  Expected: it exits 0.

- [ ] **Step 3: Commit** the docs: "Docs: policy review with a Vault, SARIF, the Action's tofu-plan input".

---

## Not in this phase

These are listed so they aren't mistaken for gaps:
- `--vault-for ALIAS=ADDR` for plans with several Vault providers. They get the meaning-only review, with a note.
- Looking up userpass users, LDAP groups, token roles and entities *in Vault* as holders. Ones in the plan are listed; the note says what isn't covered.
- The web UI (phase 3).
- Reading `vault_policy_document` data source inputs.

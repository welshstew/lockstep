# Proposal: reviewing the access changes in an OpenTofu plan

**Status:** phases 1 to 3 done (`lockstep policy review --plan`, `--vault-addr`, SARIF, the Action's `tofu-plan`; the web UI's **Review an OpenTofu plan**); from phase 2, `--vault-for` and looking up userpass users, LDAP groups, token roles and entities in Vault as holders are left for later · **Written:** 2026-12-08 · **Owner:** unassigned

Teams that manage Vault with OpenTofu (or Terraform) change policies and auth roles through pull requests. The reviewer sees `tofu plan`: a text diff of a policy's HCL, and a list of role fields that change. That answers "what text changes". It doesn't answer the question that matters: **who can now do what, on which secrets?** A whitespace change and a real widening look much the same, and nothing says which secrets a new `update` reaches, or which workloads hold the policy.

Lockstep already answers that question for live Vaults. It compares policies by meaning (`policy/compare.py`), explains what they allow on every secret of a mount with Vault's own matching rules (`policy/explain.py`, `policy/acl.py`), reads auth roles in plain terms with findings (`policy/roles.py`), and knows which roles and groups grant a policy. This proposal points the same engine at an OpenTofu plan: **`lockstep policy review`** reads `tofu show -json` output and reports the change in access, for a pull request comment or a CI gate.

It's written to be revisited later: the design, the choices still open, and the pros and cons. Its companion, [opentofu-state-and-codify.md](opentofu-state-and-codify.md), covers drift against OpenTofu state, generating OpenTofu from a Vault's configuration, and knowing which objects OpenTofu owns.

---

## 1. Goals and non-goals

**Goals**
- From a saved plan, say in plain terms what changes in **access**: capabilities gained and lost per path, per policy, and which changes only touch formatting.
- With a read-only connection to the Vault the plan targets, say what that means **on real secrets** ("`payments-app` gains update on 14 secrets under `app-config/payments/`") and **who is affected** (the roles and groups that grant the policy).
- Flag risky results with the findings Lockstep already has, on the state *after* the plan: risky grants (`sudo`, `sys/`, `*`, `destroy`), a JWT role nothing ties to a workload, `*` service accounts, roles naming policies that won't exist.
- Fit pull request review: a Markdown comment (the GitHub Action already posts and updates one), SARIF, JSON, and exit codes for a gate.
- Work the same for OpenTofu and Terraform plans (they share the JSON format), and for Vault and OpenBao.

**Non-goals**
- Running `tofu plan` or `tofu apply`, or holding OpenTofu credentials. The pipeline makes the plan; Lockstep only reads it.
- A general policy engine for plans (OPA/conftest, Sentinel). Those check rules about attributes. Lockstep's value is Vault-exact meaning: what a policy allows, on which secrets, for whom.
- Reviewing secret values. KV secrets in a plan are ignored completely (section 4).

---

## 2. How it would work

### 2.1 In the pipeline

```sh
tofu plan -out plan.out
tofu show -json plan.out > plan.json        # the documented, stable JSON format

# Meaning only, no Vault needed:
lockstep policy review --plan plan.json

# With what it means on real secrets, and who holds each policy (a read-only token is enough):
lockstep policy review --plan plan.json --vault-addr "$VAULT_ADDR" --mount app-config \
    --format markdown --out review.md --fail-on widen
```

The GitHub Action gets a `tofu-plan` input that runs the review instead of a compare and posts the result as its pull request comment, logging in with the job's OIDC token as it does today.

### 2.2 What it reads from the plan

A real `tofu show -json` plan (OpenTofu 1.13.10, `format_version` 1.2) has a `resource_changes` list. Each entry has an `address`, a `type`, a `provider_name` (`registry.opentofu.org/hashicorp/vault`, or the Terraform registry's), and a `change` with `actions` (`create`, `update`, `delete`, or both for a replacement), `before` and `after` values, and `after_unknown` for values only known at apply time.

Lockstep reads only entries from the `hashicorp/vault` provider whose type it knows, and only the fields it needs:

| Resource type | What Lockstep uses |
|---|---|
| `vault_policy` | `name`, `policy`, `namespace` |
| `vault_kubernetes_auth_backend_role`, `vault_jwt_auth_backend_role`, `vault_approle_auth_backend_role` | `backend`, `role_name`, the role's fields (through the existing `normalise` in `policy/roles.py`, which already maps these resources for the admin bundle) |
| `vault_identity_group`, `vault_identity_group_policies` | name, `policies`, type |
| `vault_userpass_auth_backend_user`, `vault_ldap_auth_backend_group`, `vault_token_auth_backend_role` | name, `token_policies` / `policies` (phase 2) |
| `vault_auth_backend`, `vault_jwt_auth_backend` | an auth method enabled, disabled or repointed (phase 2) |

Every other entry is skipped after reading its `type`. That matters, because a plan holds **other resources' secret values in plain text**: in a test plan with a policy, a JWT role and a `vault_kv_secret_v2`, the secret's value appeared four times in the JSON, although OpenTofu marks it as sensitive (section 4).

A policy whose text is in `after_unknown` (built from a value only known at apply) can't be reviewed. It's reported as *decided at apply*, and `--fail-on` decides whether that fails the check.

### 2.3 What it works out

For each **policy** that changes:
1. **Meaning diff.** `before.policy` and `after.policy` go through the existing meaning-aware comparison: rules on the same path added up, `deny` winning. The result is per path: capabilities gained, capabilities lost, or *formatting only*. Creation compares with nothing, and deletion with nothing after.
2. **Classification:** *widens* (anything gained), *narrows* (only lost), *mixed*, or *formatting only*. A plan whose policy changes are all formatting can say so plainly, so reviewers can skip it.
3. **On real secrets** (with `--vault-addr` and `--mount`): Explain runs on the mount with the policy before and after, and the review counts the secrets whose see-names, read, write, delete, destroy or history answer changes. It names up to ten of them (paths only, never values). Without `--mount`, each KV v2 mount the changed paths touch is found from `sys/mounts`.
4. **Who's affected:** the roles and identity groups that grant the policy, both those in Vault now ("Which roles grant policy…", `/api/roles/granting`) and those the plan creates or changes. Example: *granted by `auth/kubernetes/role/payments` (service account `payments/payments`) and the JWT role `gh-deploy`*.

For each **role** that changes:
1. The field diff, defaults left out, durations readable, as in **Compare across Vaults** for roles.
2. The existing findings, run on the *after* state: no bound claims, `*` for service accounts or namespaces, no audience, plain-HTTP redirect URIs, long-lived tokens, AppRole without secret ID limits.
3. Policies the role names that won't exist after the plan: in neither the plan's policies nor Vault's, less the ones the plan deletes.

Across the plan: a deleted policy that roles outside the plan still name; a policy created and granted in the same plan (normal, but worth one line).

### 2.4 What you get back

```text
lockstep policy review: 3 changes in access (plan.json, OpenTofu 1.13.10)

widens   vault_policy.payments_app  (payments-app)
           path "app-config/data/payments/*"  [read] → [read, update]
           on app-config: update on 14 secrets (payments/api, payments/db, …)
           granted by: auth/kubernetes/role/payments (payments/payments), auth/jwt/role/gh-deploy

changes  vault_jwt_auth_backend_role.deploy  (auth/jwt/role/gh-deploy)
           bound_claims  {repository: acme/payments} → (none)
           ⚠ nothing ties this role to a workload: any token from the issuer with audience "vault" can log in

format   vault_policy.readonly  (lockstep-readonly)  formatting only, same access

Exit 1: access widens (--fail-on widen).
```

- **Formats:** text (above), Markdown for the pull request comment, SARIF (one result per finding, with the resource address as the location, since a plan has no file and line numbers), JSON (`lockstep schema policy-review`).
- **Exit codes,** like `compare`: 0 no change in access, 1 a change that matches `--fail-on`, 2 couldn't review (bad plan, Vault unreachable when asked for). `--fail-on` takes `widen` (the default), `finding`, `change` or `never`.

---

## 3. Which Vault a plan is for

A plan doesn't say where Vault is when the provider takes its address from the environment (`VAULT_ADDR`), which is common: the test plan's `configuration.provider_config` held only the provider's name and version constraint. So the address comes from Lockstep's usual `--vault-*` options, or the Action's inputs.

- **Namespaces:** a resource's own `namespace` wins; otherwise `--vault-namespace`.
- **Several Vaults in one plan** (provider aliases): `configuration.root_module.resources[].provider_config_key` says which alias each resource uses. `--vault-for ALIAS=ADDR` maps aliases to Vaults; resources whose alias has no Vault get the meaning-only review.
- **Modules:** addresses include the module path (`module.payments.vault_policy.app`), and the review shows them as they are.

---

## 4. Security and safety

- **The plan file is sensitive.** It holds the values of every sensitive attribute in plain text, Vault secrets included. Lockstep never stores it, logs it, sends it anywhere, or echoes any field it didn't ask for. It reads `type` and `provider_name` first and only parses the allow-listed types. Fields whose names look secret are dropped through the same `sensitive()` check the Configuration tab uses, as a second guard.
- **Read-only.** With a Vault connection, the review reads policies, roles, mounts and secret names (with `list`), never secret values. A token with the existing read-only policy is enough.
- **The web UI works differently** (phase 3). Uploading a plan to the server would send every secret in it there. The browser picks out the allow-listed resources itself (the list comes from the server) and uploads only those, so other values never leave the reviewer's machine.

---

## 5. Pros and cons

**For**
- Answers the question reviewers actually have about Vault access changes, in the place they review them, with Vault-exact matching that generic plan checkers don't have.
- Almost all of the engine exists: meaning-aware compare, Explain, role findings, "which roles grant", report formats, the Action's pull request comment. The new parts are the plan reader and the review report.
- Makes formatting-only changes cheap to review, and real widenings hard to miss.
- Useful without any Vault connection, so it can run on every plan, even where CI has no access to Vault.

**Against**
- **Plan JSON is a moving target in its details.** The format is versioned and documented, but providers change resource fields between major versions (`hashicorp/vault` 4 → 5). Each supported type needs tests against real plans from the provider versions Lockstep claims.
- **Reaching Vault from CI** for the on-secrets part means a read-only token for the pipeline. Many teams have one for `tofu plan` already; some won't want a second tool to hold it.
- **Coverage is partial on purpose.** Policies reach people through roles, groups, entities, token roles and userpass users. Phase 1 covers policies and the common roles. "Who's affected" will miss whatever isn't covered, and has to say so.
- **Overlap with OPA/Sentinel:** teams with those may expect to write the rules there. The review's findings are opinionated defaults; `--fail-on` keeps the gate simple rather than offering a rule language.

---

## 6. Possible phases

1. **CLI, meaning only:** the plan reader for `vault_policy` and the three role types, meaning diff, classification, role field diff and findings on the after state, text/JSON/Markdown, exit codes. No Vault connection.
2. **On real secrets and who's affected:** `--vault-addr`/`--mount`, Explain before and after, granting roles and groups, missing policies. SARIF. The Action's `tofu-plan` input and pull request comment. Identity groups, userpass users, LDAP groups, token roles, auth methods.
3. **Web UI:** **Policies → Review an OpenTofu plan…**, with the browser picking out the allow-listed resources before anything is uploaded, and the review shown with the Explain grid.

## 7. How to test it

- **Real plans as fixtures,** made in CI from the dev seed's own OpenTofu (`dev/seed/tofu/access`): change a policy in a few ways (widen, narrow, reformat, rename), change a role (drop bound claims, add `*`), delete a policy a role uses. Save `tofu show -json` from OpenTofu and from Terraform, for each supported provider major version.
- **Golden tests** on the review output for each fixture; a test that a plan holding a `vault_kv_secret_v2` with a marker value never lets the marker reach any output, log line or error.
- **Against the dev stack:** the on-secrets counts checked against Explain run directly on the same policies, on Vault and on OpenBao.
- **Action:** the self-test workflow gets a job that makes a plan and checks the comment.

## 8. Open questions

- **The command's name.** `lockstep policy review` sits with the other policy commands, but the review covers roles too, and later perhaps mounts. `lockstep review` or `lockstep tofu review` are the alternatives. ("Plan" alone would clash with Lockstep's own sync and access plans.)
- **Pre-rendered policies.** Policies built with the `vault_policy_document` data source are usually known at plan time, but not always. Is *decided at apply* good enough, or should Lockstep also read the data source's inputs?
- **HCP Terraform / OpenTofu runners:** their plan JSON can be downloaded through their APIs. Is a documented `curl` step enough, or worth an integration?
- **Default for `--fail-on`:** `widen` blocks anything that grants more, which is often intended. Is `finding` a better default, with `widen` reported but not failing?

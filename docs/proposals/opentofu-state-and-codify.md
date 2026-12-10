# Proposal: Lockstep alongside OpenTofu-managed Vaults (state drift, codify, ownership)

**Status:** phases 1 (`policy diff --tofu-state`, the seed's userpass users), 2 (`LOCKSTEP_MANAGED_BY`) and 3 (codify and `config compare --tofu-state`), part D, and phase 4 (ownership from state, system settings), done · **Written:** 2026-12-08 · **Owner:** unassigned

Many teams manage Vault's configuration with OpenTofu or Terraform: policies, auth methods and roles, secrets engines and their roles. Lockstep already produces OpenTofu for policies and roles (the admin bundle in `policy/bundle.py`), and `lockstep policy diff --dir` compares policy files in Git with a live Vault. What Lockstep can't do yet is **read** OpenTofu, or produce it for anything beyond policies and roles. This proposal covers four connected pieces:

- **A. Drift against OpenTofu state,** including what exists in Vault that nothing in OpenTofu manages.
- **B. Ownership-aware writes:** knowing which objects OpenTofu owns, so Lockstep doesn't write changes the next `tofu apply` reverts.
- **C. Codify a Vault's configuration** as OpenTofu with `import` blocks, from what the Configuration tab already reads.
- **D. Values out of state** in Lockstep's own snippets (done, PR #184), and what's left of it.

A and B share one new part, a reader for OpenTofu state (section 1). C and D are about what Lockstep writes. Reviewing a *plan's* access changes is a separate proposal: [opentofu-plan-review.md](opentofu-plan-review.md).

It's written to be revisited later: the design, the choices still open, and the pros and cons.

---

## 1. Goals and non-goals

**Goals**
- Tell a team, read-only, where a Vault and its OpenTofu disagree, by meaning rather than text, **and** what lives in Vault outside OpenTofu altogether. `tofu plan` can only report the first, and only noisily.
- Stop Lockstep's own writes from silently fighting OpenTofu, per object rather than with today's all-or-nothing `LOCKSTEP_POLICY_APPLY=off`.
- Give teams a clean way to bring a hand-built Vault under OpenTofu: generated resources and `import` blocks whose first `tofu plan` shows no changes.
- Never put secret values into OpenTofu state through anything Lockstep generates.

**Non-goals**
- Managing state, running `tofu apply`, or holding OpenTofu backend credentials.
- KV secret values in OpenTofu. Comparing, syncing and exporting values stays in Lockstep, where they never touch disk unencrypted; OpenTofu is for configuration and access.
- A Lockstep OpenTofu provider. The CLI and its exit codes already fit pipelines.

---

## 2. The shared part: reading OpenTofu state

**Input: `tofu show -json`, not the state file.** The JSON output is documented and stable (`format_version`, then `values.root_module.resources[]` and `child_modules`, each resource with `address`, `mode`, `type`, `provider_name` and `values`). It also works however the state is stored: remote backends, and OpenTofu's state encryption (1.7+), which Lockstep shouldn't have to know about. The pipeline or an admin runs `tofu show -json > state.json`; Lockstep reads the file.

**Allow-listed types only.** As with plans, state JSON holds other resources' secret values in plain text (a test state with a `vault_kv_secret_v2` held its value, although `sensitive_values` marks the field). Lockstep reads `type` and `provider_name` first, parses only the resource types below, and drops fields whose names look secret with the Configuration tab's `sensitive()` check.

**Each resource becomes the object key Lockstep already uses,** so it lines up with what Lockstep reads from Vault:

| Resource types | Object key | Compared like |
|---|---|---|
| `vault_policy` | `policy:<name>` | Policies → Compare across Vaults (by meaning) |
| `vault_kubernetes_auth_backend_role`, `vault_jwt_auth_backend_role`, `vault_approle_auth_backend_role` | `auth/<mount>/role/<name>` | role compare, defaults left out |
| `vault_mount` | `sys/mounts/<path>` | Configuration → secrets engines (type, tuning, options) |
| `vault_auth_backend`, `vault_jwt_auth_backend`, `vault_kubernetes_auth_backend_config` | `sys/auth/<path>` (+ its config) | Configuration → auth methods |
| `vault_pki_secret_backend_role`, `vault_database_secret_backend_role`, `vault_transit_secret_backend_key`, … | `<mount>/roles/<name>`, … | Configuration → engine roles and keys |
| `vault_password_policy`, `vault_audit`, `vault_quota_rate_limit`, `vault_identity_group`, … | the system-settings keys | Configuration → system settings |

The phase 1 set is policies and the three role types, which Lockstep already maps for the admin bundle (`TF_RESOURCE` in `policy/roles.py`). The others follow the Configuration tab's coverage. Namespaces come from each resource's `namespace`, or from the provider's.

---

## 3. A: drift against OpenTofu state

```sh
tofu show -json > state.json
lockstep policy diff --tofu-state state.json --vault-addr https://vault-prod --ignore default
lockstep config compare --tofu-state state.json --vault-addr https://vault-prod --format sarif
```

Each object gets one of:

| Status | Means |
|---|---|
| *In step* | Vault matches state in meaning; *formatting differs* where only the text does |
| *Different* | managed, but Vault differs: someone changed it outside OpenTofu |
| *Missing from Vault* | managed, but gone from Vault: deleted outside OpenTofu |
| *Unmanaged* | in Vault, but no resource in this state manages it |

*Unmanaged* is what `tofu plan` can never show: the click-ops policy, the test role left behind, the auth method someone enabled by hand. Built-in objects (`root`, `default`, `sys/`, `token/`, `cubbyhole/`, `identity/`) are left out, and `--ignore` takes names and patterns. Several states (one per team or workspace) can be given at once, so an object managed in any of them isn't *Unmanaged*.

**Built** for policies and what codify covers. `config compare` writes SARIF, JUnit, Markdown and JSON and takes a baseline; `policy diff` doesn't yet, and waivers and the chart's CronJob aren't wired up.

The plan was to reuse the drift tooling as it is: report formats (SARIF, JUnit, Markdown), baselines and expiring waivers for accepted drift, exit codes, the chart's CronJob and Pushgateway gauges. `lockstep policy diff --dir` stays, for teams that keep plain policy files rather than OpenTofu.

**Why not just `tofu plan -refresh-only`?** It needs the backend and provider credentials with write rights in most setups, it reports attribute noise (key order, defaults, formatting) as drift, and it has nothing to say about unmanaged objects. Lockstep needs only a read-only Vault token and the state JSON.

---

## 4. B: ownership-aware writes

Today `LOCKSTEP_POLICY_APPLY=off` turns off every policy and role write where OpenTofu owns *some* of them. Instead, Lockstep would know which objects are managed, and act per object:

- **Where the list comes from,** in two steps:
  1. **Patterns** (first, no state needed): `LOCKSTEP_MANAGED_BY` (chart value `managedBy`), such as `{"opentofu": ["policy:payments-*", "auth/kubernetes/role/*", "sys/mounts/pki*"]}`, per preset or for all.
  2. **State** (built, as `managed_state`, with `lockstep config managed` to reduce it to names first): a `tofu show -json` file the pipeline publishes after each apply, mounted into the pod (a ConfigMap, or a file synced from object storage), read with the allow list of section 2. Lockstep notices when the file changes.
- **What happens on a managed object:**
  - the write review marks it *managed by OpenTofu: the next apply reverts this*;
  - the preset decides: `warn` (write anyway, after the warning), or `block` (no direct write);
  - either way, the review offers **Download as OpenTofu change**: the bundle generator's resources and `import` blocks for exactly what was being written, to put in a pull request. **Save as access plan** stays available.
- **Where it applies:** Policies (write, copy across Vaults, delete), Roles (write, delete), and Configuration's **Copy to the other side** (tuning and engine roles).

`LOCKSTEP_POLICY_APPLY=off` keeps its meaning for installations that want no writes at all.

---

## 5. C: codify a Vault's configuration

**Built** as `lockstep config codify` and **Configuration → Download as OpenTofu**, for the types in phase 3. Settled while building it: one file per kind; OpenTofu or Terraform 1.11 or newer, with no older mode; and secret variables default to null, which is what keeps the first plan empty. Left out because the provider can't import them exactly, or because they could carry a secret: database connections with an inline password or a plugin other than PostgreSQL, MySQL, SQL Server and MongoDB, imported Transit keys, and JWT methods with `jwks_pairs` or provider credentials.

The Configuration tab already reads, normalises and drops defaults for secrets engines (type, tuning, options), auth methods and their configuration, engine roles and keys, and system settings, with secret fields set aside. **Download as OpenTofu…** would turn one side, or a selection, into OpenTofu, extending today's bundle:

- **Resources** for each object: `vault_mount` (with KV `options`), `vault_auth_backend` with `tune`, `vault_jwt_auth_backend`, `vault_kubernetes_auth_backend_config`, the engine role resources (PKI, database, SSH, Transit keys, LDAP secrets…), password policies, quotas, audit devices, identity groups; plus the policies and roles the bundle makes today.
- **`import` blocks** for everything, with the IDs the provider expects, so the first `tofu apply` adopts rather than creates.
- **Secret fields as write-only inputs.** Fields Lockstep never reads (a database connection's password, a JWT method's `oidc_client_secret`, a Kubernetes reviewer JWT) become ephemeral, sensitive variables fed to the provider's write-only arguments where it has them (`*_wo` with `*_wo_version`, as in part D). Where the provider has no write-only form, a variable is still used and the README says that value will be stored in state.
- **Defaults left out,** using the defaults table the Configuration compare already has, so the generated code is short and reads like code someone wrote.
- **The acceptance test is a zero-change plan:** for each supported object type, generate from a Vault, `tofu init`, `tofu plan`, and expect *No changes*. A type that can't reach that isn't offered.

Compared with `tofu plan -generate-config-out` (which writes configuration for `import` blocks), Lockstep's output knows Vault's defaults and which fields are secret, groups objects the way people think of them (an engine with its roles), and covers the whole Vault from one read instead of needing every import ID written by hand first.

Related: in **Compare across Vaults** and **Copy to the other side**, an OpenTofu change for the *target* Vault, for teams whose target is managed.

---

## 6. D: values out of OpenTofu state (done)

**Done in PR #184:** Browse → Snippets no longer writes values with `data_json`, which kept every value in state in plain text. The write snippet passes values through ephemeral, sensitive variables into the write-only `data_json_wo` (with `data_json_wo_version`), and a new read snippet uses the `vault_kv_secret_v2` ephemeral resource. It was tested against the dev Vault with OpenTofu 1.13.10: the values reached Vault, and the state file held none of them.

Still to do, small:
- **The same rule everywhere Lockstep writes OpenTofu:** the bundle's roles (an AppRole's secret ID is never part of it, and should stay so), and part C's secret fields.
- **The dev seed:** `dev/seed/tofu/access` writes userpass users with `vault_generic_endpoint`, because the comment there says there's no userpass user resource. `hashicorp/vault` 5.10 added `vault_userpass_auth_backend_user` (with a write-only password), so the seed can use it.

---

## 7. Pros and cons

**For**
- **Unmanaged objects** are a gap every OpenTofu-managed Vault has, and the one `tofu plan` can't close. Lockstep already lists everything, so this is mostly matching.
- **Builds on what's there:** meaning-aware compare, the Configuration tab's readers and defaults tables, the drift tooling, the bundle generator.
- **Ownership replaces a blunt switch:** teams that manage half their Vault with OpenTofu keep Lockstep's writes for the other half, and get an OpenTofu change instead of a write for the managed half.
- **Codify** is the on-ramp teams ask for: from a hand-built dev Vault to OpenTofu in one download, with a zero-change plan as proof.

**Against**
- **Getting state to Lockstep** is the awkward part. CLI users can pass a file, but the server needs a state JSON published to it after each apply, which is one more thing for a pipeline to do. Patterns (section 4) avoid it, at the cost of being kept by hand.
- **Provider coverage is wide and keeps moving:** the `hashicorp/vault` provider has hundreds of resource types and changes between major versions. Each type Lockstep maps needs fixtures and the zero-change test, per supported provider major.
- **Codify's zero-change bar is high:** fields the provider computes, defaults that differ between Vault versions, OpenBao's differences. Some types will need per-version handling, or won't be offered.
- **The state JSON is sensitive,** like the plan JSON, and a mounted copy on the server is one more secret to protect, although Lockstep only parses the allow-listed parts.

---

## 8. Possible phases

1. **Read state, CLI drift:** the state reader for policies and the three role types; `policy diff --tofu-state` with *Unmanaged*; formats, baselines, exit codes. The seed's userpass users move to `vault_userpass_auth_backend_user` (part D).
2. **Ownership by pattern:** `LOCKSTEP_MANAGED_BY`, the *managed* mark and `warn`/`block` in the write reviews, and **Download as OpenTofu change** for policies and roles.
3. **Codify, first types:** mounts with tuning, auth methods with tuning, and PKI, database and Transit roles and keys, with `import` blocks and the zero-change test. `config compare --tofu-state` for the same types.
4. **Server-side state and the rest:** ownership from a mounted state file, and system settings (password policies, quotas, audit devices, identity groups) in drift and codify.

## 9. How to test it

- **The dev seed is the fixture.** `dev/seed/tofu/access` already manages the dev Vaults' policies and roles. Apply it, run `tofu show -json`, and check the drift result is all *In step*. Then change a policy by hand (*Different*), delete one (*Missing from Vault*), and add one outside OpenTofu (*Unmanaged*).
- **Codify round trip:** generate OpenTofu from the seeded dev Vault, apply it to a fresh Vault, run Lockstep's Configuration compare between the two, and expect no differences. Also generate and plan against the same Vault, and expect *No changes*. On Vault, OpenBao and Vault Enterprise, as the seed already runs on all three.
- **No values:** state fixtures with a marker value in a `vault_kv_secret_v2` and in a database connection's password; the marker must not reach any output, log or generated file.
- **Ownership:** browser tests that a managed policy shows the mark, that `block` stops the write, and that the download holds the right resource and `import` block.

## 10. Open questions

- **How should the server get state?** A mounted file is simple but needs the pipeline's help. Reading a remote backend directly (S3, GCS, HTTP) is convenient but means backend credentials in Lockstep, and doesn't work with state encryption. Is a mounted file enough?
- **Several workspaces:** should each state be labelled (team, workspace) in drift reports and the *managed* mark, so people know where to make the change?
- **Codify layout:** one file per kind (`mounts.tf`, `auth.tf`, `roles.tf`), or one module per engine? And should variables for secret fields be grouped into one `secrets.auto.tfvars` template?
- **Terraform and OpenTofu differences:** write-only arguments and ephemeral resources need OpenTofu 1.11+ or Terraform 1.11+. Should codify offer an older-compatible mode, with plain sensitive variables and a warning?

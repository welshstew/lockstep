# TODO

Open items left over from the proposals in [docs/proposals](docs/proposals/). Each says where it came from. Finished work is in the [CHANGELOG](CHANGELOG.md).

## Promotion and governance

From [promotion-governance.md](docs/proposals/promotion-governance.md).

- [x] **Approvals for access plans and undo plans**, and a preset's `approvals` covering policy and role writes from the Policies tab.
- [x] **Undo plans for Browse edits and imports.**
- [x] **Approver groups and more than one approver:** up to 5 approvals from different people, and approver policies (granted through Vault groups).
- [x] **`audience` in the UI:** **Only for** when saving a sync or access plan, with the known server names suggested.
- [x] **Require one kind of export protection:** `LOCKSTEP_EXPORT_PROTECTION` and a preset's `export_protection` (key, passphrase, age, teams).

## Continuous drift

From [continuous-drift.md](docs/proposals/continuous-drift.md).

- [x] **Try the GitHub Action on real GitHub:** `welshstew/lockstep@v0.12.0` passed its first real run on 2026-11-27 (`action-selftest` workflow: OIDC login, signed baseline, SARIF upload, an edited baseline refused). The pull request comment works too (2026-12-02, a throwaway pull request): one comment, updated in place by a second run, with no values.
- [x] **Sign drift baselines** (and waivers) with the plan key: `--sign`, `baseline sign`, `waivers sign`, `--require-signed`.
- [ ] **Scheduling inside the app** (phase 7). It was skipped: the chart's `driftCheck` CronJob and CI cover scheduled checks.

## Vault Enterprise and the dev stack

- [x] **Licence expiry** ([vault-enterprise.md](docs/proposals/vault-enterprise.md)): a Licence row in the configuration overview and the CLI, tested against Vault Enterprise 2.2.2 with `make test-enterprise`. Namespaces are tested there too.
- [x] **Move the dev stack to Vault 2.x** ([vault-2-dev-stack.md](docs/proposals/vault-2-dev-stack.md)): 2.2.2, with `vault-legacy` (1.21.4) for the 1.x matcher rules. The screenshots follow in their own PR.

## Ideas, not started

- [ ] **Vault export** ([vault-export.md](docs/proposals/vault-export.md)). Every KV mount, optionally across child namespaces, in one encrypted file, with labels and mount settings; import previews by mount and can create missing KV mounts.
  - [x] Phase 1: the CLI: `export --all-mounts`/globs/`--namespaces`, `import` with `--create-mounts` and mount/namespace maps.
  - [x] Phase 2: the web UI: Export & import tab, `/api/vault-exports/*` and `/api/vault-import/*`.
- [ ] **Connection probes** ([connection-probes.md](docs/proposals/connection-probes.md)). Check that database, LDAP and HTTP credentials stored in Vault still work.
- [ ] **Review an OpenTofu plan's access changes** ([opentofu-plan-review.md](docs/proposals/opentofu-plan-review.md)).
  - [x] Phase 1: `lockstep policy review --plan`, meaning only (policies and Kubernetes/JWT/AppRole roles), text/Markdown/JSON, `--fail-on`.
  - [x] Phase 2: on real secrets and who's affected (`--vault-addr`/`--mount`), SARIF, the Action's `tofu-plan` input, more resource types. Left for later: `--vault-for ALIAS=ADDR`; userpass users, LDAP groups, token roles and entities looked up in Vault as holders.
  - [x] Phase 3: the web UI (Policies → Review an OpenTofu plan), with the plan filtered in the browser before upload.
- [ ] **Lockstep alongside OpenTofu-managed Vaults** ([opentofu-state-and-codify.md](docs/proposals/opentofu-state-and-codify.md)).
  - [x] Part D: snippets without values in state (#184); the dev seed's userpass users on `vault_userpass_auth_backend_user` with a write-only password.
  - [x] Phase 1: `lockstep policy diff --tofu-state`, with *unmanaged* policies.
  - [x] Phase 2: ownership by pattern (`LOCKSTEP_MANAGED_BY`) and **Download as OpenTofu change** in the write reviews.
  - [x] Phase 3, codify: mounts, auth methods, policies, roles, PKI, database and Transit with `import` blocks (`make codify-check` proves the zero-change plan).
  - [x] Phase 3, the rest: `config compare --tofu-state` for the same types.
  - [x] Phase 4: ownership from a mounted state file.
  - [x] Phase 4, the rest: system settings in drift and codify.

# Policies and roles as HCL and a script

Status: built, 2026-12-17. Three things differ from what's written below:

- `apply.sh` is POSIX `sh` (`#!/bin/sh`), not bash, so `sh apply.sh` works where bash isn't installed, such as inside the Vault image. Roles are JSON heredocs piped to `vault write <path> -`.
- The whole-Vault download is on Config → Download as OpenTofu ("Download policies and roles as HCL and script"), not in Policies, because it's offered as an alternative to OpenTofu.
- A whole-Vault export takes every Kubernetes, JWT/OIDC and AppRole role, not only those naming an exported policy (decided after review, so export then `apply.sh` copies every role). A role naming a policy the bundle doesn't write gets a warning.

`make script-check` runs the script against real Vaults with the `vault` CLI.

## Why

Some environments can't run OpenTofu or Terraform: no state backend, no provider downloads, change
control that only accepts reviewed files and a script someone runs with the `vault` CLI. Lockstep can
already write a whole Vault as OpenTofu (Download as OpenTofu); this gives the same people a plain
alternative for access, the part that changes most: ACL policies as `.hcl` files and one shell script
that writes them and the auth roles that use them.

The second use is promotion. Compare two Vaults (or OpenBao), say staging and production, and download
only the differences as the same files and script, so a change is promoted by reviewing and running a
script rather than by hand.

## Goals

- Download every policy of one Vault, with the auth roles that use them, as `policies/<name>.hcl` and
  an `apply.sh` that writes them with the `vault` CLI.
- Download the differences between two Vaults the same way: what's new or changed on the source,
  and, with **Include deletes**, what only the target has, removed.
- One format for every download of this kind: these two and the existing "Download for an admin" from
  the policy builder and My roles.
- Web UI and CLI.

## Non-goals

- Anything besides ACL policies and Kubernetes, JWT/OIDC and AppRole auth roles (mounts, PKI,
  database, identity groups, ...). Policies first, as asked; the format leaves room for more later.
- AppRole role IDs and secret IDs: they're credentials, not configuration; never exported.
- Running the script from Lockstep. Lockstep already writes policies and roles itself; this is for
  where it can't.

## Anti-goals

- A script that leaves the target different from what it says: after `./apply.sh`, every object in
  the bundle must read back exactly as the source has it.
- Deleting anything the person didn't ask to delete: deletes only with Include deletes, listed by
  name in the README and the dry run.
- Secrets in the download. Roles hold none that Vault returns; keep it that way.

## Approaches

- **A. Grow the existing bundle (chosen).** Same zip (`policies/`, `apply.sh`, `README.md`); roles
  move from `roles/<mount>/<name>.json` into `apply.sh` as inline `vault write` lines; new sources:
  a whole Vault, and a comparison. One format; the builder downloads get the change too; reuses the
  readers Download as OpenTofu has.
- B. A separate promotion download beside the bundle: nothing existing changes, but two near-identical
  formats to keep in step.
- C. One script with the policies embedded as heredocs: easiest to carry, but a policy change is
  reviewed as a script diff instead of an `.hcl` diff, and the request was for scripts referencing
  the HCL files.

The user chose A.

## The bundle

```
README.md               what's in it, where from, how to run it; deletes listed by name
policies/<name>.hcl     one file per policy written
apply.sh                vault CLI: policies, then roles, then deletes (roles first, then policies)
```

The optional `terraform/` / `opentofu/` folder the policy builder offers stays as it is.

### apply.sh

- `./apply.sh --dry-run` writes nothing and shows what would change; `./apply.sh` writes. Needs the
  `vault` CLI and nothing else (no `jq`, no Python). `VAULT_ADDR`, `VAULT_TOKEN` and `VAULT_NAMESPACE`
  come from the environment, as today.
- **Policies:** unchanged from today: each is compared with Vault's, `same` is skipped, a change shows
  a unified diff, then `vault policy write <name> policies/<name>.hcl`.
- **Roles:** one block per role, readable on its own:

  ```sh
  role auth/kubernetes/role/payments <<'JSON'
  {
    "bound_service_account_names": ["payments"],
    "bound_service_account_namespaces": ["payments"],
    "token_policies": ["payments-read"],
    "token_ttl": 3600,
    ...
  }
  JSON
  ```

  `role` is a function in the script that reports `new` or `replace` and, unless dry-running, pipes
  the JSON to `vault write <path> -`. JSON on standard input rather than `key=value` arguments
  because JWT roles have map fields (`bound_claims`, `claim_mappings`) that `key=value` can't
  express, and one form for every role is easier to read than two.
- **Every field, defaults included.** `vault write` to an existing role keeps fields it isn't given,
  so a role is written with every field Lockstep knows for its kind (`FIELDS` in
  `policy/roles.py`), defaults and all. Otherwise a field set on the target but at its default on
  the source would survive the promotion. (Today's bundle writes the normalised body, defaults left
  out: this fixes that too.)
- **Deletes** (only when included) come last, in a section that says so: roles first
  (`vault delete auth/<mount>/role/<name>`), then policies (`vault policy delete <name>`), so no
  role is left naming a policy that's gone mid-run. Each is printed as `delete` in the dry run.
- The dry run ends with counts: policies new / changed / same, roles new / replaced, deletes.
- The script stops on the first failed write (`set -e`), saying which.

## Sources

### A whole Vault

Every ACL policy except the built-in ones (`root`, `default`, `default-ceiling`:
`codify.BUILT_IN_POLICIES`), and every Kubernetes, JWT/OIDC and AppRole role (see Status: this
said only roles naming one of those policies).
Read the same way Download as OpenTofu reads them (`codify.read()`, kinds `policies` and `roles`),
including what couldn't be read for lack of rights, which the README lists.

### Two Vaults: promotion

Source is the left side of the comparison, target the right, as in Policies → Compare, where a
profile's name mappings and path rewrites already go from left to right. To promote the other way,
swap the sides.

- **Policies:** each pair from `run_compare()` that isn't equal. A pair with a name mapping is written
  under the **target's** name. A profile's path rewrites are applied to the source text's `path "..."`
  strings before writing, so what's written compares equal to the source afterwards; comments and
  layout are otherwise kept. Left-only policies are new; right-only ones are deletes. Pairs in error
  are not exported, and the README says so.
- **Roles:** auth mounts are paired by path (`kubernetes` with `kubernetes`); `--map-mount
  k8s-staging=k8s-prod` in the CLI, and a mount picker in the UI, pair mounts with different paths.
  A pair of different kinds is an error. Roles are compared as Roles → Compare does
  (`compare_roles()`, the profile's name mappings applying); different and left-only roles are
  written to the target mount; right-only ones are deletes. A source mount with no partner on the
  target is listed in the README as skipped (enabling mounts is out of scope).
- **Include deletes** off: nothing is deleted, and what only the target has is listed in the README as
  "only on the target, left alone". On: those are deleted, listed in the README under Deletes.
- **References:** a role written by the script that names a policy the target doesn't have and the
  bundle doesn't write gets a warning in the README and in the dry run (Vault accepts it; the login
  would just lack that policy). Same for a role that stays on the target while its policy is deleted.

## Where

- **Web UI:**
  - Policies → Compare: after a comparison, **Download as HCL and script…** opens a dialog: roles
    on or off (with the mount pairs listed, each changeable), **Include deletes**, then Download zip.
  - Policies, one side: **Download all as HCL and script** for the whole-Vault export.
  - The existing "Download for an admin" downloads produce the new format.
- **CLI:**
  - `lockstep policy export --vault ... --bundle out.zip` (side arguments as other single-Vault
    commands): the whole Vault. `policy export FILE...` stays as it is.
  - `lockstep policy promote --bundle out.zip [--deletes] [--no-roles] [--map-mount A=B]` with the
    left/right side, profile, `--map` and `--rewrite` arguments of `policy compare`.
- **HTTP API:** endpoints for both, returning the zip, so the UI and other callers share them.

## Constraints

- Reading needs `list`/`read` on `sys/policies/acl/*`, `sys/auth`, and `auth/<mount>/role/*`; what
  can't be read is reported, never silently missing.
- No values from Vault that are secret: none of these fields are, and `normalise()`'s field lists
  keep unknown fields out.
- Namespaces: a side in a namespace reads that namespace; the script writes to whatever
  `VAULT_NAMESPACE` says, and the README names the source and target namespaces.
- The format change (roles as script lines instead of JSON files) goes in the CHANGELOG under
  Changed.
- Role fields Lockstep doesn't know (not in `FIELDS`) are neither compared nor written; the target
  keeps its own. The README says which fields a role carries. (My call: carrying raw fields would
  mean promoting differences the comparison never showed.)
- Policies a profile leaves out are neither written nor deleted. Policies that differ only in
  formatting compare equal and aren't exported, as in Policies → Compare.
- A role field a target Vault refuses to change in place (if the end-to-end check finds one, e.g.
  `alias_name_source`) is reported by the script with the path, and the run stops there; no
  delete-and-recreate, which would break logins in between.
- The script is a snapshot of the comparison: objects created on the target after the download are
  untouched, even with deletes. The runtime diff still shows policies that changed since.

## Verification

- Unit tests for the script text and for the promotion's choices (mapped names, rewrites, deletes,
  references).
- An end-to-end check in the style of `scripts/codify-check.sh`: export from Vault A, run `apply.sh`
  against an empty dev Vault with the real `vault` CLI, then compare the two (policies and roles)
  and expect no differences; promote between the seeded Vaults with deletes, run it, compare,
  expect none; run `--dry-run` again, expect everything `same`.

## Left to the builder

- Exact endpoint paths, dialog layout, and CLI side-argument names (follow `policy compare`).
- How path rewrites find `path "..."` strings in HCL (the parser in `policy/hcl.py` may help).
- README wording.

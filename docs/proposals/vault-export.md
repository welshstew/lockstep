# Proposal: Vault export (every KV mount in one file)

**Status:** phases 1 (CLI) and 2 (web UI) done · **Written:** 2026-12-10

Today `lockstep export` writes a **mount export**: one KV mount, or a prefix within it, with values, usually encrypted. Moving a whole Vault's secrets means one export per mount, one key or passphrase per file, and creating every mount by hand on the target first.

A **Vault export** puts every KV mount of a Vault, and optionally its child namespaces, in one encrypted file, as a list of **mount sections**. `lockstep import` reads it, previews it mount by mount, and can create missing KV mounts. The terms are in [GLOSSARY.md](../../GLOSSARY.md). Where this stops and codify begins is in [ADR 0001](../adr/0001-vault-export-moves-values-codify-moves-structure.md).

The design was settled in a question-and-answer session on 2026-12-10.

---

## 1. Goals and non-goals

**Goals**
- **Move a Vault's KV secrets wholesale:** seed a new cluster, migrate Vault ⇄ OpenBao, rebuild a dev Vault, rehearse a restore onto another cluster.
- **Portable, selective and reviewable:** choose mounts, rename them, apply import rules, and see everything before it's written.
- **Build on the mount export:** each mount section has today's shape, and today's single-mount files and commands don't change.

**Non-goals**
- **Disaster recovery.** `vault operator raft snapshot` (and OpenBao's) copies everything, including leases, tokens and configuration, onto the same product and version. The docs point to it; a Vault export isn't a substitute.
- **Structure.** Tuning, auth methods, roles, policies and namespaces belong to codify ([opentofu-state-and-codify.md](opentofu-state-and-codify.md), part C).
- **History.** Only the latest version of each secret moves. Version numbers restart on the target, and old versions can't be written back as history.
- **Other stores of secrets.** Cubbyhole is per token. Engine configuration that holds credentials (a database connection's password) can't be read back from Vault.

---

## 2. What's exported

- **Mounts:** every KV mount, version 1 and version 2, that the token can list, in the namespace it logs in to.
- **Namespaces:** with `--namespaces`, child namespaces are walked recursively (Vault Enterprise and OpenBao). Each mount section records its namespace.
- **Per secret:** the latest version's data, its version number and update time, and its labels (`custom_metadata`). A secret whose latest version is deleted is listed under *deleted* and not exported.
- **Per mount:** its KV version, `max_versions`, `cas_required`, `delete_version_after` and description, used only when an import creates the mount.

---

## 3. The file

- **Format `lockstep.vault-export`:** the Vault it came from, who exported it, when, and a list of mount sections. Each section is a `lockstep.secret-export` document (source, rules, secrets, skipped) plus the mount settings above.
- **Encryption:** the same envelope and schemes as a mount export: a one-time key, a passphrase (Argon2id), or age recipients.
- **The readable header** shows only the Vault name, the number of mounts and namespaces, the total secret count and the time. Mount and namespace names stay inside the encrypted part: names like `payments-prod` or `customer-pii` say too much.
- **Schema:** `lockstep schema vault-export` prints its JSON Schema.

---

## 4. Exporting

```sh
# Every KV mount, encrypted with a passphrase
lockstep export --vault-addr https://vault-staging --all-mounts --passphrase -o staging.json

# Some mounts, across child namespaces, to age recipients
lockstep export --vault-addr https://vault-ent --mount 'app-*' --exclude-mount 'app-sandbox' \
    --namespaces -R platform-team.txt -o apps.json
```

- **Choosing a Vault export:** `--all-mounts`, a `--mount` with a wildcard, `--exclude-mount` or `--namespaces` write a Vault export. A plain `--mount app-config` writes a mount export, exactly as today.
- **`--prefix`** isn't allowed with a Vault export: a prefix belongs to one mount.
- **Rules:** `--ignore-path`, `--ignore-key` and `--profile` apply within every mount, with paths relative to the mount.
- **What can't be read:** denied mounts, folders, secrets and namespaces are recorded in the file (each mount section's *skipped*, and a list of denied mounts and namespaces). The export carries on, prints a summary, and exits 1.
- **Size:** each mount stops at 5,000 secrets (`max_tree_secrets`), and `--max-secrets N` raises it. There's no limit on the total. An encrypted file is built compressed in memory before it's written; the docs give typical memory use for 100,000 secrets. A mount that hits the limit is marked as cut off, and the CLI exits 1.
- **Encryption choices** are as today. `--no-encrypt` warns with the number of mounts and secrets, and the file is readable only by its owner.

---

## 5. Importing

```sh
# Preview, then import into an empty Vault, creating the KV mounts
lockstep import staging.json --vault-addr https://vault-new --create-mounts --dry-run

# Some mounts, renamed, with rules
lockstep import staging.json --vault-addr https://vault-prod --only-mount 'app-*' \
    --map-mount app-staging=app-prod --replace staging.example.com=prod.example.com
```

- **Either format:** `lockstep import` recognises a mount export or a Vault export by itself.
- **Choosing and renaming:** `--only-mount GLOB`, `--map-mount OLD=NEW` and `--map-namespace OLD=NEW`. Import rules (`--rules`, `--ignore-*`, `--replace*`) apply within every mount.
- **Namespaces:** each section goes to the namespace of the same name (after `--map-namespace`), relative to the login namespace. A namespace that doesn't exist on the target is skipped with a message: Lockstep never creates namespaces.
- **Missing mounts:** with `--create-mounts`, a missing mount is created as **KV v2** with the section's settings and description. Without it, the section is skipped with a message. Existing mounts keep their own settings.
- **KV version 1:** Lockstep writes only KV v2 (KV v1 has no check-and-set), so a KV v1 section imports into a KV v2 mount, and an existing KV v1 target mount is skipped with a message. *(Amended 2026-12-10, before implementation: the first version wrote into KV v1 targets.)*
- **The preview:** one preview grouped by mount. Each mount's header says *new mount*, *existing mount* or *skipped* (with the reason), then today's `new`/`update`/`delete` lines per secret, then a total. One confirmation for the whole file, or `--yes`. `--dry-run` stops after the preview, and `--show-values` works as today.
- **Writing:** as today, merged per secret with check-and-set against the version the preview saw. Labels are written with the secret's metadata. The exit code is 1 if anything wasn't written. `--audit-log FILE` appends a line per write, and one per created mount.
- **`--delete-missing`:** per mount, only for mounts in the file, as today (soft delete; `keep` entries are honoured). Mounts not in the file are untouched, and import never disables a mount.

---

## 6. Phases

1. **CLI:** the format and its schema, export with `--all-mounts`, mount globs, `--namespaces`, labels and mount settings; import with the grouped preview, mapping, `--create-mounts` and `--delete-missing` per mount.
2. **Web UI:** a Vault export from the Export screen, and importing one, with the server's export-protection rules (`LOCKSTEP_EXPORT_PROTECTION`, a preset's `export_protection`) and audit applying as they do to mount exports.
3. **Only if someone hits the limit:** streamed encryption, so memory stays flat at any size.

---

## 7. How to test it

- **Round trip:** a Vault export of the seeded Vault A, imported into an empty Vault with `--create-mounts`; Lockstep's compare then reports every secret equal, labels included, and every mount's KV settings match.
- **Denied areas:** a token denied some mounts, folders and namespaces gets a file that lists them as skipped, and exit code 1.
- **No leaks:** a marker value never appears in the readable header, the logs, or the preview without `--show-values`.
- **Formats:** an old mount export still imports unchanged; a Vault export opened with the wrong key fails before anything is written; an edited header fails with a key or a passphrase.
- **Products:** on Vault, on OpenBao (namespaces), and on Vault Enterprise (`make test-enterprise`).

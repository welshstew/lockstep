# Lockstep

Lockstep compares, inspects, syncs and moves secrets and access settings between HashiCorp Vault and OpenBao clusters.

## Exports

**Mount export**:
A file holding the secrets of one KV mount, or of one prefix within it, with their values.
_Avoid_: export (on its own, when the scope matters), backup, dump

**Vault export**:
A file holding the secrets of many KV mounts of one Vault, optionally across its child namespaces, as a list of mount sections.
_Avoid_: full export, whole-Vault backup, snapshot

**Mount section**:
One mount's part of a Vault export, shaped like a mount export.
_Avoid_: mount entry, sub-export

## OpenTofu

**Codify**:
Turning a live Vault's structure (mounts, auth methods, roles, policies, settings) into OpenTofu that adopts it without changes.
_Avoid_: export (for structure), generate config

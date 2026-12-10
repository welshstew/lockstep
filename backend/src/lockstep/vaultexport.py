"""Vault exports: the secrets of many KV mounts of one Vault, optionally across its child
namespaces, in one file (`lockstep.vault-export`), as a list of mount sections. Each mount
section holds a mount export (`lockstep.secret-export`) of its mount, plus what an import needs
to create the mount: its KV version, description and KV settings. See GLOSSARY.md and
docs/proposals/vault-export.md.

Encryption is the mount export's (exports.py), with its own envelope format and readable
header: the Vault's name and how many mounts, namespaces and secrets it holds. Mount and
namespace names stay inside the encrypted part.
"""

from __future__ import annotations

import fnmatch
import json
import re
import time
import zlib
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from . import exports as ex
from .vault import VaultClient, VaultError

FORMAT = "lockstep.vault-export"
ENCRYPTED_FORMAT = "lockstep.vault-export.encrypted"
SCHEMA_URL = "https://getlockstep.cloud/schemas/lockstep-vault-export-v1.json"


class KvSettings(BaseModel):
    """A KV v2 mount's settings (`<mount>/config`), used when an import creates the mount."""

    max_versions: int | None = None
    cas_required: bool | None = None
    delete_version_after: str | None = None


class MountSection(BaseModel):
    """One mount's part of a Vault export, shaped like a mount export."""

    model_config = ConfigDict(extra="forbid")

    namespace: str = Field(default="", description="Relative to the namespace exported from ('' is that namespace)")
    mount: str = Field(min_length=1)
    kv_version: Literal["1", "2"]
    description: str = ""
    settings: KvSettings | None = Field(default=None, description="None: KV v1, or the settings couldn't be read")
    export: ex.ExportDoc


class VaultDenied(BaseModel):
    """What the export couldn't read at all: mounts (namespace/mount) and namespaces."""

    mounts: list[str] = Field(default_factory=list)
    namespaces: list[str] = Field(default_factory=list)


class VaultExportDoc(BaseModel):
    """A Vault export with values. Treat it like the secrets themselves."""

    model_config = ConfigDict(title="Lockstep Vault export", extra="forbid")

    schema_: str | None = Field(default=SCHEMA_URL, alias="$schema")
    format: Literal["lockstep.vault-export"] = FORMAT
    version: Literal[1] = 1
    created_at: str
    tool: str = ""
    vault: str = Field(description="The connection's name when exported")
    url: str | None = None
    namespace: str | None = Field(default=None, description="The namespace exported from (the login namespace)")
    identity: str = ""
    sections: list[MountSection]
    denied: VaultDenied = Field(default_factory=VaultDenied)

    @model_validator(mode="after")
    def _unique(self):
        seen: set[tuple[str, str]] = set()
        for s in self.sections:
            k = (s.namespace.strip("/"), s.mount.strip("/"))
            if k in seen:
                raise ValueError(f"mount {'/'.join(filter(None, k))} is in the file twice")
            seen.add(k)
        return self

    def dump(self) -> dict:
        out = self.model_dump(mode="json", by_alias=True)
        for sec in out["sections"]:
            for s in sec["export"]["secrets"]:
                ex.secret_json(s)
        return out


class VaultHeader(BaseModel):
    """A Vault export's readable header: enough to tell files apart, no mount names."""

    vault: str
    mounts: int
    namespaces: int
    secrets: int


class EncryptedVaultExport(ex.EncryptedExport):
    """An encrypted Vault export: opened like an encrypted mount export."""

    model_config = ConfigDict(title="Lockstep Vault export (encrypted)", extra="forbid")

    schema_: str | None = Field(default=SCHEMA_URL, alias="$schema")
    format: Literal["lockstep.vault-export.encrypted"] = ENCRYPTED_FORMAT
    source: VaultHeader


def header_of(doc: VaultExportDoc) -> VaultHeader:
    return VaultHeader(vault=doc.vault, mounts=len(doc.sections),
                       namespaces=len({s.namespace.strip("/") for s in doc.sections}),
                       secrets=sum(len(s.export.secrets) for s in doc.sections))


def pack(doc: VaultExportDoc) -> ex.Packed:
    plain = json.dumps(doc.dump(), separators=(",", ":"), ensure_ascii=False).encode()
    return ex.Packed(zlib.compress(plain, 9), doc.created_at, header_of(doc))


def decrypt(env: EncryptedVaultExport, key_text: str) -> VaultExportDoc:
    doc = ex.validate_plain(VaultExportDoc, ex.open_plain(env, key_text))
    if env.scheme == "age" and (header_of(doc) != env.source or doc.created_at != env.created_at):
        raise ex.ExportError(ex.HEADER_CHANGED)
    return doc


def is_vault_export(obj: Any) -> bool:
    return isinstance(obj, dict) and obj.get("format") in (FORMAT, ENCRYPTED_FORMAT)


def load_any(obj: Any, key: str | None = None) -> ex.ExportDoc | VaultExportDoc:
    """A mount export or a Vault export from a parsed file: plain, or encrypted (needs `key`)."""
    if not is_vault_export(obj):
        return ex.load(obj, key)
    if obj.get("version") not in ((1,) if obj["format"] == FORMAT else (1, 2)):
        raise ex.ExportError(f"Unsupported export version {obj.get('version')!r}: update Lockstep.")
    try:
        if obj["format"] == FORMAT:
            return VaultExportDoc.model_validate(obj)
        env = EncryptedVaultExport.model_validate(obj)
    except ValidationError as e:
        err = e.errors()[0]
        raise ex.ExportError(f"The export file isn't valid ({'.'.join(map(str, err['loc']))}: {err['msg']}).") from e
    if not key:
        raise ex.ExportError({"key": "This export is encrypted: enter its key.",
                              "passphrase": "This export is encrypted with a passphrase: enter it.",
                              "age": "This export is encrypted to age keys: paste your age identity."}[env.scheme])
    return decrypt(env, key)


def schema() -> dict:
    """The published JSON Schema: either form of the file."""
    plain = VaultExportDoc.model_json_schema(by_alias=True)
    enc = EncryptedVaultExport.model_json_schema(by_alias=True)
    defs = {**plain.pop("$defs", {}), **enc.pop("$defs", {})}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": SCHEMA_URL,
        "title": "Lockstep Vault export",
        "description": "Many KV mounts of one Vault, optionally across child namespaces, exported by Lockstep as "
                       "mount sections, either as plain JSON with values or encrypted with a one-time key, a "
                       "passphrase or age public keys. Plain exports hold secret values.",
        "oneOf": [{"$ref": "#/$defs/VaultExportDoc"}, {"$ref": "#/$defs/EncryptedVaultExport"}],
        "$defs": {**defs, "VaultExportDoc": plain, "EncryptedVaultExport": enc},
    }


# --------------------------------------------------------------------------- building a Vault export


def join_ns(base: str | None, rel: str) -> str | None:
    """A namespace path from the login namespace and one relative to it; None for the root."""
    parts = [p.strip("/") for p in (base or "", rel or "") if p and p.strip("/")]
    return "/".join(parts) or None


def select_mounts(paths: list[str], include: list[str], exclude: list[str]) -> list[str]:
    """The mount paths to export: those matching any `include` glob (all, if none is given) and
    no `exclude` glob."""
    def hit(p: str, globs: list[str]) -> bool:
        return any(fnmatch.fnmatchcase(p, g.strip("/")) for g in globs)
    return sorted(p for p in paths if (not include or hit(p, include)) and not hit(p, exclude))


@dataclass
class SectionInfo:
    namespace: str
    mount: str
    kv_version: str
    settings: KvSettings | None
    built: ex.Built


@dataclass
class VaultBuilt:
    """What a Vault export holds, known once `stream_vault` has written it."""
    created_at: str
    header: VaultHeader
    sections: list[SectionInfo] = field(default_factory=list)
    denied: VaultDenied = field(default_factory=VaultDenied)
    settings_unread: list[str] = field(default_factory=list)


ClientFor = Callable[[str], AbstractAsyncContextManager[VaultClient]]


def _where(ns: str, mount: str = "") -> str:
    return "/".join(p for p in (ns, mount) if p)


async def stream_vault(client_for: ClientFor, *, include: list[str], exclude: list[str], namespaces: bool,
                       rules: ex.ExportRules | None, write: ex.Write, max_secrets: int, tool: str, vault: str,
                       url: str | None, namespace: str | None, identity: str,
                       progress: Callable[[int, str], Awaitable[None]] | None = None) -> VaultBuilt:
    """Read every selected KV mount (KV v1 and v2) of the login namespace, and with `namespaces`
    of every child namespace below it, and write the Vault export's JSON as it goes, one mount
    section at a time. `client_for(rel)` opens a client in the namespace `rel` (relative to the
    login namespace). `progress(done, "ns/mount")` is awaited before each mount is read. What
    can't be read is recorded, never raised: mounts and namespaces in
    `denied`, secrets and folders in each section's `skipped`."""
    created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    head = VaultExportDoc(created_at=created, tool=tool, vault=vault, url=url, namespace=namespace,
                          identity=identity, sections=[]).dump()
    del head["sections"], head["denied"]
    await write(ex._compact(head)[:-1] + b',"sections":[')
    out = VaultBuilt(created_at=created, header=VaultHeader(vault=vault, mounts=0, namespaces=0, secrets=0))
    queue = [""]
    while queue:
        ns = queue.pop(0)
        async with client_for(ns) as v:
            try:
                mounts, _ = await v.list_kv2_mounts(include_v1=True)
            except VaultError as e:
                if not ns and not e.denied:
                    raise  # the Vault is down or the token expired: an error, not an empty export
                out.denied.namespaces.append(ns or ".")
                continue
            if namespaces:
                try:
                    queue[:0] = [_where(ns, c) for c in await v.child_namespaces()]  # depth first
                except VaultError:
                    out.denied.namespaces.append(ns or ".")
            by_path = {m.path: m for m in mounts}
            for path in select_mounts(list(by_path), include, exclude):
                m = by_path[path]
                if progress:
                    await progress(len(out.sections), _where(ns, path))
                tree = await v.kv_tree(path, "", max_secrets=max_secrets)
                if "" in tree.denied and not tree.secrets:
                    out.denied.mounts.append(_where(ns, path))
                    continue
                settings = await v.kv_settings(path) if m.version == "2" else None
                if m.version == "2" and settings is None:
                    out.settings_unread.append(_where(ns, path))
                sec = {"namespace": ns, "mount": path, "kv_version": m.version, "description": m.description,
                       "settings": settings.model_dump(mode="json") if settings else None}
                await write((b"," if out.sections else b"") + ex._compact(sec)[:-1] + b',"export":')
                source = ex.ExportSource(vault=vault, url=url, namespace=join_ns(namespace, ns), mount=path,
                                         identity=identity)
                built = await ex.stream(v, mount=path, prefix="", rules=rules, source=source, write=write,
                                        max_secrets=max_secrets, tool=tool, tree=tree, custom_metadata=True)
                await write(b"}")
                out.sections.append(SectionInfo(ns, path, m.version, settings, built))
    await write(b'],"denied":' + ex._compact(out.denied.model_dump(mode="json")) + b"}")
    out.header = VaultHeader(vault=vault, mounts=len(out.sections),
                             namespaces=len({s.namespace for s in out.sections}),
                             secrets=sum(s.built.secrets for s in out.sections))
    return out


def file_name(vault: str, created_at: str, encrypted: bool) -> str:
    """lockstep-vault-export-<vault>-<time>[.encrypted].json"""
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", vault).strip("._-") or "vault"
    stamp = created_at.replace("-", "").replace(":", "")[:13]
    return f"lockstep-vault-export-{slug}-{stamp}{'.encrypted' if encrypted else ''}.json"


async def build_vault(client_for: ClientFor, **kw) -> VaultExportDoc:
    """The whole Vault export as a document in memory (`stream_vault` writes it without holding it)."""
    buf = bytearray()

    async def write(b: bytes) -> None:
        buf.extend(b)

    await stream_vault(client_for, write=write, **kw)
    return VaultExportDoc.model_validate_json(bytes(buf))

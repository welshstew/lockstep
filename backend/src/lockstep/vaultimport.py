"""Importing a Vault export: where each mount section goes, whether that target can take it,
creating missing KV v2 mounts, and restoring custom metadata. Shared by `lockstep import`
(cli/vaultimport.py) and the web UI's API (api/vaultexports.py).

Import never creates namespaces, never changes an existing mount's settings, never disables a
mount and never writes a KV v1 mount (docs/adr/0001).
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
import logging
import time
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, field_validator

from . import exports as ex
from . import vaultexport as vx
from .vault import VaultClient, VaultError, _kv_version
from .writepolicy import bad_segments

audit = logging.getLogger("lockstep.audit")


class ImportMapError(ValueError):
    """The chosen sections or their targets don't make sense (unknown, or two onto one mount)."""


@dataclass
class Target:
    namespace: str  # relative to the login namespace
    mount: str
    state: Literal["existing", "new", "skipped"]
    reason: str = ""


class Pick(BaseModel):
    """One section of the file to import, and where to (namespaces relative to the login one)."""
    namespace: str = ""
    mount: str
    target_namespace: str = ""
    target_mount: str

    @field_validator("namespace", "mount", "target_namespace", "target_mount")
    @classmethod
    def _segments(cls, v: str) -> str:
        if bad_segments(v):
            raise ValueError(f"{v!r} has an empty, . or .. segment")
        return v


def where(ns: str, mount: str) -> str:
    return "/".join(p for p in (ns.strip("/"), mount.strip("/")) if p)


def _no_clash(out: list[tuple[vx.MountSection, str, str]]) -> None:
    seen: dict[tuple[str, str], vx.MountSection] = {}
    for s, ns, mount in out:
        key = (ns, mount)
        if key in seen:
            raise ImportMapError(f"{where(seen[key].namespace, seen[key].mount)} and {where(s.namespace, s.mount)} "
                                 f"would both go to the same mount, {where(ns, mount)}: map one of them elsewhere.")
        seen[key] = s


def chosen(doc: vx.VaultExportDoc, picks: list[Pick]) -> list[tuple[vx.MountSection, str, str]]:
    """The picked sections with their targets, in the file's order of picks. A section that isn't
    in the file, an empty target mount, or two picks onto one mount are refused."""
    by = {(s.namespace.strip("/"), s.mount.strip("/")): s for s in doc.sections}
    out = []
    for p in picks:
        s = by.get((p.namespace.strip("/"), p.mount.strip("/")))
        if s is None:
            raise ImportMapError(f"{where(p.namespace, p.mount)} isn't in the file.")
        if not p.target_mount.strip("/"):
            raise ImportMapError(f"Choose a target mount for {where(p.namespace, p.mount)}.")
        out.append((s, p.target_namespace.strip("/"), p.target_mount.strip("/")))
    _no_clash(out)
    return out


def targets(doc: vx.VaultExportDoc, only: list[str], maps: list[tuple[str, str]],
            ns_maps: list[tuple[str, str]]) -> list[tuple[vx.MountSection, str, str]]:
    """The sections to import with their target (namespace, mount): --only-mount on the source
    mount, then --map-namespace and --map-mount (exact names). Two sections may not land on one
    mount."""
    ns_map, mount_map = dict(ns_maps), dict(maps)
    out = []
    picked = [s for s in doc.sections
              if not only or any(fnmatch.fnmatchcase(s.mount, g.strip("/")) for g in only)]
    for flag, pairs_, names in (("--map-mount", maps, {s.mount.strip("/") for s in picked}),
                                ("--map-namespace", ns_maps, {s.namespace.strip("/") for s in picked})):
        for old, new in pairs_:
            if old not in names:
                raise ImportMapError(f"{flag} {old}={new} matches nothing in the file"
                               + (" (after --only-mount)" if only else "") + ".")
    for s in picked:
        ns = ns_map.get(s.namespace.strip("/"), s.namespace.strip("/"))
        mount = mount_map.get(s.mount, s.mount)
        out.append((s, ns, mount))
    _no_clash(out)
    return out



async def resolve(client, ns: str, mount: str, create: bool) -> Target:
    """Where a section goes: an existing KV v2 mount, a mount to create, or nowhere (and why)."""
    if ns:
        parent, _, child = ns.rpartition("/")
        async with client(parent) as pv:
            try:
                await pv.request("GET", f"sys/namespaces/{child}")
            except VaultError as e:
                if e.status == 404 and not e.denied:
                    return Target(ns, mount, "skipped", f"namespace {ns} doesn't exist on the target "
                                                        "(Lockstep never creates namespaces)")
    visible_only = False
    async with client(ns) as v:
        try:
            listed = (await v.request("GET", "sys/mounts"))["data"]
        except VaultError as e:
            if not e.denied:
                return Target(ns, mount, "skipped", f"can't list the mounts: {e}")
            try:
                listed = (await v.request("GET", "sys/internal/ui/mounts"))["data"].get("secret") or {}
            except VaultError as e2:
                return Target(ns, mount, "skipped", f"can't list the mounts: {e2}")
            visible_only = True  # only the mounts this token may use
    m = listed.get(f"{mount}/")
    if m is None:
        if create:
            return Target(ns, mount, "new")
        if visible_only:
            return Target(ns, mount, "skipped", f"{mount} isn't visible to this token (it can't read sys/mounts)")
        return Target(ns, mount, "skipped", f"{mount} doesn't exist (add --create-mounts to create it)")
    version = _kv_version(m)
    if version == "2":
        return Target(ns, mount, "existing")
    if version == "1":
        return Target(ns, mount, "skipped", f"{mount} is a KV v1 mount: Lockstep writes only KV v2")
    return Target(ns, mount, "skipped", f"{mount} isn't a KV mount")


class MountSettingsError(Exception):
    """The mount was created, but it didn't become ready or its settings couldn't be set."""


def _upgrading(e: VaultError) -> bool:
    return e.status == 400 and "upgrading" in e.message.lower()


async def create_mount(v: VaultClient, mount: str, section: vx.MountSection, who: dict,
                       pause: float = 0.5, tries: int = 40) -> None:
    """A KV v2 mount with the section's description and KV settings (never KV v1). On real
    storage a new KV v2 mount answers 400 "Upgrading from non-versioned to versioned data" for a
    moment, so this waits for it (reading or setting its config) before returning. Created or
    not, the attempt is audit-logged. `who`: actor, vault, url and namespace."""
    def log(outcome: str, message: str = "") -> None:
        audit.info(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": "mount.create",
                               "outcome": outcome, "actor": who.get("actor"), "vault": who.get("vault"),
                               "url": who.get("url"), "namespace": who.get("namespace"), "mount": mount,
                               "type": "kv", "version": "2", **({"message": message} if message else {})},
                              sort_keys=True))

    try:
        await v.request("POST", f"sys/mounts/{mount}", json={"type": "kv", "description": section.description,
                                                             "options": {"version": "2"}})
    except VaultError as e:
        log("denied" if e.denied else "error", e.message)
        raise
    log("created")
    conf = section.settings.model_dump(exclude_none=True) if section.settings else {}
    for i in range(tries):
        try:
            if conf:
                await v.request("POST", f"{mount}/config", json=conf)
            else:
                await v.request("GET", f"{mount}/config")
            return
        except VaultError as e:
            if not _upgrading(e):
                if not conf and e.denied:
                    return  # can't read the config, and there's nothing to set
                raise MountSettingsError(str(e)) from e
            if i == tries - 1:
                raise MountSettingsError(f"still upgrading after {tries} tries: {e}") from e
            await asyncio.sleep(pause)


async def labels_to_restore(v: VaultClient, mount: str, prep: ex.Prepared, plans: list) -> list[str]:
    """Unchanged secrets (noop) whose custom metadata in the file differs from the target's.
    Secrets with no labels in the file are left as they are."""
    want = {s.path: s.custom_metadata for s in prep.doc.secrets if s.custom_metadata}
    out = []
    for p in plans:
        if p.action == "write" and p.status == "noop" and p.path in want:
            meta = await v.kv_metadata(mount, p.path)
            if (meta.get("custom_metadata") or {}) != want[p.path]:
                out.append(p.path)
    return out


async def write_labels(v: VaultClient, mount: str, prep: ex.Prepared, paths: list[str],
                       who: dict | None = None) -> list[tuple[str, str]]:
    """Write the file's custom metadata on these paths, audit-logging each (label names, never
    values); (path, error) for each that failed. `who`: actor, vault, url and namespace."""
    want = {s.path: s.custom_metadata for s in prep.doc.secrets if s.custom_metadata}
    who = who or {}
    failed = []
    for path in paths:
        error = None
        try:
            await v.kv_metadata_write(mount, path, {"custom_metadata": want[path]})
        except VaultError as e:
            error = str(e)
            failed.append((path, error))
        audit.info(json.dumps({
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": "kv.metadata",
            "outcome": "error" if error else "applied", "actor": who.get("actor"),
            "target": {"vault": who.get("vault"), "url": who.get("url"), "namespace": who.get("namespace"),
                       "mount": mount, "path": path},
            "keys": sorted(want[path]), **({"message": error} if error else {})}, sort_keys=True))
    return failed

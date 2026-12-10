"""Which objects in a Vault OpenTofu or Terraform manages, so Lockstep doesn't quietly write what
the next apply reverts.

    LOCKSTEP_MANAGED_BY='{"opentofu": ["policy:payments-*", "auth/kubernetes/role/*", "sys/mounts/pki*"]}'
    LOCKSTEP_MANAGED_WRITES=warn|block

and the same per preset (`managed_by`, `managed_writes`). Patterns are matched against an object's
key, as `lockstep policy diff --tofu-state` names it (`policy:<name>`, `auth/<mount>/role/<name>`,
`sys/mounts/<path>`, `sys/auth/<path>`, `identity/group/<name>`, `<mount>/roles/<name>`), or the API
path it's written to. `*` is one path segment, `**` any number.

A preset's `managed_state` names files that list the objects exactly (lockstep.ownership): a list
made by `lockstep config managed`, or state JSON. They're read again when they change.
"""

from __future__ import annotations

from pathlib import Path
from typing import NamedTuple

from . import ownership
from .config import PresetConnection, Settings
from .rules import compile_glob
from .session import Connection

LABEL = {"opentofu": "OpenTofu", "terraform": "Terraform"}


class Owner(NamedTuple):
    name: str  # "OpenTofu" or "Terraform"
    block: bool  # direct writes are refused, rather than warned about
    where: str = ""  # the resource that manages it, when a state says


def _presets(settings: Settings, conn: Connection) -> list[PresetConnection]:
    """The connection's preset, or every preset at its address (typed by hand, or a namespace)."""
    if conn.preset_id is not None and 0 <= conn.preset_id < len(settings.preset_connections):
        return [settings.preset_connections[conn.preset_id]]
    url = conn.url.rstrip("/").lower()
    return [p for p in settings.preset_connections if p.url.rstrip("/").lower() == url]


def owner(settings: Settings, conn: Connection, keys: list[str]) -> Owner | None:
    """What manages the object with any of these keys on this Vault, or None."""
    presets = _presets(settings, conn)
    block = _blocks(settings, presets)
    for p in presets:
        for path in p.managed_state:
            listed = ownership.current(path).objects or {}
            for k in keys:
                for o, tool in listed.get(ownership.normal(k), []):
                    if _in_namespace(o.namespace, p.namespace, conn.namespace):
                        return Owner(LABEL[tool], block, f"{o.address} in {Path(path).name}" if o.address else Path(path).name)
    for rules in (*(p.managed_by for p in presets), settings.managed_by):
        for tool, patterns in rules.items():
            if any(compile_glob(p.strip("/")).match(k) for p in patterns for k in keys):
                return Owner(LABEL[tool], block)
    return None


def _blocks(settings: Settings, presets: list[PresetConnection]) -> bool:
    return "block" in ([p.managed_writes or settings.managed_writes for p in presets] or [settings.managed_writes])


def _in_namespace(resource: str | None, preset: str | None, here: str | None) -> bool:
    """Whether a resource is in the connection's namespace. One that names none is in its provider's,
    which is taken to be the preset's; one that does may mean it from there, or from the root."""
    r, p, h = ((x or "").strip("/") for x in (resource, preset, here))
    return h == p if not r else h in (r, f"{p}/{r}".strip("/"))


def unknown(settings: Settings, conn: Connection) -> tuple[str, bool] | None:
    """Why Lockstep can't tell what's managed on this Vault, and whether that stops direct writes: one of
    its files has never been readable. (One that was keeps the objects it last listed.)"""
    presets = _presets(settings, conn)
    for p in presets:
        for path in p.managed_state:
            seen = ownership.current(path)
            if seen.objects is None:
                why = ("Can't tell whether OpenTofu manages this: the server couldn't read its list of managed "
                       f"objects ({Path(path).name}).")
                return why, _blocks(settings, presets)
    return None

"""What an OpenTofu state manages, as a list of object names.

State JSON (`tofu show -json`) holds secrets in plain text. `lockstep config managed` reduces it to
what the server needs to know which objects OpenTofu owns (lockstep.managed): their keys, as
LOCKSTEP_MANAGED_BY names them, and the addresses of the resources that manage them. The list holds
no values, so it can live in a ConfigMap. The server reads either (`managed_state` of a preset).
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, Field, ValidationError

from . import configdrift, tofu

FORMAT = "lockstep.managed"
log = logging.getLogger("lockstep")


class ManagedObject(BaseModel):
    key: str = Field(min_length=1)
    namespace: str | None = None  # as the resource says; None: the provider's
    address: str = ""


class ManagedList(BaseModel):
    format: Literal["lockstep.managed"] = FORMAT
    version: Literal[1] = 1
    tool: Literal["opentofu", "terraform"] = "opentofu"
    objects: list[ManagedObject] = []


# Engine roles that drift doesn't compare, but Configuration can copy
_ENGINE_ROLES = {
    "vault_ssh_secret_backend_role": ("backend", "roles", "name"),
    "vault_aws_secret_backend_role": ("backend", "roles", "name"),
    "vault_azure_secret_backend_role": ("backend", "roles", "role"),
    "vault_kubernetes_secret_backend_role": ("backend", "roles", "name"),
    "vault_ldap_secret_backend_dynamic_role": ("mount", "role", "role_name"),
}


def keys_of(type_: str, address: str, raw: dict) -> list[str]:
    """The keys of the objects a resource manages. Reads names and paths only."""
    if type_ in _ENGINE_ROLES:
        mount, kind, name = _ENGINE_ROLES[type_]
        m, n = (str(raw.get(k) or "").strip("/") for k in (mount, name))
        return [f"{m}/{kind}/{n}"] if m and n else []
    if type_ == "vault_generic_endpoint":
        path = str(raw.get("path") or "").strip("/")
        if path.startswith(("sys/policies/acl/", "sys/policy/")):
            return [f"policy:{path.rpartition('/')[2]}"]
        return [path] if path else []
    if type_ in tofu.TYPES and tofu.TYPES[type_].kind != tofu.AUTH_KIND:
        key = tofu.TYPES[type_].key(raw, "")
        return [] if key.endswith(("/", ":")) or "?" in key else [key]
    try:
        found = configdrift.managed_by(type_, address, raw)
    except configdrift.DriftError:
        return []
    return [f"sys/mounts/{m.path}" if m.kind == "mounts"
            else f"sys/{m.path}" if m.kind == "auth" and type_ != "vault_kubernetes_auth_backend_config"
            else m.path for m in found]


def from_state(doc: dict) -> ManagedList:
    objects = [ManagedObject(key=k, namespace=str(raw.get("namespace") or "").strip("/") or None, address=address)
               for address, type_, raw in tofu.state_resources(doc) for k in keys_of(type_, address, raw)]
    return ManagedList(tool=tofu.state_tool(doc), objects=objects)


def load(path: str) -> ManagedList:
    """A list made by `lockstep config managed`, or state JSON. Raises tofu.TofuError."""
    doc = tofu.read_json(path)  # once: it may be a pipe
    if doc.get("format") == FORMAT:
        try:
            return ManagedList.model_validate(doc)
        except ValidationError as e:
            raise tofu.TofuError(f"{path} isn't a list `lockstep config managed` made") from e
    return from_state(doc)


# --------------------------------------------------------------------------- state without its secrets


def _kept(type_: str, raw: dict) -> dict | None:
    """A resource's names and compared settings: never anything else it holds. None: of no interest."""
    if type_ in _ENGINE_ROLES:
        mount, _, name = _ENGINE_ROLES[type_]
        fields = {mount, name}
    elif type_ == "vault_generic_endpoint":
        fields = {"path"}
    else:
        fields = set(tofu.TYPES[type_].fields) if type_ in tofu.TYPES else set()
        out = configdrift.kept(type_, raw)
        if not fields and out is None:
            return None
        return {k: raw[k] for k in fields if k in raw} | (out or {}) | {k: raw[k] for k in ("namespace",) if raw.get(k)}
    return {k: raw[k] for k in (*fields, "namespace") if raw.get(k)}


def stripped(doc: dict) -> dict:
    """A state with only what Lockstep reads from one, in the same shape. It holds no secrets."""
    provider = f"registry.{'terraform.io' if tofu.state_tool(doc) == 'terraform' else 'opentofu.org'}{tofu.PROVIDER_SUFFIX}"
    resources = [{"address": address, "mode": "managed", "type": type_, "provider_name": provider, "values": values}
                 for address, type_, raw in tofu.state_resources(doc) if (values := _kept(type_, raw)) is not None]
    return {"format_version": "1.0", "values": {"root_module": {"resources": resources}}}


# --------------------------------------------------------------------------- files that change


@dataclass
class _Seen:
    signature: tuple | None
    objects: dict[str, list[tuple[ManagedObject, str]]] | None  # key -> (object, tool); None: never read
    error: str | None


_cache: dict[str, _Seen] = {}


def normal(key: str) -> str:
    return key.lower() if key.startswith("policy:") else key  # Vault lowercases policy names


def current(path: str) -> _Seen:
    """What a file lists now: read again when it changes. One that can't be read keeps what it last listed."""
    try:
        st = os.stat(path)  # follows links: a ConfigMap's files are swapped by one
        signature = (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError as e:
        signature, error = None, f"can't read {path}: {e.strerror or e}"
    seen = _cache.get(path)
    if seen and signature is not None and seen.signature == signature:
        return seen
    objects = seen.objects if seen else None
    if signature is not None:
        try:
            listed = load(path)
            objects, error = {}, None
            for o in listed.objects:
                objects.setdefault(normal(o.key), []).append((o, listed.tool))
        except tofu.TofuError as e:
            error = str(e)
        except Exception as e:  # noqa: BLE001  a malformed state mustn't stop every write review
            error = f"{path} can't be read ({type(e).__name__})"
    if error and (not seen or seen.error != error):
        log.warning("Managed objects: %s", error)
    _cache[path] = _Seen(signature, objects, error)
    return _cache[path]

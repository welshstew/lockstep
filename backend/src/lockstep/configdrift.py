"""Drift between OpenTofu state and a Vault's configuration: `lockstep config compare --tofu-state`.

Codify already says what a Vault holds in the provider's own terms, so each resource in the state is
compared, field by field, with what codify would write for that object. Objects in Vault that no
resource manages are "unmanaged", which a `tofu plan` can't show.

State JSON holds secrets in plain text. Only resources whose type is known here are opened, and only
the fields listed here are read: a secret argument is never one of them, and a connection URL holding
a password is hidden.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from . import codify, tofu
from .codify import Block, Ref, Source
from .policy.roles import FIELDS, TF_RESOURCE, seconds

# `policy diff --tofu-state` does policies; userpass users aren't compared (codify writes them only when asked)
KINDS = tuple(k for k in codify.KINDS if k not in ("policies", "users"))
STATUSES = ("equal", "different", "missing", "unmanaged", "not_compared", "error")
HIDDEN = "(holds a password)"


class DriftError(ValueError):
    """The states can't be compared (the message says why)."""


@dataclass(frozen=True)
class Managed:
    """A resource in the state: the object it manages, and its fields that may be compared."""

    kind: str
    path: str
    type: str
    address: str
    values: dict[str, Any] | None  # None: managed, by a resource type that isn't compared


@dataclass
class Result:
    objects: list[dict] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)  # rights
    warnings: list[str] = field(default_factory=list)

    @property
    def summary(self) -> dict[str, int]:
        return {s: sum(o["status"] == s for o in self.objects) for s in STATUSES}


# --------------------------------------------------------------------------- what's compared

_TUNE = frozenset(f"tune.{k}" for k in ("default_lease_ttl", "max_lease_ttl", "listing_visibility", "token_type", *codify._TUNE_LISTS))
_AUTH = frozenset({"type", "description", "local"}) | _TUNE
_AUDIT = frozenset(f"options.{k}" for k in codify.AUDIT_OPTIONS)
# A group's flag -> the field something else manages when it's set
_EXTERNAL = {"external_policies": "policies", "external_member_entity_ids": "member_entity_ids",
             "external_member_group_ids": "member_group_ids"}
_BLOCKS = frozenset(codify._PLUGINS.values())


@dataclass(frozen=True)
class _Type:
    kind: str
    path: str  # with the resource's arguments: "{backend}/roles/{name}"
    fields: frozenset[str]
    defaults: dict[str, Any] = field(default_factory=dict)  # what leaving a field out means


_TYPES: dict[str, _Type] = {
    "vault_mount": _Type("mounts", "{path}", frozenset({
        "type", "description", "options", "default_lease_ttl_seconds", "max_lease_ttl_seconds", "listing_visibility",
        "force_no_cache", "local", "seal_wrap", "external_entropy_access", "plugin_version", *codify._TUNE_LISTS}),
        {"listing_visibility": "hidden"}),
    "vault_auth_backend": _Type("auth", "auth/{path}", _AUTH, {"tune.listing_visibility": "hidden"}),
    "vault_jwt_auth_backend": _Type("auth", "auth/{path}", _AUTH | (set(codify.JWT_FIELDS) - {"provider_config"}) | {"namespace_in_state"},
                                    {"tune.listing_visibility": "hidden", "namespace_in_state": True}),
    "vault_kubernetes_auth_backend_config": _Type("auth", "auth/{backend}/config", frozenset({
        "kubernetes_host", "kubernetes_ca_cert", "pem_keys", "issuer", "disable_iss_validation", "disable_local_ca_jwt",
        "use_annotations_as_alias_metadata"})),
    **{t: _Type("roles", "auth/{backend}/role/{role_name}", frozenset(FIELDS[k]), FIELDS[k]) for k, t in TF_RESOURCE.items()},
    "vault_pki_secret_backend_role": _Type("pki", "{backend}/roles/{name}", frozenset(codify._PKI), codify._PKI),
    # verify_connection isn't here: the provider doesn't read it on import
    "vault_database_secret_backend_connection": _Type("database", "{backend}/config/{name}", frozenset({
        "plugin_name", "plugin_version", "allowed_roles", "root_rotation_statements", "password_policy", "rotation_period",
        "rotation_window", "rotation_schedule", "disable_automated_rotation", "skip_static_role_import_rotation",
        "connection_url", *codify._CONNECTION}), {"password_authentication": "password"}),
    "vault_database_secret_backend_role": _Type("database", "{backend}/roles/{name}", frozenset({
        "db_name", "creation_statements", "revocation_statements", "rollback_statements", "renew_statements",
        "default_ttl", "max_ttl", "credential_type", "credential_config"}), {"credential_type": "password"}),
    "vault_transit_secret_backend_key": _Type("transit", "{backend}/keys/{name}", frozenset(codify._TRANSIT), codify._TRANSIT),
    "vault_password_policy": _Type("system", "sys/policies/password/{name}", frozenset({"policy", "entropy_source"})),
    # local isn't here: the provider doesn't read it on import
    "vault_audit": _Type("system", "sys/audit/{path}", frozenset({"type", "description"} | _AUDIT)),
    **{f"vault_quota_{q.replace('-', '_')}": _Type("system", f"sys/quotas/{q}/{{name}}", frozenset(codify.QUOTA_FIELDS),
                                                  {"interval": 1, "group_by": "ip"}) for q in ("rate-limit", "lease-count")},
    "vault_identity_group": _Type("system", "identity/group/{name}", frozenset({
        "type", "policies", "member_entity_ids", "member_group_ids", "metadata", *_EXTERNAL}), {"type": "internal"}),
    "vault_identity_group_alias": _Type("system", "identity/group-alias/{mount_accessor}/{name}", frozenset({"canonical_id"})),
}
# Resources that set up an engine or a method with its own settings: they manage the mount
_MOUNTS = re.compile(r"vault_\w+_secret_backend|vault_\w+_secrets_mount")
_METHODS = re.compile(r"vault_\w+_auth_backend")
_ORDERED = re.compile(r"_statements$")  # lists whose order means something


def _segment(v: Any) -> str:
    return str(v or "").strip("/")


def managed_by(type_: str, address: str, raw: dict) -> list[Managed]:
    spec = _TYPES.get(type_)
    if spec is None:
        mount = bool(_MOUNTS.fullmatch(type_))
        path = _segment(raw.get("path") or raw.get("backend"))
        if not path or not (mount or _METHODS.fullmatch(type_)):
            return []
        out = [Managed("mounts" if mount else "auth", path if mount else f"auth/{path}", type_, address, None)]
        if type_ == "vault_database_secrets_mount":  # its connections are blocks: their names only
            out += [Managed("database", f"{path}/config/{_segment(c['name'])}", type_, address, None)
                    for block in raw.values() if isinstance(block, list)
                    for c in block if isinstance(c, dict) and c.get("name")]
        return out
    names = {k: _segment(raw.get(k)) for k in ("path", "backend", "name", "role_name", "mount_accessor")}
    if any(not names[k] for k in re.findall(r"\{(\w+)\}", spec.path)):
        raise DriftError(f"{address} in the state doesn't say what it manages")
    values: dict[str, Any] = {}
    for k, v in raw.items():
        if isinstance(v, list) and len(v) == 1 and isinstance(v[0], dict):
            prefix = "tune." if k == "tune" else "" if k in _BLOCKS else None
            if prefix is not None:
                values.update({f"{prefix}{x}": y for x, y in v[0].items() if f"{prefix}{x}" in spec.fields})
        elif type_ == "vault_audit" and k == "options":
            values.update({f"options.{x}": (v or {}).get(x) for x in codify.AUDIT_OPTIONS})
        elif k in spec.fields:
            values[k] = v
    if codify.inline_password(str(values.get("connection_url") or "")):
        values["connection_url"] = HIDDEN
    values.update({k: codify.redact_statements(v) for k, v in values.items() if k.endswith("_statements")})
    return [Managed(spec.kind, spec.path.format(**names), type_, address, values)]


def kept(type_: str, raw: dict) -> dict | None:
    """The names and compared settings of a resource, in the state's shape: what managed_by reads, and
    nothing else. None when it manages nothing that's compared."""
    spec = _TYPES.get(type_)
    if spec is None:
        if not (_MOUNTS.fullmatch(type_) or _METHODS.fullmatch(type_)):
            return None
        out: dict[str, Any] = {k: raw[k] for k in ("path", "backend") if raw.get(k)}
        if type_ == "vault_database_secrets_mount":
            out |= {k: [{"name": c["name"]} for c in v if isinstance(c, dict) and c.get("name")]
                    for k, v in raw.items() if isinstance(v, list)}
        return out
    names = set(re.findall(r"\{(\w+)\}", spec.path))
    out = {}
    for k, v in raw.items():
        prefix = "tune." if k == "tune" else "" if k in _BLOCKS else None
        if prefix is not None and isinstance(v, list) and len(v) == 1 and isinstance(v[0], dict):
            out[k] = [{x: y for x, y in v[0].items() if f"{prefix}{x}" in spec.fields}]
        elif type_ == "vault_audit" and k == "options":
            out[k] = {x: y for x, y in (v or {}).items() if x in codify.AUDIT_OPTIONS}
        elif k in spec.fields or k in names:
            out[k] = v
    for d in (out, *(v[0] for k, v in out.items() if k in _BLOCKS and isinstance(v, list))):
        if codify.inline_password(str(d.get("connection_url") or "")):
            d["connection_url"] = HIDDEN
        d.update({k: codify.redact_statements(v) for k, v in d.items() if k.endswith("_statements")})
    return out


def read_states(paths: list[str], namespace: str | None) -> tuple[list[Managed], list[str]]:
    """What the states manage in this namespace, and warnings."""
    found: dict[tuple[str, str], Managed] = {}
    where: dict[tuple[str, str], str] = {}
    other = 0
    here = _segment(namespace)
    for path in paths:
        try:
            _, doc = tofu.load(path)
            for address, type_, raw in tofu.state_resources(doc):
                ns = _segment(raw.get("namespace"))
                managed = managed_by(type_, address, raw)
                if ns and ns != here:  # one without a namespace is in the provider's: the one compared with
                    other += bool(managed)
                    continue
                for m in managed:
                    key = (m.kind, m.path)
                    if key in found:
                        raise DriftError(f"Two resources manage {m.path}: {found[key].address} ({where[key]}) "
                                         f"and {m.address} ({path})")
                    found[key], where[key] = m, path
        except tofu.TofuError as e:
            raise DriftError(str(e) if path in str(e) else f"{path}: {e}") from e
    warnings = []
    if other:
        warnings.append(f"{other} object{'' if other == 1 else 's'} in another namespace left out "
                        "(--vault-namespace picks the namespace).")
    if not found:
        warnings.append("No configuration in " + ", ".join(paths) + " that Lockstep compares.")
    return list(found.values()), warnings


# --------------------------------------------------------------------------- comparing


def _plain(name: str, v: Any) -> Any:
    """A value as both sides can be compared: durations in seconds, sets sorted, text trimmed."""
    last = name.rpartition(".")[2]
    if v in (None, "", [], {}, False, 0, "0"):
        return None
    if isinstance(v, bool):
        return v
    if last.endswith(("ttl", "ttl_seconds", "duration", "period", "lifetime", "leeway", "max_age")):
        return seconds(v) or None
    if isinstance(v, (list, tuple)):
        v = [x for x in v if x != ""]  # Vault reports a list the provider left unset as [""]
        items = [codify._cidr(str(x)) if last == "token_bound_cidrs" else str(x) for x in v]
        return (items if _ORDERED.search(last) else sorted(items)) or None
    if isinstance(v, dict):
        return {str(k): ",".join(sorted(str(x).split(","))) if last == "bound_claims" else str(x)
                for k, x in sorted(v.items())}
    return v.strip() if isinstance(v, str) else v


def _differences(m: Managed, vault: dict[str, Any], unknown: set[str]) -> list[dict]:
    type_ = _TYPES[m.type]
    out = []
    for k in sorted(type_.fields & (m.values or {}).keys()):
        if k in unknown:
            continue
        default = type_.defaults.get(k)
        a, b = m.values[k], vault.get(k, default)
        # null: the configuration doesn't set it, so what's there is either the default, or drift
        x, y = _plain(k, default if a is None else a), _plain(k, b)
        if default is not None and k in ("listing_visibility", "tune.listing_visibility", "password_authentication"):
            x, y = x or default, y or default
        if x != y:
            out.append({"field": k, "state": a, "vault": b})
    return out


def _flat(attrs: codify.Attrs) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in attrs:
        if isinstance(v, Block):
            out.update({(f"tune.{x}" if k == "tune" else x): y for x, y in _flat(v.attrs).items()})
        elif isinstance(v, list):
            out[k] = [x.value if isinstance(x, Ref) else x for x in v]
        elif not isinstance(v, Ref):
            out[k] = v
        elif v.value is not None:
            out[k] = v.value
    return out


def _tuning(m: Managed, s: Source, vault: dict[str, Any]) -> set[str]:
    """Put a method's tuning, as Vault resolves it, into `vault`; the tuning fields that can't be compared."""
    tune = s.auth_tune.get(m.path.removeprefix("auth/"))
    if tune is None:
        return set(_TUNE)
    vault.update({k: tune.get(k.removeprefix("tune.")) for k in _TUNE})
    # what a configuration leaves unset here, the provider may not have read back yet
    return {f"tune.{k}" for k in ("default_lease_ttl", "max_lease_ttl", "token_type") if not (m.values or {}).get(f"tune.{k}")}


def _present(s: Source) -> dict[tuple[str, str], None]:
    """Every object Vault has, whether or not codify can write it."""
    keys = [("mounts", p) for p in s.mounts] + [("auth", f"auth/{p}") for p in s.auth]
    keys += [("auth", f"auth/{p}/config") for p, m in s.auth.items() if m.get("type") == "kubernetes" and s.auth_config.get(p)]
    for kind, part, objects in (("roles", "role", s.roles), ("pki", "roles", s.pki), ("database", "config", s.connections),
                                ("database", "roles", s.database), ("transit", "keys", s.transit)):
        keys += [(kind, f"{'auth/' if kind == 'roles' else ''}{p}/{part}/{n}") for p, n in objects]
    keys += [("system", p) for p in s.system]
    keys += [("system", codify.alias_path(d["alias"])) for d in s.system.values() if d.get("alias")]
    return dict.fromkeys(keys)


def compare(managed: list[Managed], s: Source, *, ignore: list[str] | None = None, managed_only: bool = False) -> Result:
    ignored = codify.ignorer(ignore or [])
    c = codify.codify(s, set(KINDS))
    written = {(r.kind, r.path): r for r in c.resources}
    reasons = {x["path"]: x["reason"] for x in c.left_out}
    present = _present(s)
    out = Result(missing=list(s.missing))

    def denied(kind: str, path: str) -> bool:
        """Whether the token couldn't tell if this object is there, or all of what it says."""
        if kind == "system":
            base = {"identity/group": "identity/group/name", "identity/group-alias": "identity/group/name"}.get(
                area := codify.system_area(path)[0], area)
            return any(r in s.missing for r in (f"list on {base}", f"read on {base}/*", f"read on {base}"))
        base = path if path.endswith("/config") or kind == "auth" else path.rpartition("/")[0]
        return any(r in s.missing for r in (f"list on {base}", f"read on {base}/*", f"read on {base}", f"read on {base}/config"))

    def add(kind: str, path: str, status: str, **more: Any) -> None:
        out.objects.append({"kind": kind, "path": path, "status": status, **more})

    for m in managed:
        key = (m.kind, m.path)
        if ignored(m.path):
            continue
        if denied(*key) and m.kind != "mounts":
            add(*key, "error", address=m.address, reason="couldn't be read")
        elif key not in present:
            add(*key, "missing", address=m.address)
        elif m.values is None:
            add(*key, "not_compared", address=m.address, reason="managed, by a resource type whose settings aren't compared")
        elif key not in written:
            add(*key, "not_compared", address=m.address, reason=reasons.get(m.path, "not covered"))
        else:
            vault = _flat(written[key].attrs)
            unknown: set[str] = set()
            if m.kind == "auth" and not m.path.endswith("/config"):
                unknown |= _tuning(m, s, vault)
                if m.values.get("description") is None and "oidc_discovery_url" in m.values:
                    unknown.add("description")  # the provider doesn't read a JWT method's on import
            if m.type == "vault_audit":
                vault.update({f"options.{k}": v for k, v in (vault.pop("options", None) or {}).items()})
            if m.type == "vault_identity_group":
                unknown |= {x for flag, f in _EXTERNAL.items() for x in ((flag, f) if m.values.get(flag) else (flag,))}
                if vault.get("type") == "external":
                    unknown |= {"member_entity_ids", "member_group_ids"}
            fields = _differences(m, vault, unknown)
            add(*key, "different" if fields else "equal", address=m.address, **({"fields": fields} if fields else {}))
    if not managed_only:
        have = {(m.kind, m.path) for m in managed}
        for kind, path in present:
            if (kind, path) not in have and not ignored(path):
                add(kind, path, "unmanaged")
    order = {k: i for i, k in enumerate(KINDS)}
    out.objects.sort(key=lambda o: (order[o["kind"]], o["path"]))
    return out

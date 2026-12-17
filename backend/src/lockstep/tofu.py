"""Reading OpenTofu (or Terraform) output: `tofu show -json` of a saved plan, or of state.

Plan and state JSON hold every sensitive attribute in plain text, Vault secrets included. So this
reads only resources of the hashicorp/vault provider whose type it knows (ACL policies and
Kubernetes, JWT/OIDC and AppRole roles), checks the type before touching anything else, and keeps
only the fields Lockstep compares: a policy's name and text, a role's mount, name and the fields
`policy.roles.FIELDS` lists. Nothing else from the file is kept, logged or returned.

See docs/proposals/opentofu-plan-review.md and docs/proposals/opentofu-state-and-codify.md.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .policy.roles import FIELDS, TF_RESOURCE

MAX_BYTES = 256 * 1024 * 1024
PROVIDER_SUFFIX = "/hashicorp/vault"  # registry.opentofu.org/… or registry.terraform.io/…
ROLE_KINDS: dict[str, str] = {resource: kind for kind, resource in TF_RESOURCE.items()}
GRANT_KINDS = {"identity-group", "identity-group-policies", "userpass", "ldap-group", "token-role"}
AUTH_KIND = "auth-method"
SKIPPED_ACTIONS = (("no-op",), ("read",), ("forget",))  # forget: a `removed` block leaves it in Vault


_SHAPE = "isn't `tofu show -json` output: its structure is not what OpenTofu writes"


class TofuError(ValueError):
    """The file isn't usable `tofu show -json` output (the message says why)."""


@dataclass(frozen=True)
class TypeSpec:
    kind: str
    fields: frozenset[str]
    key: Callable[[dict[str, Any], str], str]  # (allow-listed values, address) -> key


def _part(v: Any, fallback: str) -> str:
    return str(v).strip("/") if v not in (None, "") else fallback


def _role_key(v: dict, a: str) -> str:
    return f"auth/{_part(v.get('backend'), '?')}/role/{_part(v.get('role_name'), a)}"


_TOKEN = {"token_ttl", "token_max_ttl", "token_period"}
TYPES: dict[str, TypeSpec] = {
    "vault_policy": TypeSpec("policy", frozenset({"name", "policy"}), lambda v, a: f"policy:{v.get('name') or a}"),
    **{resource: TypeSpec(kind, frozenset({"backend", "role_name", *FIELDS[kind]}), _role_key)
       for resource, kind in ROLE_KINDS.items()},
    "vault_identity_group": TypeSpec(
        "identity-group",
        frozenset({"name", "type", "policies", "member_entity_ids", "member_group_ids", "external_policies"}),
        lambda v, a: f"identity/group/{_part(v.get('name'), a)}"),
    "vault_identity_group_policies": TypeSpec(
        "identity-group-policies", frozenset({"group_name", "group_id", "policies", "exclusive"}),
        lambda v, a: f"identity/group/{_part(v.get('group_name') or v.get('group_id'), a)}"),
    "vault_userpass_auth_backend_user": TypeSpec(
        "userpass", frozenset({"mount", "username", "token_policies", "token_bound_cidrs", *_TOKEN}),
        lambda v, a: f"auth/{_part(v.get('mount'), 'userpass')}/users/{_part(v.get('username'), a)}"),
    "vault_ldap_auth_backend_group": TypeSpec(
        "ldap-group", frozenset({"backend", "groupname", "policies"}),
        lambda v, a: f"auth/{_part(v.get('backend'), 'ldap')}/groups/{_part(v.get('groupname'), a)}"),
    "vault_token_auth_backend_role": TypeSpec(
        "token-role",
        frozenset({"role_name", "allowed_policies", "allowed_policies_glob", "disallowed_policies",
                   "disallowed_policies_glob", "orphan", "renewable", "token_policies", "token_explicit_max_ttl",
                   "path_suffix", *_TOKEN}),
        lambda v, a: f"auth/token/roles/{_part(v.get('role_name'), a)}"),
    "vault_auth_backend": TypeSpec(
        AUTH_KIND, frozenset({"path", "type", "local", "description"}),
        lambda v, a: f"sys/auth/{_part(v.get('path') or v.get('type'), a)}"),
    "vault_jwt_auth_backend": TypeSpec(
        AUTH_KIND, frozenset({"path", "type", "local", "description", "bound_issuer", "oidc_discovery_url",
                              "jwks_url", "oidc_client_id", "default_role"}),
        lambda v, a: f"sys/auth/{_part(v.get('path'), 'jwt')}"),
}


@dataclass(frozen=True)
class TofuObject:
    address: str
    type: str
    key: str  # "policy:<name>", "auth/<mount>/role/<name>", "identity/group/<name>", "sys/auth/<path>", …
    namespace: str | None
    values: dict[str, Any]  # allow-listed fields only


@dataclass(frozen=True)
class TofuChange:
    address: str
    type: str
    key: str
    namespace: str | None
    actions: tuple[str, ...]
    before: TofuObject | None
    after: TofuObject | None
    unknown: tuple[str, ...]  # allow-listed fields only known at apply
    provider_key: str | None = None  # the configuration's provider_config_key, when the plan has it


def _known(type_: str, provider: str | None) -> bool:
    return bool(provider) and str(provider).endswith(PROVIDER_SUFFIX) and type_ in TYPES


def _object(address: str, type_: str, raw: Any) -> TofuObject | None:
    if not isinstance(raw, dict):
        return None
    spec = TYPES[type_]
    values = {k: v for k, v in raw.items() if k in spec.fields and v is not None}
    return TofuObject(address=address, type=type_, key=spec.key(values, address),
                      namespace=raw.get("namespace") or None, values=values)


def vault_providers(doc: dict) -> int:
    """How many `vault` provider configurations (the default and each alias) the plan declares."""
    pc = (doc.get("configuration") or {}).get("provider_config") if isinstance(doc.get("configuration"), dict) else None
    if not isinstance(pc, dict):
        return 1
    n = sum(1 for v in pc.values() if isinstance(v, dict) and v.get("name") == "vault")
    return max(n, 1)


def provider_namespace(doc: dict) -> str | None:
    """The namespace set on the default `vault` provider block: its value, "?" when it comes from an
    expression only known at apply, or None when the block sets none."""
    conf = doc.get("configuration")
    pc = conf.get("provider_config") if isinstance(conf, dict) else None
    vault = pc.get("vault") if isinstance(pc, dict) else None
    ns = ((vault or {}).get("expressions") or {}).get("namespace") if isinstance(vault, dict) else None
    if not isinstance(ns, dict):
        return None
    value = ns.get("constant_value")
    return str(value).strip("/") if isinstance(value, str) and value.strip("/") else "?"


def _provider_keys(doc: dict) -> dict[str, str]:
    conf = doc.get("configuration")
    root = conf.get("root_module") if isinstance(conf, dict) else None
    res = root.get("resources") if isinstance(root, dict) else None
    return {r["address"]: r["provider_config_key"] for r in res or []
            if isinstance(r, dict) and isinstance(r.get("address"), str) and isinstance(r.get("provider_config_key"), str)}


def load(path: str) -> tuple[Literal["plan", "state"], dict]:
    """Read a `tofu show -json` file and say whether it's a plan or state."""
    doc = read_json(path)
    return _kind(doc, path), doc


def read_json(path: str) -> dict:
    p = Path(path).expanduser()
    try:
        if p.stat().st_size > MAX_BYTES:
            raise TofuError(f"{path} is larger than {MAX_BYTES // (1024 * 1024)} MB")
        text = p.read_text()
    except OSError as e:
        raise TofuError(f"can't read {path}: {e.strerror or e}") from e
    except UnicodeDecodeError as e:
        raise TofuError(f"{path} isn't text") from e
    if not text.strip():
        raise TofuError(f"{path} is empty")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise TofuError(f"{path} isn't JSON ({e.msg}, line {e.lineno})") from e
    if not isinstance(doc, dict):
        raise TofuError(f"{path} isn't `tofu show -json` output (expected a JSON object)")
    return doc


def _kind(doc: dict, where: str = "the file") -> Literal["plan", "state"]:
    if "resource_changes" in doc or "planned_values" in doc:
        return "plan"
    if isinstance(doc.get("values"), dict) and "format_version" in doc:
        return "state"
    raise TofuError(f"{where} doesn't look like `tofu show -json` output of a plan or of state")


def state_resources(doc: dict) -> Iterator[tuple[str, str, dict]]:
    """(address, type, values) of every resource of the vault provider in a state, modules included.
    The values hold secrets in plain text: take only the fields needed, by name."""
    return ((str(r.get("address", "?")), str(r.get("type", "")), r["values"]) for r in _vault_resources(doc))


def state_tool(doc: dict) -> Literal["opentofu", "terraform"]:
    """Which tool wrote a state: each has its own provider registry."""
    hosts = {str(r["provider_name"]).split("/", 1)[0] for r in _vault_resources(doc)}
    return "terraform" if "registry.terraform.io" in hosts else "opentofu"


def _vault_resources(doc: dict) -> Iterator[dict]:
    if _kind(doc) != "state":
        raise TofuError("this is a plan, not state: for state, run `tofu show -json` without a plan file")

    def walk(module: Any) -> Iterator[dict]:
        if not isinstance(module, dict):
            raise TofuError(_SHAPE)
        for r in module.get("resources") or []:
            if not isinstance(r, dict):
                raise TofuError(_SHAPE)
            if (r.get("mode") == "managed" and str(r.get("provider_name") or "").endswith(PROVIDER_SUFFIX)
                    and isinstance(r.get("values"), dict)):
                yield r
        for child in module.get("child_modules") or []:
            yield from walk(child)

    yield from walk(doc["values"].get("root_module") or {})


def read_state(doc: dict) -> list[TofuObject]:
    """The policies and roles a state manages (modules included)."""
    found = (_object(address, type_, raw) for address, type_, raw in state_resources(doc) if type_ in TYPES)
    return [o for o in found if o]


def read_plan(doc: dict) -> tuple[list[TofuChange], dict[str, str]]:
    """The changes a plan makes to policies and roles, and the plan's tool and format versions."""
    if _kind(doc) != "plan":
        raise TofuError("this is OpenTofu state, not a plan: make one with `tofu plan -out plan.out`, "
                        "then `tofu show -json plan.out`")
    changes: list[TofuChange] = []
    keys = _provider_keys(doc)
    rcs = doc.get("resource_changes") or []
    if not isinstance(rcs, list):
        raise TofuError(_SHAPE)
    for rc in rcs:
        if not isinstance(rc, dict):
            raise TofuError(_SHAPE)
        type_ = rc.get("type", "")
        if rc.get("mode", "managed") != "managed" or rc.get("deposed") or not _known(type_, rc.get("provider_name")):
            continue  # deposed: an old instance a replacement removes; the replacement itself is listed too
        ch = rc.get("change") or {}
        if not isinstance(ch, dict):
            raise TofuError(_SHAPE)
        actions = tuple(ch.get("actions") or ())
        if actions in SKIPPED_ACTIONS:
            continue
        address = rc.get("address", "?")
        before, after = _object(address, type_, ch.get("before")), _object(address, type_, ch.get("after"))
        unknown_raw = ch.get("after_unknown") if isinstance(ch.get("after_unknown"), dict) else {}
        unknown = tuple(sorted(k for k, v in unknown_raw.items() if v is True and k in TYPES[type_].fields))
        ref = after or before
        changes.append(TofuChange(address=address, type=type_, key=ref.key if ref else address,
                                  namespace=ref.namespace if ref else None, actions=actions,
                                  before=before, after=after, unknown=unknown,
                                  provider_key=keys.get(address.split("[")[0])))
    return changes, {"tool_version": str(doc.get("terraform_version", "")),
                     "format_version": str(doc.get("format_version", ""))}

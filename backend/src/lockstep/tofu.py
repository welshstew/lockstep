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
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .policy.roles import FIELDS, TF_RESOURCE

MAX_BYTES = 256 * 1024 * 1024
PROVIDER_SUFFIX = "/hashicorp/vault"  # registry.opentofu.org/… or registry.terraform.io/…
ROLE_KINDS: dict[str, str] = {resource: kind for kind, resource in TF_RESOURCE.items()}
SKIPPED_ACTIONS = (("no-op",), ("read",), ("forget",))  # forget: a `removed` block leaves it in Vault


_SHAPE = "isn't `tofu show -json` output: its structure is not what OpenTofu writes"


class TofuError(ValueError):
    """The file isn't usable `tofu show -json` output (the message says why)."""


@dataclass(frozen=True)
class TofuObject:
    address: str
    type: str
    key: str  # "policy:<name>" or "auth/<mount>/role/<name>"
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


def _known(type_: str, provider: str | None) -> bool:
    return bool(provider) and str(provider).endswith(PROVIDER_SUFFIX) and (type_ == "vault_policy" or type_ in ROLE_KINDS)


def _allowed(type_: str) -> set[str]:
    if type_ == "vault_policy":
        return {"name", "policy"}
    return {"backend", "role_name", *FIELDS[ROLE_KINDS[type_]]}


def _key(type_: str, values: dict[str, Any], address: str) -> str:
    if type_ == "vault_policy":
        return f"policy:{values.get('name') or address}"
    return f"auth/{str(values.get('backend') or '?').strip('/')}/role/{values.get('role_name') or address}"


def _object(address: str, type_: str, raw: Any) -> TofuObject | None:
    if not isinstance(raw, dict):
        return None
    values = {k: v for k, v in raw.items() if k in _allowed(type_) and v is not None}
    return TofuObject(address=address, type=type_, key=_key(type_, values, address),
                      namespace=raw.get("namespace") or None, values=values)


def load(path: str) -> tuple[Literal["plan", "state"], dict]:
    """Read a `tofu show -json` file and say whether it's a plan or state."""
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
    return _kind(doc, path), doc


def _kind(doc: dict, where: str = "the file") -> Literal["plan", "state"]:
    if "resource_changes" in doc or "planned_values" in doc:
        return "plan"
    if isinstance(doc.get("values"), dict) and "format_version" in doc:
        return "state"
    raise TofuError(f"{where} doesn't look like `tofu show -json` output of a plan or of state")


def read_state(doc: dict) -> list[TofuObject]:
    """The policies and roles a state manages (modules included)."""
    if _kind(doc) != "state":
        raise TofuError("this is a plan, not state: for state, run `tofu show -json` without a plan file")
    out: list[TofuObject] = []

    def walk(module: Any) -> None:
        if not isinstance(module, dict):
            raise TofuError(_SHAPE)
        for r in module.get("resources") or []:
            if not isinstance(r, dict):
                raise TofuError(_SHAPE)
            if r.get("mode") != "managed" or not _known(r.get("type", ""), r.get("provider_name")):
                continue
            obj = _object(r.get("address", "?"), r["type"], r.get("values"))
            if obj:
                out.append(obj)
        for child in module.get("child_modules") or []:
            walk(child)

    walk(doc["values"].get("root_module") or {})
    return out


def read_plan(doc: dict) -> tuple[list[TofuChange], dict[str, str]]:
    """The changes a plan makes to policies and roles, and the plan's tool and format versions."""
    if _kind(doc) != "plan":
        raise TofuError("this is OpenTofu state, not a plan: make one with `tofu plan -out plan.out`, "
                        "then `tofu show -json plan.out`")
    changes: list[TofuChange] = []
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
        unknown = tuple(sorted(k for k, v in unknown_raw.items() if v is True and k in _allowed(type_)))
        ref = after or before
        changes.append(TofuChange(address=address, type=type_, key=ref.key if ref else address,
                                  namespace=ref.namespace if ref else None, actions=actions,
                                  before=before, after=after, unknown=unknown))
    return changes, {"tool_version": str(doc.get("terraform_version", "")),
                     "format_version": str(doc.get("format_version", ""))}

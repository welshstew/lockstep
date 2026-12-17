"""What to write: a Plan of policies and roles to write and delete, from what was read from one
Vault (export) or from a comparison of two (promotion). Pure: no Vault calls."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from .. import codify
from .bundle import NAME, BundlePolicy, Deletes
from .compare import PolicyProfile
from .roles import ROLE_NAME, Kind, RoleSpec, compare_roles, kind_of, map_name, normalise, rewrite

_PATH = re.compile(r'(path\s+")((?:[^"\\]|\\.)*)(")')


@dataclass
class Plan:
    policies: list[BundlePolicy] = field(default_factory=list)
    roles: list[RoleSpec] = field(default_factory=list)
    deletes: Deletes = field(default_factory=Deletes)
    notes: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.policies or self.roles or self.deletes.policies or self.deletes.roles)


@dataclass
class MountPair:
    source: str
    target: str | None
    kind: Kind | None
    left: dict[str, dict]  # name -> normalised role
    right: dict[str, dict]
    error: str = ""


def _rewrite_str(s: str, profile: PolicyProfile) -> str:
    for r in profile.rewrites:
        s = s.replace(r.find, r.replace)
    return s


def rewrite_paths(text: str, profile: PolicyProfile | None) -> str:
    """Apply the profile's rewrites inside the quoted path of each `path "..."` stanza only."""
    if not profile or not profile.rewrites:
        return text
    if text.lstrip().startswith("{"):
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("path"), dict):
            doc["path"] = {_rewrite_str(k, profile): v for k, v in doc["path"].items()}
            return json.dumps(doc, indent=2) + "\n"
    return _PATH.sub(lambda m: m[1] + _rewrite_str(m[2], profile) + m[3], text)


def _role_ref(mount: str, name: str) -> str:
    return f"auth/{mount}/role/{name}"


def _why(e: ValidationError, name: str, pattern: str) -> str:
    return "a name Lockstep can't write" if not re.match(pattern, name) else e.errors()[0]["msg"]


def _policy(plan: Plan, name: str, text: str) -> BundlePolicy | None:
    try:
        return BundlePolicy(name=name, text=text)
    except ValidationError as e:
        plan.notes.append(f"Skipped: policy {name}: {_why(e, name, NAME.pattern)}")
        return None


def _role(plan: Plan, kind: Kind, mount: str, name: str, body: dict) -> RoleSpec | None:
    try:
        return RoleSpec(kind=kind, mount=mount, name=name, body=body)
    except ValidationError as e:
        plan.notes.append(f"Skipped: {_role_ref(mount, name)}: "
                          f"{_why(e, name, ROLE_NAME)}")
        return None


def plan_export(s: codify.Source) -> Plan:
    plan = Plan()
    names = sorted(n for n in s.policies if n not in codify.BUILT_IN_POLICIES)
    plan.policies = [p for n in names if (p := _policy(plan, n, s.policies[n]))]
    exported = {p.name for p in plan.policies}
    for (mount, name), raw in sorted(s.roles.items()):
        mount = mount.strip("/")
        kind = kind_of((s.auth.get(mount) or {}).get("type") or "")
        if not kind:
            continue
        body = normalise(kind, raw)
        if r := _role(plan, kind, mount, name, body):
            plan.roles.append(r)
            plan.notes += [f"Warning: {_role_ref(mount, name)} names policy {pol}, which this bundle doesn't write"
                           for pol in body.get("token_policies") or [] if pol not in exported | {"default"}]
    plan.notes += [f"Couldn't read: {m}" for m in s.missing]
    return plan


def _one_each(plan: Plan, writes: list[tuple[str, str, Any]], what: str) -> list[Any]:
    """Writes whose target is written once; two sources written to one target: neither, with a note."""
    sources: dict[str, list[str]] = defaultdict(list)
    for target, source, _ in writes:
        sources[target].append(source)
    for target, srcs in sources.items():
        if len(srcs) > 1:
            plan.notes.append(f"Skipped: {what}{target}: both {' and '.join(sorted(srcs))} would be written to it")
    return [x for target, _, x in writes if len(sources[target]) == 1]


def plan_promotion(pairs: list[dict], mounts: list[MountPair], target_policies: set[str],
                   profile: PolicyProfile | None, deletes: bool,
                   target_roles: dict[str, dict[str, dict]] | None = None) -> Plan:
    """`target_roles`: roles on target mounts that `mounts` doesn't cover (mount -> name -> role), only
    checked for naming a policy the plan deletes."""
    plan = Plan()
    deleted: set[str] = set()
    writes: list[tuple[str, str, BundlePolicy]] = []
    for p in pairs:
        status = p["status"]
        name = p.get("right") or (map_name(p["left"], profile) if p.get("left") else None) or p.get("left")
        if name in codify.BUILT_IN_POLICIES:
            continue
        if status in ("different", "left_only"):
            if pol := _policy(plan, name, rewrite_paths(p.get("left_text") or "", profile)):
                writes.append((name, p.get("left") or name, pol))
        elif status == "right_only":
            if deletes:
                plan.deletes.policies.append(name)
                deleted.add(name)
            else:
                plan.notes.append(f"Only on the target, left alone: policy {name}")
        elif status == "error":
            plan.notes.append(f"Couldn't compare policy {name}: {p.get('note') or 'error'}")
    plan.policies = _one_each(plan, writes, "policy ")
    written = {p.name for p in plan.policies}
    known = (target_policies - deleted) | written | {"default"}

    def gone(ref: str, role: dict) -> list[str]:
        return [f"Warning: {ref} names policy {pol}, which the target won't have"
                for pol in role.get("token_policies") or [] if pol in deleted]

    warnings: list[str] = []
    for m in mounts:
        if m.target is None:
            plan.notes.append(f"Skipped: auth/{m.source} has no partner on the target")
            continue
        if m.error or m.kind is None:
            plan.notes.append(f"Skipped: auth/{m.source}: {m.error or 'not a type Lockstep writes roles for'}")
            continue
        role_writes: list[tuple[str, str, RoleSpec]] = []
        replaced: set[str] = set()
        for c in compare_roles(m.left, m.right, profile):
            status = c["status"]
            if status in ("different", "left_only"):
                name = c["right"] or map_name(c["left"], profile) or c["left"]
                if r := _role(plan, m.kind, m.target, name, rewrite(m.left[c["left"]], profile)):
                    role_writes.append((name, c["left"], r))
            elif status == "right_only":
                if deletes:
                    plan.deletes.roles.append((m.target, c["right"]))
                    replaced.add(c["right"])
                else:
                    plan.notes.append(f"Only on the target, left alone: {_role_ref(m.target, c['right'])}")
        for r in _one_each(plan, role_writes, f"auth/{m.target}/role/"):
            plan.roles.append(r)
            replaced.add(r.name)
            for pol in r.body.get("token_policies") or []:
                if pol not in known:
                    warnings.append(f"Warning: {_role_ref(m.target, r.name)} names policy {pol}, which the target won't have")
        for name, role in sorted(m.right.items()):
            if name not in replaced:
                warnings += gone(_role_ref(m.target, name), role)
    for mount, roles in sorted((target_roles or {}).items()):
        for name, role in sorted(roles.items()):
            warnings += gone(_role_ref(mount, name), role)
    plan.notes += warnings
    return plan

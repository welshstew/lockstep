"""Reviewing the access changes in an OpenTofu plan: what each policy and role change does to who
can do what, judged by meaning rather than by text.

A policy change *widens* (a capability gained on some path), *narrows* (only lost), is *mixed*
(both, or a change to parameters we can't rank), is *formatting* only, or is *unknown* (the text is
only known at apply, or doesn't parse). A role change is ranked by what it lets in: fewer bindings,
`*`, more policies or longer-lived tokens widen. See docs/proposals/opentofu-plan-review.md.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel

from ..tofu import ROLE_KINDS, TofuChange
from .compare import compare_texts
from .compare import normalise as normalise_policy
from .hcl import PolicyParseError, parse_policy
from .roles import FIELDS, LABELS, Finding, lint
from .roles import normalise as normalise_role

Kind = Literal["widens", "narrows", "mixed", "formatting", "unknown"]
FailOn = Literal["widen", "finding", "change", "never"]

# Role fields that limit who can log in: emptier or "*" lets more in
BINDINGS = ("bound_service_account_names", "bound_service_account_namespaces", "bound_audiences", "bound_claims",
            "bound_subject", "audience", "token_bound_cidrs", "secret_id_bound_cidrs",
            "bound_service_account_namespace_selector")
# Longer is wider
LIFETIMES = ("token_ttl", "token_max_ttl", "token_explicit_max_ttl", "token_period", "secret_id_ttl")


class PolicyReview(BaseModel):
    address: str
    name: str
    namespace: str | None
    actions: list[str]
    kind: Kind
    created: bool
    deleted: bool
    rules: list[dict[str, Any]]  # paths whose capabilities change (compare_texts rules)


class RoleReview(BaseModel):
    address: str
    key: str
    role_kind: str
    actions: list[str]
    kind: Kind
    fields: list[dict[str, Any]]  # {"field", "label", "before", "after"}
    findings: list[Finding]


class Review(BaseModel):
    tool_version: str
    policies: list[PolicyReview]
    roles: list[RoleReview]
    findings: list[str]


def _kind(gain: bool, loss: bool) -> Kind:
    return "mixed" if gain and loss else "widens" if gain else "narrows" if loss else "formatting"


def _rule_effect(old: set[str], new: set[str]) -> tuple[bool, bool]:
    """(gain, loss) for one path. Any change is one or the other, never neither."""
    if old == new:
        return False, False
    if "deny" in new and "deny" not in old:
        return False, True  # a deny added (on a path that had rules or not) takes access away
    if "deny" in old and "deny" not in new:
        return True, False  # a deny removed hands the path back to whatever else grants it
    return bool(new - old), bool(old - new)


def _glob(path: str) -> re.Pattern:
    """A policy path as Vault matches it: `+` is one segment, a trailing `*` any suffix."""
    pattern = re.escape(path.removesuffix("*")).replace(r"\+", "[^/]+")
    return re.compile(pattern + (".*" if path.endswith("*") else ""))


def _sample(path: str) -> str:
    return path.removesuffix("*").replace("+", "x")


def _overlaps(a: str, b: str) -> bool:
    """Whether some request path matches both (checked with a sample of each)."""
    return a != b and bool(_glob(b).fullmatch(_sample(a)) or _glob(a).fullmatch(_sample(b)))


def _whole_policy(text: str, created: bool) -> list[dict[str, Any]]:
    caps = normalise_policy(parse_policy(text))
    return [{"path": p, "left": None if created else e["caps"], "right": e["caps"] if created else None,
             "change": "right_only" if created else "left_only"} for p, e in sorted(caps.items())]


def _review_policy(c: TofuChange, findings: list[str]) -> PolicyReview:
    ref = c.after or c.before
    name = str(ref.values.get("name") or c.address) if ref else c.address
    created, deleted = c.before is None, c.after is None
    base = {"address": c.address, "name": name, "namespace": c.namespace, "actions": list(c.actions),
            "created": created, "deleted": deleted}
    before = c.before.values.get("policy") if c.before else None
    after = c.after.values.get("policy") if c.after else None
    if "policy" in c.unknown or (not deleted and after is None):
        return PolicyReview(**base, kind="unknown", rules=[])
    try:
        if created or deleted:
            rules = _whole_policy(after if created else before, created)
            # deny rules take access away from tokens that also hold a granting policy
            has_deny = any("deny" in (r["right"] if created else r["left"]) for r in rules)
            return PolicyReview(**base, kind=_kind(created or has_deny, deleted or has_deny), rules=rules)
        parse_policy(before, name), parse_policy(after, name)
    except PolicyParseError as e:
        findings.append(f"{name}: can't parse the policy ({e}), so its change can't be judged")
        return PolicyReview(**base, kind="unknown", rules=[])
    res = compare_texts(before, after, names=(name, name))
    rules = [r for r in res["rules"] if r["change"] != "same"]
    remaining = list(normalise_policy(parse_policy(after, name)))
    gain = loss = False
    for r in rules:
        g, lo = _rule_effect(set(r["left"] or []), set(r["right"] or []))
        if r["left_extra"] != r["right_extra"]:
            g = lo = True  # parameters changed: can't rank them
        if lo and any(_overlaps(r["path"], other) for other in remaining):
            g = True  # Vault uses the most specific match: narrowing this path can hand it to a broader rule
        gain, loss = gain or g, loss or lo
    return PolicyReview(**base, kind=_kind(gain, loss), rules=rules)


def _role_values(values: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in values.items() if k not in ("backend", "role_name")}


def _set_of(v: Any) -> set[str]:
    if isinstance(v, dict):
        return {f"{k}={x}" for k, vs in v.items() for x in (vs if isinstance(vs, list) else str(vs).split(","))}
    if isinstance(v, list):
        return {str(x) for x in v}
    return {str(v)} if v not in (None, "") else set()


def _role_effect(kind: str, old: dict[str, Any], new: dict[str, Any]) -> tuple[bool, bool, list[str]]:
    gain = loss = False
    changed = [k for k in sorted(set(old) | set(new)) if old.get(k) != new.get(k)]
    ranked: set[str] = set()
    pol_old, pol_new = set(old.get("token_policies") or []), set(new.get("token_policies") or [])
    if pol_new - pol_old:
        gain = True
    if pol_old - pol_new:
        loss = True
    ranked.add("token_policies")
    for f in BINDINGS:
        if f not in changed:
            continue
        ranked.add(f)
        a, b = _set_of(old.get(f)), _set_of(new.get(f))
        if a and not b:
            gain = True
        elif b and not a:
            loss = True
        elif "*" in b and "*" not in a:
            gain = True
        else:  # more accepted values lets more in; fewer lets fewer
            gain, loss = gain or bool(b - a), loss or bool(a - b)
    defaults = FIELDS[kind]
    if "bind_secret_id" in changed:
        ranked.add("bind_secret_id")
        was, now = old.get("bind_secret_id", defaults.get("bind_secret_id")), new.get("bind_secret_id", defaults.get("bind_secret_id"))
        gain, loss = gain or (was and not now), loss or (now and not was)
    for f in LIFETIMES:
        if f not in changed:
            continue
        ranked.add(f)
        a, b = old.get(f, 0), new.get(f, 0)
        if isinstance(a, int) and isinstance(b, int):
            if f == "token_period":  # 0: not periodic; any period lets a token be renewed for ever
                longer = (a == 0 and b != 0) or (a != 0 and b != 0 and b > a)
            else:
                longer = b == 0 or (a != 0 and b > a)  # 0: the mount's default, at most unlimited
            gain, loss = gain or longer, loss or not longer
    if any(f not in ranked for f in changed):
        gain = loss = True  # another field changed: can't rank it
    return gain, loss, changed


def _review_role(c: TofuChange) -> RoleReview:
    kind = ROLE_KINDS[c.type]
    old = normalise_role(kind, _role_values(c.before.values)) if c.before else {}
    new = normalise_role(kind, _role_values(c.after.values)) if c.after else {}
    if c.before is None:
        k: Kind = "widens"
        changed = sorted(new)
    elif c.after is None:
        k, changed = "narrows", sorted(old)
    else:
        gain, loss, changed = _role_effect(kind, old, new)
        k = "unknown" if c.unknown else _kind(gain, loss)  # fields only known at apply: can't judge
    fields = [{"field": f, "label": LABELS.get(f, f), "before": old.get(f), "after": new.get(f)} for f in changed]
    findings = lint(kind, new) if c.after is not None else []  # type: ignore[arg-type]
    return RoleReview(address=c.address, key=c.key, role_kind=kind, actions=list(c.actions), kind=k,
                      fields=fields, findings=findings)


def review(changes: list[TofuChange], meta: dict[str, str]) -> Review:
    """The access changes in a plan's policy and role changes (from `tofu.read_plan`)."""
    findings: list[str] = []
    policies = [_review_policy(c, findings) for c in changes if c.type == "vault_policy"]
    roles = [_review_role(c) for c in changes if c.type in ROLE_KINDS]
    deleted = {p.name for p in policies if p.deleted}
    for c in changes:
        if c.type in ROLE_KINDS and c.after is not None:
            for p in sorted(deleted & set(c.after.values.get("token_policies") or [])):
                findings.append(f"{c.key} still names {p}, which this plan deletes")
    return Review(tool_version=meta.get("tool_version", ""), policies=policies, roles=roles, findings=findings)


def fails(r: Review, fail_on: str) -> bool:
    """Whether the review should fail a check, for --fail-on."""
    kinds = [p.kind for p in r.policies] + [x.kind for x in r.roles]
    if fail_on == "widen":
        return any(k in ("widens", "mixed", "unknown") for k in kinds)
    if fail_on == "finding":
        return bool(r.findings) or any(f.level in ("error", "warn") for x in r.roles for f in x.findings)
    if fail_on == "change":
        return any(k != "formatting" for k in kinds)
    return False


def review_schema() -> dict:
    s = Review.model_json_schema()
    s["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    s["title"] = "Lockstep policy review (lockstep policy review --format json)"
    return s

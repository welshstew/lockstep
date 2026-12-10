"""Writing ACL policies, auth roles, identity groups' policies, mount tuning and engine roles from
Lockstep (policy builder phase 5; tuning and engine roles come from Configuration's copy).

  POST /api/access/preview   what each change would do: new, change (with a diff), same, delete;
                             whether the token may do it; a hash of what's there now
  POST /api/access/apply     do it. Each item is re-read first and skipped as a conflict if it
                             changed since the preview (Vault has no check-and-set for policies
                             or roles). Policies are written before roles, deletes last.
  POST /api/access/opentofu      the changes to objects OpenTofu manages, as OpenTofu to put in a
                                 pull request instead (nothing is written)
  POST /api/access/plans         save the changes as a signed access plan (no secrets in it), for
                                 someone with the rights to check and apply
  POST /api/access/plans/check   verify a plan, find the connection to its Vault, preview it
                                 against what's there now (what changed since it was made)
  POST /api/access/plans/apply   apply a plan, skipping anything that changed since it was made

Refused when LOCKSTEP_READ_ONLY is on or LOCKSTEP_POLICY_APPLY is off. `root` and `default`
can't be written or deleted. Every attempt is audit-logged with a hash of the content.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import uuid
import logging
import time
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, ValidationError, model_validator

from ..config import Settings, get_settings
from ..policy.bundle import NAME, BundlePolicy, _tf_name, import_block, policy_block
from ..policy.explain import lint as lint_policy
from ..policy.hcl import PolicyParseError, parse_policy
from ..policy.roles import FIELDS, TF_RESOURCE, RoleSpec, lint as lint_role, normalise, terraform_block
from ..session import Connection, SessionData, load_session
from ..vault import VaultClient, VaultError, _q
from .connections import client_for, get_connection, vault_http_error
from .configcopy import COPYABLE, EngineObjectChange, TuneChange, engine_path, mount_types, normalise as as_text, read_tune, tune_path
from .guard import require_writable
from .. import approvals, plansign
from ..approvals import Approval, ApprovalsOut
from ..plansign import Issuer
from .. import managed, writepolicy

router = APIRouter(prefix="/api/access", tags=["access"])
audit = logging.getLogger("lockstep.audit")

Sess = Annotated[SessionData, Depends(load_session)]
Conf = Annotated[Settings, Depends(get_settings)]
PROTECTED = {"root", "default"}


class RoleRef(BaseModel):
    mount: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=128, pattern=NAME.pattern)


class GroupPolicies(BaseModel):
    """An identity group's policies, set to exactly this list (the group itself must exist)."""
    name: str = Field(min_length=1, max_length=256)
    policies: list[str] = Field(default=[], max_length=100)


class Changes(BaseModel):
    policies: list[BundlePolicy] = Field(default=[], max_length=200)
    roles: list[RoleSpec] = Field(default=[], max_length=200)
    delete_policies: list[str] = Field(default=[], max_length=200)
    delete_roles: list[RoleRef] = Field(default=[], max_length=200)
    group_policies: list[GroupPolicies] = Field(default=[], max_length=200)
    tunes: list[TuneChange] = Field(default=[], max_length=50)  # a mount's or auth method's tuning
    engine_objects: list[EngineObjectChange] = Field(default=[], max_length=200)  # engine roles (configcopy)

    @model_validator(mode="after")
    def _check(self):
        if not (self.policies or self.roles or self.delete_policies or self.delete_roles or self.group_policies
                or self.tunes or self.engine_objects):
            raise ValueError("nothing to do")
        if len({g.name for g in self.group_policies}) != len(self.group_policies):
            raise ValueError("a group appears twice")
        touched = [p.name for p in self.policies] + self.delete_policies
        if PROTECTED & set(touched):
            raise ValueError("the root and default policies can't be changed from Lockstep")
        if len(set(touched)) != len(touched):
            raise ValueError("a policy appears twice")
        rk = [(r.mount.strip("/"), r.name) for r in self.roles] + [(r.mount.strip("/"), r.name) for r in self.delete_roles]
        if len(set(rk)) != len(rk):
            raise ValueError("a role appears twice")
        return self


class AccessChanges(Changes):
    conn_id: str


class ApplyRequest(AccessChanges):
    expected: dict[str, str | None] = {}  # item id -> hash from the preview (None: didn't exist)
    confirm: bool


class Item(BaseModel):
    id: str  # "policy:<name>", "role:<mount>/<name>", "group:<name>", "tune:<secret|auth>:<path>", "engine:<path>"
    kind: Literal["policy", "role", "group", "tune", "engine"]
    name: str
    action: Literal["new", "change", "same", "delete", "absent"]
    hash: str | None  # what's in Vault now (None: nothing)
    diff: str = ""  # unified diff (policies) or field list (roles)
    allowed: bool | None = None  # may the token do it (None: can't tell)
    status: Literal["ready", "noop", "denied", "invalid", "conflict", "applied", "error"] = "ready"
    problems: list[str] = []
    warnings: list[str] = []
    managed_by: str | None = None  # "OpenTofu" or "Terraform": what manages it (lockstep.managed)


def _hash(text: str | None) -> str | None:
    return None if text is None else hashlib.sha256(text.encode()).hexdigest()[:16]


def _role_text(kind: str, role: dict) -> str:
    return json.dumps(normalise(kind, role), sort_keys=True, indent=2)  # type: ignore[arg-type]


def _full_role(spec: RoleSpec) -> dict:
    """Every field, at its value or its default, so a write replaces the role rather than merging."""
    norm = normalise(spec.kind, spec.body)
    return {k: norm.get(k, default) for k, default in FIELDS[spec.kind].items()
            if not (spec.kind == "kubernetes" and k == "bound_service_account_namespace_selector" and not norm.get(k))}


class Unreadable(Exception):
    """The token may not read what's there now, so it can't be previewed (or safely replaced)."""


async def _read_policy(v: VaultClient, name: str) -> str | None:
    try:
        return await v.policy_text(name)
    except VaultError as e:
        if e.status == 404:
            return None
        if e.denied:
            raise Unreadable(f"Can't read the current policy (needs read on sys/policies/acl/{name})") from e
        raise


async def _read_role(v: VaultClient, mount: str, name: str) -> dict | None:
    try:
        return (await v.request("GET", f"auth/{mount}/role/{name}"))["data"]
    except VaultError as e:
        if e.status == 404:
            return None
        if e.denied:
            raise Unreadable(f"Can't read the current role (needs read on auth/{mount}/role/{name})") from e
        raise


async def _read_group(v: VaultClient, name: str) -> dict | None:
    try:
        return (await v.request("GET", f"identity/group/name/{_q(name)}"))["data"]
    except VaultError as e:
        if e.status == 404:
            return None
        if e.denied:
            raise Unreadable(f"Can't read the group (needs read on identity/group/name/{name})") from e
        raise


def _group_text(policies: list[str]) -> str:
    return "\n".join(sorted(set(policies))) + "\n"


async def _kinds(v: VaultClient) -> dict[str, str]:
    from .roles import auth_mounts
    return {m["path"]: m["kind"] for m in await auth_mounts(v)}


async def plan(v: VaultClient, body: Changes) -> list[Item]:
    items: list[Item] = []
    me = await v.lookup_self()
    mine = set(me.get("policies") or []) | set(me.get("identity_policies") or [])
    paths = [f"sys/policies/acl/{p.name}" for p in body.policies] + [f"sys/policies/acl/{n}" for n in body.delete_policies]
    paths += [f"auth/{r.mount.strip('/')}/role/{r.name}" for r in body.roles + body.delete_roles]  # type: ignore[operator]
    paths += [f"identity/group/name/{g.name}" for g in body.group_policies]
    paths += [tune_path(t.kind, t.path) for t in body.tunes] + [engine_path(o) for o in body.engine_objects]
    try:
        caps = await v.capabilities(paths)
    except VaultError:
        caps = {}

    def may(path: str, *want: str) -> bool | None:
        c = caps.get(path)
        return None if c is None else ("root" in c or any(w in c for w in want))

    for p in body.policies:
        it = Item(id=f"policy:{p.name}", kind="policy", name=p.name, action="new", hash=None,
                  allowed=may(f"sys/policies/acl/{p.name}", "create", "update"))
        try:
            parsed = parse_policy(p.text, p.name)
            errors = [f.message for f in lint_policy([parsed]) if f.level == "error"]
            if errors:
                it.status, it.problems = "invalid", errors
        except PolicyParseError as e:
            it.status, it.problems = "invalid", [f"can't be parsed: {e}"]
        try:
            current = await _read_policy(v, p.name)
        except Unreadable as e:
            it.status, it.problems = "denied", [str(e)]
            items.append(it)
            continue
        it.hash = _hash(current)
        text = p.text if p.text.endswith("\n") else p.text + "\n"
        if current is not None:
            same = current.strip() == text.strip()
            it.action = "same" if same else "change"
            it.diff = "".join(difflib.unified_diff(current.splitlines(True) if current.endswith("\n") else (current + "\n").splitlines(True),
                                                   text.splitlines(True), f"vault: {p.name}", f"new: {p.name}"))
            if same and it.status == "ready":
                it.status = "noop"
        if p.name in mine:
            it.warnings.append("Your own sign-in holds this policy: changing it changes what you can do.")
        items.append(it)

    kinds = await _kinds(v) if (body.roles or body.delete_roles) else {}
    existing = None
    for r in body.roles:
        mount = r.mount.strip("/")
        it = Item(id=f"role:{mount}/{r.name}", kind="role", name=f"{mount}/{r.name}", action="new", hash=None)
        if kinds.get(mount) != r.kind:
            it.status, it.problems = "invalid", [f"auth/{mount} isn't a { {"kubernetes": "Kubernetes", "jwt": "JWT/OIDC", "approle": "AppRole"}[r.kind] } auth mount here"]
        else:
            if existing is None:
                try:
                    existing = set(await v.policy_names())
                except VaultError:
                    existing = set()
            findings = lint_role(r.kind, normalise(r.kind, r.body), existing or None)
            if errs := [f.message for f in findings if f.level == "error"]:
                it.status, it.problems = "invalid", errs
            it.warnings += [f.message for f in findings if f.level == "warn"]
            try:
                current = await _read_role(v, mount, r.name)
            except Unreadable as e:
                it.status, it.problems = "denied", [str(e)]
                items.append(it)
                continue
            new_text = _role_text(r.kind, r.body)
            if current is not None:
                cur_text = _role_text(r.kind, current)
                it.hash = _hash(cur_text)
                it.action = "same" if cur_text == new_text else "change"
                it.diff = "".join(difflib.unified_diff(cur_text.splitlines(True), new_text.splitlines(True),
                                                       f"vault: auth/{mount}/role/{r.name}", "new"))
                if it.action == "same" and it.status == "ready":
                    it.status = "noop"
        it.allowed = may(f"auth/{mount}/role/{r.name}", "create", "update")
        items.append(it)

    known: set[str] | None = None
    for g in body.group_policies:
        it = Item(id=f"group:{g.name}", kind="group", name=g.name, action="change", hash=None,
                  allowed=may(f"identity/group/name/{g.name}", "update"))
        try:
            current = await _read_group(v, g.name)
        except Unreadable as e:
            it.status, it.problems = "denied", [str(e)]
            items.append(it)
            continue
        if current is None:
            it.action, it.status, it.problems = "absent", "invalid", ["No such identity group here (Lockstep sets the policies of existing groups)"]
            items.append(it)
            continue
        cur, new = _group_text(current.get("policies") or []), _group_text(g.policies)
        it.hash = _hash(cur)
        it.diff = "".join(difflib.unified_diff(cur.splitlines(True), new.splitlines(True),
                                               f"vault: group {g.name} policies", "new"))
        if cur == new:
            it.action, it.status = "same", "noop"
        if known is None:
            try:
                known = set(await v.policy_names())
            except VaultError:
                known = set()
        if known and (unknown := sorted(set(g.policies) - known - {"default"})):
            it.warnings.append(f"No such policy on this Vault yet: {', '.join(unknown)}")
        if PROTECTED & set(g.policies) - {"default"}:
            it.status, it.problems = "invalid", ["A group can't be given the root policy from Lockstep"]
        if me.get("entity_id") and me["entity_id"] in (current.get("member_entity_ids") or []):
            it.warnings.append("You're a member of this group: changing its policies changes what you can do.")
        items.append(it)

    for t in body.tunes:
        it = Item(id=f"tune:{t.kind}:{t.path}", kind="tune", name=f"{'auth method' if t.kind == 'auth' else 'secrets engine'} {t.path}/",
                  action="change", hash=None, allowed=may(tune_path(t.kind, t.path), "update"))
        try:
            current = await read_tune(v, t.kind, t.path)
        except VaultError as e:
            it.status = "denied" if e.denied else "invalid"
            it.problems = [f"Can't read the tuning (needs read on {tune_path(t.kind, t.path)})" if e.denied
                           else f"No {'auth method' if t.kind == 'auth' else 'secrets engine'} at {t.path}/ here"]
            items.append(it)
            continue
        keys = sorted(t.config)
        cur, new = as_text(current, keys), as_text(t.config, keys)
        it.hash = _hash(cur)
        it.diff = "".join(difflib.unified_diff((cur or "").splitlines(True), (new or "").splitlines(True), "vault: tuning", "new"))
        if cur == new:
            it.action, it.status = "same", "noop"
        items.append(it)

    types: dict[str, str] | None = None
    for o in body.engine_objects:
        path = engine_path(o)
        it = Item(id=f"engine:{o.mount}/{o.kind}/{o.name}", kind="engine", name=f"{o.mount}/{o.kind}/{o.name}",
                  action="new", hash=None, allowed=may(path, "create", "update"))
        if types is None:
            types = await mount_types(v)
        etype = types.get(o.mount)
        if etype is None or o.kind not in COPYABLE.get(etype, set()):
            it.status, it.problems = "invalid", [f"{o.mount}/ isn't a secrets engine here that Lockstep copies {o.kind} to"
                                                 if etype is None or o.kind in {k for ks in COPYABLE.values() for k in ks}
                                                 else f"{o.kind} of a {etype} engine can't be copied"]
            items.append(it)
            continue
        try:
            current = (await v.request("GET", f"{o.mount}/{o.kind}/{_q(o.name)}")).get("data")
        except VaultError as e:
            if e.status != 404:
                it.status = "denied" if e.denied else "error"
                it.problems = [f"Can't read {o.mount}/{o.kind}/{o.name}: {e.message}"]
                items.append(it)
                continue
            current = None
        if o.kind == "keys" and current is None:
            it.action, it.status, it.problems = "absent", "invalid", ["The Transit key doesn't exist here: create it first (Lockstep doesn't make key material)"]
            items.append(it)
            continue
        keys = sorted(o.body)
        cur, new = as_text(current, keys), as_text(o.body, keys)
        it.hash = _hash(as_text(current))
        if current is not None:
            it.action = "same" if cur == new else "change"
            it.diff = "".join(difflib.unified_diff((cur or "").splitlines(True), (new or "").splitlines(True),
                                                   f"vault: {it.name}", "new"))
            if it.action == "same":
                it.status = "noop"
        else:
            it.diff = new or ""
        items.append(it)

    for n in body.delete_policies:
        try:
            current = await _read_policy(v, n)
        except Unreadable as e:
            items.append(Item(id=f"policy:{n}", kind="policy", name=n, action="delete", hash=None, status="denied", problems=[str(e)]))
            continue
        it = Item(id=f"policy:{n}", kind="policy", name=n, action="delete" if current is not None else "absent",
                  hash=_hash(current), allowed=may(f"sys/policies/acl/{n}", "delete"),
                  status="ready" if current is not None else "noop")
        if n in mine:
            it.warnings.append("Your own sign-in holds this policy: deleting it removes what it gave you.")
        items.append(it)
    for r in body.delete_roles:
        mount = r.mount.strip("/")
        try:
            current = await _read_role(v, mount, r.name)
        except Unreadable as e:
            items.append(Item(id=f"role:{mount}/{r.name}", kind="role", name=f"{mount}/{r.name}", action="delete",
                              hash=None, status="denied", problems=[str(e)]))
            continue
        kind = kinds.get(mount)
        items.append(Item(id=f"role:{mount}/{r.name}", kind="role", name=f"{mount}/{r.name}",
                          action="delete" if current is not None else "absent",
                          hash=_hash(_role_text(kind, current)) if current is not None and kind else None,
                          allowed=may(f"auth/{mount}/role/{r.name}", "delete"),
                          status="ready" if current is not None else "noop"))
    for it in items:
        if it.status == "ready" and it.allowed is False:
            it.status = "denied"
            it.problems.append("Your sign-in may not do this.")
    return items


def _guard(settings: Settings) -> None:
    require_writable(settings)
    if settings.policy_apply != "on":
        raise HTTPException(403, detail={"message": "Writing policies and roles from Lockstep is turned off on this "
                                                    "server (LOCKSTEP_POLICY_APPLY). Download them for an admin instead."})


def item_path(it: Item) -> str:
    """The Vault path an item writes, for the preset's write policy."""
    kind, _, rest = it.id.partition(":")
    if kind == "policy":
        return f"sys/policies/acl/{rest}"
    if kind == "role":
        mount, _, name = rest.rpartition("/")
        return f"auth/{mount}/role/{name}"
    if kind == "group":
        return f"identity/group/name/{rest}"
    if kind == "tune":
        which, _, path = rest.partition(":")
        return tune_path(which, path)
    return rest  # engine: <mount>/<kind>/<name>


def object_keys(it: Item) -> list[str]:
    """What an item's object is called in LOCKSTEP_MANAGED_BY: its key, and the path it's written to."""
    kind, _, rest = it.id.partition(":")
    key = {"policy": it.id, "group": f"identity/group/{rest}"}.get(kind)
    if kind == "tune":
        which, _, path = rest.partition(":")
        key = f"{'sys/auth' if which == 'auth' else 'sys/mounts'}/{path}"
    path = item_path(it)
    return [key, path] if key else [path]


def mark_refused(items: list[Item], conn: Connection, settings: Settings, log: bool = False,
                 via_plan: bool = False) -> None:
    """Items the preset's write policy forbids become invalid, with the reason. On a Vault that
    changes only through approved plans, direct writes become "denied" (so the preview can still be
    saved as an access plan); `via_plan` writes are fine. The same goes for objects OpenTofu manages,
    where the server or preset blocks writes to them; elsewhere they get a warning."""
    unknown = managed.unknown(settings, conn)
    plan_only = None if via_plan else writepolicy.needs_plan(settings, conn, "access")
    for it in items:
        if it.status in ("ready", "denied") and it.action not in ("same", "absent"):
            path = item_path(it)
            own = managed.owner(settings, conn, object_keys(it))
            if own:
                it.managed_by = own.name
            if why := writepolicy.refusal(settings, conn, path):
                it.status = "invalid"
                it.problems.append(why)
                if log:
                    writepolicy.log_refusal(conn, path, "write", "access.apply", why)
            elif plan_only:
                it.status = "denied"
                if plan_only not in it.problems:
                    it.problems.append(plan_only)
                if log:
                    writepolicy.log_refusal(conn, path, "write", "access.apply", plan_only)
            elif own and own.block and not via_plan:
                it.status = "denied"
                why = (f"Managed by {_owner(own)}: change it there. This Lockstep server only writes it from an "
                       "access plan.")
                it.problems.append(why)
                if log:
                    writepolicy.log_refusal(conn, path, "write", "access.apply", why)
            elif own:
                it.warnings.append(f"Managed by {_owner(own)}: its next apply "
                                   + ("puts it back." if it.action == "delete" else "reverts this."))
            elif unknown and unknown[1] and not via_plan:
                it.status = "denied"
                it.problems.append(unknown[0])
                if log:
                    writepolicy.log_refusal(conn, path, "write", "access.apply", unknown[0])
            elif unknown:
                it.warnings.append(unknown[0])


def _owner(own: managed.Owner) -> str:
    return own.name + (f" ({own.where})" if own.where else "")


@router.post("/preview", response_model=list[Item])
async def preview(body: AccessChanges, session: Sess, settings: Conf):
    conn = get_connection(session, body.conn_id)
    async with client_for(conn, settings) as v:
        try:
            items = await plan(v, body)
        except VaultError as e:
            raise vault_http_error(e) from e
    mark_refused(items, conn, settings)
    return items


@router.post("/apply", response_model=list[Item])
async def apply(body: ApplyRequest, session: Sess, settings: Conf):
    _guard(settings)
    if not body.confirm:
        raise HTTPException(400, detail={"message": "Applying requires confirm=true"})
    conn = get_connection(session, body.conn_id)
    async with client_for(conn, settings) as v:
        return await run_apply(v, conn, body, body.expected)


async def run_apply(v: VaultClient, conn: Connection, body: Changes, expected: dict[str, str | None],
                    plan_id: str | None = None) -> list[Item]:
    """Write the changes, skipping (as conflicts) items whose hash isn't the expected one."""
    try:
        items = await plan(v, body)
    except VaultError as e:
        raise vault_http_error(e) from e
    mark_refused(items, conn, get_settings(), log=True, via_plan=plan_id is not None)
    policies = {f"policy:{p.name}": p for p in body.policies}
    roles = {f"role:{r.mount.strip('/')}/{r.name}": r for r in body.roles}
    groups = {f"group:{g.name}": g for g in body.group_policies}
    tunes = {f"tune:{t.kind}:{t.path}": t for t in body.tunes}
    objects = {f"engine:{o.mount}/{o.kind}/{o.name}": o for o in body.engine_objects}
    order = sorted(items, key=lambda i: (i.action == "delete", ("policy", "role", "group", "tune", "engine").index(i.kind)))
    # policies, roles, groups, then deletes
    for it in order:
        if it.status != "ready":
            continue
        if it.id in expected and expected[it.id] != it.hash:
            it.status = "conflict"
            it.problems.append("Changed in Vault since the plan was made. Make a new plan." if plan_id
                               else "Changed in Vault since the preview. Preview again.")
            _audit(conn, it, plan_id)
            continue
        try:
            if it.action == "delete":
                if it.kind == "policy":
                    await v.request("DELETE", f"sys/policies/acl/{it.name}")
                else:
                    mount, name = it.name.rsplit("/", 1)
                    await v.request("DELETE", f"auth/{mount}/role/{name}")
            elif it.kind == "tune":
                t = tunes[it.id]
                await v.request("POST", tune_path(t.kind, t.path), json=t.config)
            elif it.kind == "engine":
                o = objects[it.id]
                await v.request("POST", engine_path(o), json=o.body)
            elif it.kind == "group":
                await v.request("POST", f"identity/group/name/{_q(it.name)}",
                                json={"policies": sorted(set(groups[it.id].policies))})
            elif it.kind == "policy":
                await v.request("PUT", f"sys/policies/acl/{it.name}", json={"policy": policies[it.id].text})
            else:
                spec = roles[it.id]
                await v.request("POST", f"auth/{spec.mount.strip('/')}/role/{spec.name}", json=_full_role(spec))
            it.status = "applied"
        except VaultError as e:
            it.status = "denied" if e.denied else "error"
            it.problems.append(e.message)
        _audit(conn, it, plan_id)
    return items


def _audit(conn: Connection, it: Item, plan_id: str | None = None) -> None:
    audit.info(json.dumps({
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": f"{it.kind}.{'delete' if it.action == 'delete' else 'write'}",
        "outcome": it.status,
        "actor": {"identity": conn.display_name, "auth": conn.auth_method, "entity_id": conn.entity_id, "accessor": conn.accessor},
        "target": {"vault": conn.name, "url": conn.url, "name": it.name, "previous_hash": it.hash},
        "message": "; ".join(it.problems),
        **({"plan_id": plan_id} if plan_id else {}),
        **({"managed_by": it.managed_by} if it.managed_by else {}),
    }, sort_keys=True))


@router.post("/opentofu")
async def as_opentofu(body: AccessChanges, session: Sess, settings: Conf):
    """The changes to objects that OpenTofu or Terraform manages here, as code to change them there."""
    conn = get_connection(session, body.conn_id)
    async with client_for(conn, settings) as v:
        try:
            items = await plan(v, body)
        except VaultError as e:
            raise vault_http_error(e) from e
    mark_refused(items, conn, settings)
    items = [i for i in items if i.managed_by]
    if not items:
        raise HTTPException(400, detail={"message": "Nothing in these changes is managed by OpenTofu or Terraform."})
    where = conn.name + (f", namespace {conn.namespace}" if conn.namespace else "")
    return {"text": tofu_change(items, body, where)}


def tofu_change(items: list[Item], body: Changes, where: str) -> str:
    """One .tf file: a resource for each policy and role, an import block for those that exist, and
    a comment for what has to be changed by hand."""
    policies = {f"policy:{p.name}": p for p in body.policies}
    roles = {f"role:{r.mount.strip('/')}/{r.name}": r for r in body.roles}
    out = [f"# Changes made in Lockstep for {' '.join(where.split())}, as OpenTofu or Terraform.\n#\n"
           "# If your code already has one of these resources, change that one and leave out the copy here\n"
           "# and its import block. An import block adopts what already exists in Vault into state.\n"]
    for it in items:
        path = item_path(it)
        if it.action == "delete":
            out.append(f"# {path} is deleted: remove its resource from your code.\n")
            continue
        if p := policies.get(it.id):
            address, block = f"vault_policy.{_tf_name(p.name)}", policy_block(p, _tf_name(p.name))
        elif r := roles.get(it.id):
            n = _tf_name(f"{r.mount.strip('/')}_{r.name}")
            address, block = f"{TF_RESOURCE[r.kind]}.{n}", terraform_block(r, n)
        else:
            out.append(f"# {path}: change its resource by hand:\n" + "".join(f"#   {x}\n" for x in it.diff.splitlines()))
            continue
        if it.action == "change":
            block += "\n" + import_block(address, p.name if p else path)
        elif unread := [x for x in it.problems if x.startswith("Can't read")]:
            block = f"# {' '.join(unread[0].split())}, so there's no import block in case it exists.\n" + block
        out.append(block)
    return "\n".join(out)


# --------------------------------------------------------------------------- saved access plans

PLAN_FORMAT = "lockstep.access-plan"
PLAN_VERSION = 2  # 2: issuer, audience, validity and the creator's entity ID


class PlanItem(BaseModel):
    id: str
    action: str
    status: str


class AccessPlan(BaseModel):
    format: Literal["lockstep.access-plan"] = PLAN_FORMAT
    version: int = PLAN_VERSION
    id: str
    created: str
    created_by: str
    created_by_entity: str = ""  # the creator's Vault entity ID and token accessor (lookup-self)
    created_by_accessor: str = ""
    issuer: Issuer | None = None
    audience: list[str] = []
    not_before: str | None = None
    expires_at: str | None = None
    vault: str  # preset name, or the address of a custom connection
    preset: bool
    namespace: str | None = None
    changes: Changes
    expected: dict[str, str | None]  # item id -> hash of what was in Vault when the plan was made
    items: list[PlanItem]  # what the preview said then (informational)
    signature: str = ""
    approvals: list[Approval] = []  # outside the plan's signature (each is signed on its own)


def _plan_key(settings: Settings) -> bytes:
    return hashlib.sha256(b"lockstep-access-plan-v1\0" + settings.session_key.encode()).digest()


_NEWER = ("created_by_entity", "created_by_accessor", "issuer", "audience", "not_before", "expires_at")


def _canonical(data: dict) -> bytes:
    # Fields added in version 2 are left out when empty, so version 1 plans still verify
    data = {k: x for k, x in data.items() if k not in ("signature", "approvals") and not (k in _NEWER and not x)}
    if isinstance(data.get("changes"), dict):
        # Added after the first plans were signed: left out when empty so those still verify
        data["changes"] = {k: x for k, x in data["changes"].items()
                           if not (k in ("group_policies", "tunes", "engine_objects") and not x)}
    return json.dumps(data, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def _sign(p: AccessPlan, settings: Settings) -> AccessPlan:
    p.signature = plansign.sign(_canonical(p.model_dump(mode="json")), settings, _plan_key(settings))
    return p


def load_access_plan(raw: dict[str, Any], settings: Settings) -> AccessPlan:
    if raw.get("format") != PLAN_FORMAT:
        raise HTTPException(400, detail={"message": "This isn't a Lockstep access plan file."})
    if raw.get("version") not in (1, PLAN_VERSION):
        raise HTTPException(400, detail={"message": f"Unsupported access plan version {raw.get('version')!r}."})
    try:
        p = AccessPlan.model_validate(raw)
    except ValidationError as e:
        raise HTTPException(400, detail={"message": f"The plan file is malformed: {e.errors()[0]['msg']}"}) from e
    # Re-serialise before checking, so the signature covers exactly what will be applied
    plansign.verify(_canonical(p.model_dump(mode="json")), str(raw.get("signature", "")), p.issuer, settings,
                    _plan_key(settings))
    plansign.check_valid(settings, p.not_before, p.expires_at, p.audience)
    return p


def _vault_of(conn: Connection, settings: Settings) -> tuple[str, bool]:
    if conn.preset_id is not None and conn.preset_id < len(settings.preset_connections):
        return settings.preset_connections[conn.preset_id].name, True
    return (conn.url or "").rstrip("/"), False


def _targets(session: SessionData, settings: Settings, p: AccessPlan, conn_ids: list[str]) -> list[Connection]:
    """The signed-in connections to the plan's Vault (and namespace)."""
    found = [c for c in (get_connection(session, cid) for cid in conn_ids)
             if _vault_of(c, settings) == (p.vault, p.preset) and (c.namespace or "").strip("/") == (p.namespace or "").strip("/")]
    if found:
        return found
    where = p.vault + (f" (namespace {p.namespace})" if p.namespace else "")
    raise HTTPException(409, detail={"message": f"This plan is for {where}: sign in to it on one side first."})


class PlanCreate(AccessChanges):
    audience: list[str] = Field(default=[], max_length=20)  # the installations that may apply it (empty: any that trusts this one)


@router.post("/plans", response_model=AccessPlan)
async def create_plan(body: PlanCreate, session: Sess, settings: Conf):
    conn = get_connection(session, body.conn_id)
    async with client_for(conn, settings) as v:
        try:
            items = await plan(v, body)
        except VaultError as e:
            raise vault_http_error(e) from e
    if not any(i.status in ("ready", "denied") for i in items):
        raise HTTPException(400, detail={"message": "Nothing in these changes would be written, so there's no plan to save."})
    vault, preset = _vault_of(conn, settings)
    p = AccessPlan(id=uuid.uuid4().hex[:12], created=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   created_by=conn.display_name or conn.auth_method, created_by_entity=conn.entity_id,
                   created_by_accessor=conn.accessor, **plansign.validity(settings), vault=vault, preset=preset,
                   namespace=conn.namespace or None, changes=Changes(**body.model_dump(exclude={"conn_id", "audience"})),
                   audience=[a.strip() for a in body.audience if a.strip()],
                   expected={i.id: i.hash for i in items}, items=[PlanItem(id=i.id, action=i.action, status=i.status) for i in items])
    audit.info(json.dumps({"ts": p.created, "event": "access.plan", "outcome": "created", "plan_id": p.id,
                           "actor": {"identity": conn.display_name, "auth": conn.auth_method, "entity_id": conn.entity_id, "accessor": conn.accessor},
                           "target": {"vault": conn.name, "url": conn.url}, "items": [i.id for i in p.items]}, sort_keys=True))
    return _sign(p, settings)


class PlanCheck(BaseModel):
    conn_ids: list[str] = Field(min_length=1, max_length=2)  # the sides signed in; the plan's Vault is picked
    # (apply: the conn_id the check returned, first)
    plan: dict[str, Any]


class PlanApply(PlanCheck):
    confirm: bool


def _approvals(p: AccessPlan, conn: Connection, settings: Settings) -> ApprovalsOut:
    where = p.vault + (f" (namespace {p.namespace})" if p.namespace else "")
    return approvals.count("access", p.id, p.signature, p.approvals, {"vault": p.created_by_entity}, {"vault": where},
                           writepolicy.approvals_for(settings, conn), settings,
                           {"vault": writepolicy.approver_policies_for(settings, conn)})


async def _check(p: AccessPlan, session: SessionData, settings: Settings, conn_ids: list[str]) -> tuple[Connection, list[Item]]:
    """The plan's items against Vault now, on the signed-in side that may make the most of them."""
    best: tuple[Connection, list[Item]] | None = None
    for conn in _targets(session, settings, p, conn_ids):
        async with client_for(conn, settings) as v:
            try:
                items = await plan(v, p.changes)
            except VaultError as e:
                raise vault_http_error(e) from e
        if best is None or sum(i.status == "denied" for i in items) < sum(i.status == "denied" for i in best[1]):
            best = (conn, items)
    conn, items = best  # type: ignore[misc]
    mark_refused(items, conn, settings, via_plan=True)
    for it in items:
        if it.status == "ready" and it.id in p.expected and p.expected[it.id] != it.hash:
            it.status = "conflict"
            it.problems.append("Changed in Vault since the plan was made. Make a new plan.")
    return conn, items


@router.post("/plans/check")
async def check_plan(body: PlanCheck, session: Sess, settings: Conf):
    p = load_access_plan(body.plan, settings)
    # Both sides may be signed in to the plan's Vault: use the one that may make the changes
    conn, items = await _check(p, session, settings, body.conn_ids)
    return {"plan": {k: x for k, x in p.model_dump(mode="json").items() if k not in ("signature", "changes", "expected")},
            "conn_id": conn.id, "items": [i.model_dump() for i in items],
            "approvals": _approvals(p, conn, settings).model_dump()}


@router.post("/plans/approve", response_model=AccessPlan)
async def approve_plan(body: PlanCheck, session: Sess, settings: Conf):
    """Check the plan against Vault now and, if it still applies, add an approval from whoever is
    signed in to its Vault (they needn't be allowed to write it). The plan itself is unchanged."""
    p = load_access_plan(body.plan, settings)
    conn, items = await _check(p, session, settings, body.conn_ids)
    bad = [i for i in items if i.status in ("conflict", "invalid", "error")]
    if bad or not any(i.status in ("ready", "denied") for i in items):
        raise HTTPException(409, detail={"message": "Only a plan that checks out can be approved: "
                                         + ("; ".join(f"{i.name}: {'; '.join(i.problems) or i.status}" for i in bad[:5])
                                            or "nothing in it would be written any more.")})
    where = p.vault + (f" (namespace {p.namespace})" if p.namespace else "")
    a = approvals.approve("access", p.id, p.signature, {"vault": conn}, {"vault": p.created_by_entity},
                          {"vault": where}, settings, {"vault": writepolicy.approver_policies_for(settings, conn)}, p.approvals)
    p.approvals = [*p.approvals, a]
    return p


@router.post("/plans/apply", response_model=list[Item])
async def apply_plan(body: PlanApply, session: Sess, settings: Conf):
    _guard(settings)
    if not body.confirm:
        raise HTTPException(400, detail={"message": "Applying requires confirm=true"})
    p = load_access_plan(body.plan, settings)
    conn = _targets(session, settings, p, body.conn_ids)[0]  # the client passes the one the check chose
    approvals.require("access", _approvals(p, conn, settings))
    async with client_for(conn, settings) as v:
        return await run_apply(v, conn, p.changes, p.expected, plan_id=p.id)

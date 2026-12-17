"""Policies and roles as HCL and a script: export one Vault, or promote the differences between two.

  POST /api/policies/export-script   {conn_id}                          a zip: policies/*.hcl and apply.sh
  POST /api/policies/promote         {left, right, profile, roles, ...} the same, for what differs

The readers live here, not in policy/promote.py (which stays pure), because they need run_compare
(api/policies) and auth_mounts/read_roles (api/roles), and api/roles already imports api/policies.
"""

from __future__ import annotations

import re
import time
from importlib.metadata import PackageNotFoundError, version
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field

from .. import codify
from ..config import Settings, get_settings
from ..policy.bundle import build_bundle
from ..policy.compare import PolicyProfile
from ..policy.promote import MountPair, Plan, plan_export, plan_promotion
from ..policy.roles import map_name, normalise
from ..session import Connection, SessionData, load_session
from ..vault import VaultClient, VaultError
from .connections import client_for, get_connection, vault_http_error
from .policies import run_compare
from .roles import TooManyRoles, auth_mounts, read_roles

router = APIRouter(prefix="/api/policies", tags=["policies"])
Sess = Annotated[SessionData, Depends(load_session)]
Conf = Annotated[Settings, Depends(get_settings)]


def one_line(s: str) -> str:
    """A name that is safe in a `#` comment: control characters (newlines too) become spaces."""
    return re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f]", " ", s)).strip()


async def read_export(v: VaultClient) -> Plan:
    return plan_export(await codify.read(v, {"policies", "roles"}))


async def _mount_roles(v: VaultClient, mount: str, kind: str) -> tuple[dict[str, dict], dict[str, str]]:
    raw, errors = await read_roles(v, mount, whole=True)
    return {n: normalise(kind, r) for n, r in raw.items()}, errors  # type: ignore[arg-type]


def hold_out(left: dict[str, dict], right: dict[str, dict], lerr: dict[str, str], rerr: dict[str, str],
             profile: PolicyProfile | None) -> None:
    """Drop roles that couldn't be read, and the partner each was paired with, from both sides."""
    for n in lerr:
        left.pop(n, None)
        right.pop(map_name(n, profile) or n, None)
    for n in rerr:
        right.pop(n, None)
        for ln in [x for x in left if (map_name(x, profile) or x) == n]:
            left.pop(ln)


async def read_promotion(lv: VaultClient, rv: VaultClient, profile: PolicyProfile | None, *, roles: bool = True,
                         mounts: dict[str, str] | None = None, deletes: bool = False) -> Plan:
    """Raises CodifyError when a side's policies can't be listed, or two source mounts go to one target:
    either would write or delete what the user didn't choose."""
    cmp = await run_compare(lv, rv, profile)
    for side, which in (("left", "source"), ("right", "target")):
        if cmp[side].error:
            raise codify.CodifyError(f"Can't list the policies on the {which} ({side}): {cmp[side].error}. "
                                     "Nothing was planned: without the list, every policy would look new or gone.")
    pairs = [p.model_dump() for p in cmp["pairs"]]
    target_policies = {p["right"] for p in pairs if p.get("right")}
    pairs_of_mounts: list[MountPair] = []
    unread: list[str] = []
    checked: set[str] = set()  # target mounts whose roles were read for the comparison
    rm: dict[str, dict] | None = None
    if roles:
        lm = {m["path"]: m for m in await auth_mounts(lv)}
        rm = {m["path"]: m for m in await auth_mounts(rv)}
        goes = {path: (mounts or {}).get(path, path) for path in lm}
        by_target: dict[str, list[str]] = {}
        for path, target in goes.items():
            if target in rm:
                by_target.setdefault(target, []).append(path)
        clash = [f"{' and '.join(f'auth/{p}' for p in sorted(ps))} both go to auth/{t}"
                 for t, ps in sorted(by_target.items()) if len(ps) > 1]
        if clash:
            raise codify.CodifyError(f"{'; '.join(clash)}: each target mount takes one source mount's roles, "
                                     "or each would delete the other's.")
        for path, m in lm.items():
            target = goes[path]
            t = rm.get(target)
            if t is None:
                pairs_of_mounts.append(MountPair(path, None, m["kind"], {}, {}))
            elif t["kind"] != m["kind"]:
                pairs_of_mounts.append(MountPair(path, target, None, {}, {},
                                                 f"auth/{target} is {t['type']}, not {m['type']}"))
            else:
                try:
                    left, lerr = await _mount_roles(lv, path, m["kind"])
                    right, rerr = await _mount_roles(rv, target, m["kind"])
                except (VaultError, TooManyRoles) as e:
                    pairs_of_mounts.append(MountPair(path, target, None, {}, {}, getattr(e, "message", str(e))))
                    continue
                hold_out(left, right, lerr, rerr, profile)
                unread += [f"Couldn't read: role auth/{mnt}/role/{n}: {msg}"
                           for mnt, errs in ((path, lerr), (target, rerr)) for n, msg in sorted(errs.items())]
                pairs_of_mounts.append(MountPair(path, target, m["kind"], left, right))
                checked.add(target)
    target_roles = None
    if deletes and any(p["status"] == "right_only" and p.get("right") not in codify.BUILT_IN_POLICIES for p in pairs):
        target_roles = await _other_target_roles(rv, rm, checked, unread)
    plan = plan_promotion(pairs, pairs_of_mounts, target_policies, profile, deletes, target_roles)
    plan.notes += unread
    plan.notes += [f"Couldn't read: {m}" for m in cmp.get("missing") or []]
    return plan


async def _other_target_roles(rv: VaultClient, rm: dict[str, dict] | None, checked: set[str],
                              unread: list[str]) -> dict[str, dict[str, dict]]:
    """Roles on the target's auth mounts that the comparison didn't read: a policy being deleted may be
    named by one of them. What can't be read is noted in `unread`."""
    if rm is None:
        try:
            rm = {m["path"]: m for m in await auth_mounts(rv)}
        except VaultError as e:
            unread.append(f"Couldn't read: the target's auth mounts, to check their roles for deleted policies: {e.message}")
            return {}
    out: dict[str, dict[str, dict]] = {}
    for path, m in sorted(rm.items()):
        if path in checked:
            continue
        try:
            roles, errors = await _mount_roles(rv, path, m["kind"])
        except (VaultError, TooManyRoles) as e:
            unread.append(f"Couldn't read: roles on auth/{path}, to check them for deleted policies: "
                          f"{getattr(e, 'message', str(e))}")
            continue
        unread += [f"Couldn't read: role auth/{path}/role/{n}: {msg}" for n, msg in sorted(errors.items())]
        out[path] = roles
    return out


def bundle_of(plan: Plan, ver: str, source: Connection, target: Connection | None = None) -> bytes:
    """The zip for a plan, naming the connections (and their namespaces) it was read from and is for."""
    return build_bundle(plan.policies, version=ver, source=one_line(source.name),
                        target=one_line(target.name) if target else "", roles=plan.roles, deletes=plan.deletes,
                        notes=plan.notes, source_namespace=one_line(source.namespace or ""),
                        target_namespace=one_line(target.namespace or "") if target else None)


def _zip(plan: Plan, source: Connection, target: Connection | None = None) -> Response:
    try:
        ver = version("lockstep")
    except PackageNotFoundError:
        ver = "dev"
    data = bundle_of(plan, ver, source, target)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    return Response(data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="lockstep-policies-{stamp}.zip"'})


class ExportScriptRequest(BaseModel):
    conn_id: str


@router.post("/export-script")
async def export_script(body: ExportScriptRequest, session: Sess, settings: Conf):
    conn = get_connection(session, body.conn_id)
    async with client_for(conn, settings) as v:
        try:
            plan = await read_export(v)
        except codify.CodifyError as e:
            raise HTTPException(400, detail={"message": str(e)}) from e
        except VaultError as e:
            raise vault_http_error(e) from e
    if plan.empty:
        raise HTTPException(409, detail={"message": "Nothing to export"})
    return _zip(plan, conn)


class PromoteRequest(BaseModel):
    left: str  # connection ids
    right: str
    profile: PolicyProfile | None = None
    roles: bool = True
    mounts: dict[str, str] = Field(default={}, max_length=100)  # source auth mount -> target auth mount
    deletes: bool = False


@router.post("/promote")
async def promote(body: PromoteRequest, session: Sess, settings: Conf):
    lconn, rconn = get_connection(session, body.left), get_connection(session, body.right)
    async with client_for(lconn, settings) as lv, client_for(rconn, settings) as rv:
        try:
            plan = await read_promotion(lv, rv, body.profile, roles=body.roles,
                                        mounts={k.strip("/"): v.strip("/") for k, v in body.mounts.items()},
                                        deletes=body.deletes)
        except codify.CodifyError as e:
            raise HTTPException(400, detail={"message": str(e)}) from e
        except VaultError as e:
            raise vault_http_error(e) from e
    if plan.empty:
        raise HTTPException(409, detail={"message": "Nothing to promote"})
    return _zip(plan, lconn, rconn)

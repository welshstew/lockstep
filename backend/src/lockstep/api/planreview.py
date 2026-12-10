"""Reviewing the access changes in an OpenTofu plan (read-only; `lockstep policy review` on the CLI).

  GET  /api/policies/review/fields   what a review reads: the resource types and fields
  POST /api/policies/review          the access changes in a plan, optionally checked against a Vault
"""

from __future__ import annotations

import asyncio
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .. import tofu
from ..config import Settings, get_settings
from ..policy.review import Review, VaultContext, review
from ..policy.review_vault import add_vault_context, meaning_only
from ..session import SessionData, load_session
from ..vault import VaultError
from .connections import client_for, get_connection, vault_http_error

router = APIRouter(prefix="/api/policies/review", tags=["policies"])

Sess = Annotated[SessionData, Depends(load_session)]
Conf = Annotated[Settings, Depends(get_settings)]


class ReviewRequest(BaseModel):
    plan: dict  # `tofu show -json` of a plan; the UI sends only what /review/fields lists
    conn_id: str | None = None  # also: what it does on this Vault's secrets, and who holds each policy
    mounts: list[str] = Field(default=[], max_length=20)  # KV v2 mounts; none: those the changed paths touch


@router.get("/fields")
def review_fields():
    """The only parts of a plan that are read. A plan holds secrets in plain text, so the browser
    keeps these and drops the rest before it uploads anything."""
    return {"provider_suffix": tofu.PROVIDER_SUFFIX, "types": {t: sorted(s.fields) for t, s in tofu.TYPES.items()}}


@router.post("", response_model=Review)
async def review_plan(body: ReviewRequest, session: Sess, settings: Conf):
    """`lockstep policy review` for the web UI. The plan is neither stored nor logged."""
    conn = get_connection(session, body.conn_id) if body.conn_id else None
    try:
        changes, meta = tofu.read_plan(body.plan)
    except tofu.TofuError as e:
        raise HTTPException(400, detail={"message": str(e)}) from e
    r = await asyncio.to_thread(review, changes, meta)
    if conn is None:
        return r
    if note := meaning_only(body.plan, conn.namespace):
        r.vault = VaultContext(addr=conn.name, namespace=conn.namespace, product="", version=None, notes=[note])
        return r
    async with client_for(conn, settings) as v:
        try:
            await add_vault_context(r, changes, v, addr=conn.name, namespace=conn.namespace, mounts=body.mounts,
                                    max_secrets=settings.max_tree_secrets)
        except VaultError as e:
            raise vault_http_error(e) from e
    return r

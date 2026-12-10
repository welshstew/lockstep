"""Vault exports in the web UI (see vaultexport.py for the format, vaultimport.py for importing).

  POST /api/vault-exports/stream   export many KV mounts (optionally across child namespaces), as NDJSON
  POST /api/vault-exports/open     check a Vault export (decrypting it with its key) and return it
  POST /api/vault-import/preview   plan importing chosen sections into a Vault, section by section
  POST /api/vault-import/apply     create missing mounts, write with check-and-set, restore labels

Exports follow the same export policy, protection rules and audit as mount exports
(api/exports.py). The server keeps nothing: the browser holds the opened Vault export.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
from contextlib import asynccontextmanager
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from .. import exports as ex
from .. import vaultexport as vx
from .. import vaultimport as vi
from .. import writepolicy
from ..config import Settings, get_settings
from ..reveal import reveal
from ..session import SessionData, load_session
from ..vault import VaultError
from .compare import FileSide, Side, side_connection
from .connections import client_for, get_connection
from .exports import (
    ExportRequest,
    ImportScopeError,
    OpenRequest,
    Prepared,
    _check,
    _scheme,
    _seal,
    _tool,
    import_changes,
    plan_import,
)
from .exports import _summary as _prepared
from .guard import require_writable
from .sync import ApplyOut, ChangePlan, _Ctx, apply_changes, shown_in

router = APIRouter(tags=["vault-exports"])
audit = logging.getLogger("lockstep.audit")

Sess = Annotated[SessionData, Depends(load_session)]
Conf = Annotated[Settings, Depends(get_settings)]


class VaultExportRequest(ExportRequest):
    side: None = None  # a Vault export reads a connection, not one mount
    conn_id: str
    include: list[str] = Field(default_factory=list, max_length=100)  # mount globs; empty: every KV mount
    exclude: list[str] = Field(default_factory=list, max_length=100)
    namespaces: bool = False


def connection_client(conn, settings: Settings):
    """client(rel) opens a client in the namespace `rel`, relative to the connection's own."""
    @asynccontextmanager
    async def client(rel: str):
        c = conn.model_copy(update={"namespace": vx.join_ns(conn.namespace, rel)})
        async with client_for(c, settings) as v:
            yield v
    return client


def _audit(conn, body: VaultExportRequest, scheme: str, recipients: list[str], built: vx.VaultBuilt | None,
           outcome: str) -> None:
    sections = built.sections if built else []
    audit.info(json.dumps({
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": "vault-export", "outcome": outcome,
        "actor": {"identity": conn.display_name, "auth": conn.auth_method, "entity_id": conn.entity_id,
                  "accessor": conn.accessor},
        "source": {"vault": conn.name, "url": conn.url, "namespace": conn.namespace,
                   "mounts": [vx._where(s.namespace, s.mount) for s in sections],
                   "include": body.include, "exclude": body.exclude, "namespaces": body.namespaces},
        "encrypted": body.encrypt, "scheme": scheme,
        "secrets": sum(s.built.secrets for s in sections), "keys": sum(s.built.keys for s in sections),
        **({"recipients": recipients, "teams": body.teams} if scheme == "age" else {}),
        "denied": built.denied.model_dump(mode="json") if built else None,
        "rules": body.rules.model_dump(mode="json"),
    }, sort_keys=True))


def _summary(built: vx.VaultBuilt, scheme: str, key: str | None) -> dict[str, Any]:
    return {
        "filename": vx.file_name(built.header.vault, built.created_at, scheme != "none"), "scheme": scheme,
        "key": key, "mounts": built.header.mounts, "namespaces": built.header.namespaces,
        "secrets": built.header.secrets, "keys": sum(s.built.keys for s in built.sections),
        "sections": [{"namespace": s.namespace, "mount": s.mount, "secrets": s.built.secrets,
                      "skipped": s.built.skipped.model_dump(mode="json")} for s in built.sections],
        "denied": built.denied.model_dump(mode="json"), "settings_unread": built.settings_unread,
    }


@router.post("/api/vault-exports/stream")
async def stream_vault_export(body: VaultExportRequest, session: Sess, settings: Conf):
    """A Vault export as NDJSON: {"progress": {"mounts": done, "current": "ns/mount"}} lines, then
    {"result": {file, filename, scheme, key, counts, sections, denied, settings_unread}} or
    {"error": …}. A plain export streams into the result line; an encrypted one holds only the
    compressed export until it's sealed."""
    conn, recipients = _check(body, session, settings, body.conn_id)
    scheme = _scheme(body, recipients)
    client = connection_client(conn, settings)
    queue: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=64)

    async def put(b: bytes) -> None:
        await queue.put(b)

    async def progress(done: int, current: str) -> None:
        await put(json.dumps({"progress": {"mounts": done, "current": current}}).encode() + b"\n")

    state: dict[str, Any] = {"outcome": "interrupted", "built": None}
    common: dict[str, Any] = {
        "include": body.include, "exclude": body.exclude, "namespaces": body.namespaces, "rules": body.rules,
        "max_secrets": settings.max_tree_secrets, "tool": _tool(), "vault": conn.name,
        "url": None if conn.preset_id is not None else conn.url, "namespace": conn.namespace,
        "identity": conn.display_name or conn.auth_method}

    async def produce() -> None:
        try:
            if scheme == "none":
                # progress lines can't go in the middle of the result line
                await put(b'{"result":{"file":')
                built = await vx.stream_vault(client, write=put, **common)
                await put(b"," + json.dumps(_summary(built, scheme, None))[1:].encode() + b"}\n")
            else:
                packer = ex.Packer()
                built = await vx.stream_vault(client, write=packer.write, progress=progress, **common)
                try:
                    file, key = await asyncio.to_thread(_seal, packer.done_header(built.created_at, built.header),
                                                        scheme, body, recipients, vx.EncryptedVaultExport)
                except ex.ExportError as e:
                    await put(json.dumps({"error": {"status": 400, "message": str(e)}}).encode() + b"\n")
                    state["outcome"] = "failed"
                    return
                await put(json.dumps({"result": {"file": file, **_summary(built, scheme, key)}}).encode() + b"\n")
            state.update(outcome="created", built=built)
        except VaultError as e:
            state["outcome"] = "failed"
            await put(json.dumps({"error": {"status": 502, "message": f"The export failed: {e}"}}).encode() + b"\n")
        finally:
            await queue.put(None)

    async def body_iter():
        task = asyncio.create_task(produce())
        try:
            while (chunk := await queue.get()) is not None:
                yield chunk
            await task
        finally:
            if not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
            _audit(conn, body, scheme, recipients, state["built"], state["outcome"])

    return StreamingResponse(body_iter(), media_type="application/x-ndjson",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# --------------------------------------------------------------------------- open


@router.post("/api/vault-exports/open")
async def open_vault_export(body: OpenRequest) -> dict[str, Any]:
    if not vx.is_vault_export(body.file):
        raise HTTPException(400, detail={"message": "This isn't a Vault export: a mount export opens with "
                                                    "“Open an export file” as before.", "needs_key": False})
    encrypted = body.file.get("format") == vx.ENCRYPTED_FORMAT
    try:
        doc = await asyncio.to_thread(vx.load_any, body.file, body.key if encrypted else None)
    except ex.ExportError as e:
        raise HTTPException(400, detail={"message": str(e), "needs_key": encrypted,
                                         "scheme": body.file.get("scheme", "key")}) from e
    return {"export": doc.dump(), "encrypted": encrypted}


# --------------------------------------------------------------------------- import


class VaultImportRequest(BaseModel):
    export: vx.VaultExportDoc
    name: str = Field(default="export", max_length=300)
    conn_id: str
    picks: list[vi.Pick] = Field(max_length=1000)
    rules: ex.ImportRules = Field(default_factory=ex.ImportRules)
    create_mounts: bool = False
    delete_missing: bool = False


class VaultImportPreviewRequest(VaultImportRequest):
    reveal: bool = False


class VaultImportApplyRequest(VaultImportRequest):
    expected: list[dict[str, int | None]]  # per pick: path -> the target version the preview saw
    confirm: bool


class SectionPreview(BaseModel):
    namespace: str
    mount: str
    target_namespace: str
    target_mount: str
    state: Literal["existing", "new", "skipped"]
    reason: str = ""
    prepared: Prepared | None = None
    plans: list[ChangePlan] = []
    warnings: list[str] = []
    labels: list[str] = []  # unchanged secrets whose custom metadata will be restored


class VaultImportPreviewOut(BaseModel):
    sections: list[SectionPreview]


class NotWritten(BaseModel):
    path: str
    status: str
    message: str


class SectionResult(BaseModel):
    namespace: str
    mount: str
    target_namespace: str
    target_mount: str
    created: bool = False
    error: str | None = None
    result: ApplyOut | None = None
    labels_restored: int = 0
    labels_failed: list[str] = []
    not_written: list[NotWritten] = []  # secrets of a new mount that couldn't be written (policy, permission)


class VaultImportApplyOut(BaseModel):
    sections: list[SectionResult]


def _picked(body: VaultImportRequest) -> list[tuple[vx.MountSection, str, str]]:
    try:
        return vi.chosen(body.export, body.picks)
    except vi.ImportMapError as e:
        raise HTTPException(400, detail={"message": str(e)}) from e


def _sctx(prep: ex.Prepared, name: str, conn, mount: str, settings: Settings) -> _Ctx:
    fside = FileSide(export=prep.doc, name=name)
    return _Ctx.direct(side_connection(fside, None), conn, fside, Side(conn_id=conn.id, mount=mount, prefix=""),
                       settings)


def _create_refusal(settings: Settings, conn, mount: str) -> str | None:
    """Why this server won't create a mount on this Vault: a read-only preset, paths it may not
    write, or a Vault whose access changes only through approved plans."""
    return writepolicy.refusal(settings, conn, mount, "write") or writepolicy.needs_plan(settings, conn, "access")


def _actor(conn) -> dict[str, Any]:
    return {"identity": conn.display_name, "auth": conn.auth_method, "entity_id": conn.entity_id,
            "accessor": conn.accessor}


async def _target(body: VaultImportRequest, client, conn_in, ns: str, mount: str,
                  settings: Settings) -> vi.Target:
    t = await vi.resolve(client, ns, mount, body.create_mounts)
    if t.state == "new" and (why := _create_refusal(settings, conn_in(ns), mount)):
        t.state, t.reason = "skipped", f"{mount} doesn't exist, and this Lockstep server won't create it: {why}"
    if t.state == "skipped" and t.reason.endswith("(add --create-mounts to create it)"):
        t.reason = f"{mount} doesn't exist (choose “Create missing mounts” to create it)"
    return t


def _session_clients(body: VaultImportRequest, session: SessionData, settings: Settings):
    conn = get_connection(session, body.conn_id)

    def conn_in(ns: str):
        return conn.model_copy(update={"namespace": vx.join_ns(conn.namespace, ns)})

    return conn, conn_in, connection_client(conn, settings)


@router.post("/api/vault-import/preview", response_model=VaultImportPreviewOut)
async def vault_import_preview(body: VaultImportPreviewRequest, session: Sess, settings: Conf):
    picked = _picked(body)
    _, conn_in, client = _session_clients(body, session, settings)
    out = []
    for section, ns, mount in picked:
        sp = SectionPreview(namespace=section.namespace, mount=section.mount, target_namespace=ns,
                            target_mount=mount, state="skipped")
        try:
            t = await _target(body, client, conn_in, ns, mount, settings)
            sp.state, sp.reason = t.state, t.reason
            if t.state != "skipped":
                prep = await asyncio.to_thread(ex.prepare, section.export, body.rules)
                sp.prepared = _prepared(prep)
                if t.state == "existing":
                    async with _sctx(prep, body.name, conn_in(ns), mount, settings) as ctx:
                        sp.plans, sp.warnings = await plan_import(ctx, prep, body.delete_missing, body.reveal,
                                                                  settings.max_tree_secrets)
                        sp.labels = await vi.labels_to_restore(ctx.rv, mount, prep, sp.plans)
                        if body.reveal:
                            reveal(settings, "import.preview", shown_in(ctx, sp.plans, ("target",)))
        except ImportScopeError as e:
            sp.state, sp.reason, sp.plans = "skipped", str(e), []
        except VaultError as e:
            sp.state, sp.reason, sp.plans = "skipped", f"can't plan the import: {e}", []
        out.append(sp)
    return VaultImportPreviewOut(sections=out)


@router.post("/api/vault-import/apply", response_model=VaultImportApplyOut)
async def vault_import_apply(body: VaultImportApplyRequest, session: Sess, settings: Conf):
    require_writable(settings)
    if not body.confirm:
        raise HTTPException(400, detail={"message": "Importing requires confirm=true"})
    picked = _picked(body)
    if len(body.expected) != len(picked):
        raise HTTPException(400, detail={"message": "The preview and the import don't match: preview again."})
    conn, conn_in, client = _session_clients(body, session, settings)
    out = []
    for (section, ns, mount), expected in zip(picked, body.expected, strict=True):
        res = SectionResult(namespace=section.namespace, mount=section.mount, target_namespace=ns,
                            target_mount=mount)
        out.append(res)
        try:
            t = await _target(body, client, conn_in, ns, mount, settings)
            if t.state == "skipped":
                res.error = t.reason
                if body.create_mounts and "won't create it" in t.reason \
                        and (why := _create_refusal(settings, conn_in(ns), mount)):
                    writepolicy.log_refusal(conn_in(ns), mount, "write", "mount.create", why)
                continue
            prep = await asyncio.to_thread(ex.prepare, section.export, body.rules)
            if t.state == "new":
                async with client(ns) as v:
                    try:
                        await vi.create_mount(v, mount, section, conn_in(ns).namespace, actor=_actor(conn))
                    except vi.MountSettingsError as e:
                        res.created, res.error = True, f"Created {mount}, but its settings weren't set: {e}"
                        continue
                res.created = True
            async with _sctx(prep, body.name, conn_in(ns), mount, settings) as ctx:
                if t.state == "new":  # nothing could be previewed: plan now, against the empty mount
                    plans, _ = await plan_import(ctx, prep, body.delete_missing, False, settings.max_tree_secrets)
                    expected = {p.path: None for p in plans if p.status == "ready"}
                    res.not_written = [NotWritten(path=p.path, status=p.status,
                                                  message="; ".join(p.problems) or p.status)
                                       for p in plans if p.status not in ("ready", "noop")]
                    labels: list[str] = []
                else:
                    plans, _ = await plan_import(ctx, prep, False, False, settings.max_tree_secrets)
                    labels = await vi.labels_to_restore(ctx.rv, mount, prep, plans)
                written: list[str] = []
                if expected:
                    try:
                        changes = import_changes(prep, expected, body.delete_missing)
                    except ValueError as e:
                        res.error = str(e)
                        continue
                    res.result = await apply_changes(ctx, changes)
                    written = [r.path for r in res.result.results if r.status == "applied" and r.action != "delete"]
                with_labels = {s.path for s in prep.doc.secrets if s.custom_metadata}
                todo = [p for p in labels + written if p in with_labels]
                failed = await vi.write_labels(ctx.rv, mount, prep, todo, who={
                    "actor": _actor(conn), "vault": conn.name, "url": conn.url, "namespace": conn_in(ns).namespace})
                res.labels_failed = [p for p, _ in failed]
                res.labels_restored = len(todo) - len(failed)
        except ImportScopeError as e:
            res.error = str(e)
        except VaultError as e:
            res.error = f"The import failed: {e}"
    return VaultImportApplyOut(sections=out)

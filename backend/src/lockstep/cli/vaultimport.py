"""`lockstep import` of a Vault export: every mount section into the mount of the same name (or
the one --map-mount names), in the namespace of the same name relative to the login namespace,
previewed mount by mount and confirmed once.

Import never creates namespaces, never changes an existing mount's settings, never disables a
mount and never writes a KV v1 mount (docs/adr/0001). With --create-mounts it creates a missing
mount as KV v2, with the section's description and KV settings.
"""

from __future__ import annotations

import logging
import sys
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

from .. import exports as ex
from .. import vaultexport as vx
from .. import vaultimport as core
from ..api.compare import FileSide, Side, side_connection
from ..api.connections import client_for
from ..api.exports import ImportScopeError, import_changes, plan_import
from ..api.sync import _Ctx, apply_changes
from ..vault import VaultClient, VaultError
from ..vaultimport import MountSettingsError, Target, create_mount, resolve
from ..writepolicy import bad_segments
from .connect import CliError, connect, default_name, revoke

audit = logging.getLogger("lockstep.audit")


@dataclass
class _Section:
    section: vx.MountSection
    target: Target
    prep: ex.Prepared
    plans: list = field(default_factory=list)  # ChangePlans (existing mounts)
    warnings: list[str] = field(default_factory=list)  # target folders that couldn't be listed
    labels: list[str] = field(default_factory=list)  # unchanged secrets whose custom metadata differs


_where = core.where


def _pairs(items: list[str], flag: str) -> list[tuple[str, str]]:
    out = []
    for item in items:
        old, sep, new = item.partition("=")
        if not sep or not new.strip("/"):
            raise CliError(f"{flag} takes OLD=NEW, not {item!r}.")
        if bad_segments(new):
            raise CliError(f"{flag} {item}: {new} has an empty, . or .. segment.")
        out.append((old.strip("/"), new.strip("/")))
    return out


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}{'s' if n != 1 else ''}"


async def run_vault_import(args, doc: vx.VaultExportDoc, settings, t, load_rules, print_plans) -> int:
    """Preview every section, confirm once, then create mounts and write, section by section."""
    rules = load_rules(args)
    try:
        pairs = core.targets(doc, args.only_mount, _pairs(args.map_mount, "--map-mount"), _ns_pairs(args.map_namespace))
    except core.ImportMapError as e:
        raise CliError(str(e)) from e
    if not (args.yes or args.dry_run) and not sys.stdin.isatty():
        raise CliError("Not running in a terminal, so I can't ask before writing: add --yes or --dry-run.")
    conn = await connect(t, settings, default_name(t.addr))

    def conn_in(ns: str):
        return conn.model_copy(update={"namespace": vx.join_ns(conn.namespace, ns)})

    @asynccontextmanager
    async def client(ns: str):
        async with client_for(conn_in(ns), settings) as v:
            yield v

    fside_name = str(args.file)
    try:
        work: list[_Section] = []
        for section, ns, mount in pairs:
            target = await resolve(client, ns, mount, args.create_mounts)
            w = _Section(section, target, ex.prepare(section.export, rules))
            if target.state == "existing":
                try:
                    async with _ctx(w, conn_in(ns), fside_name, settings) as ctx:
                        w.plans, w.warnings = await plan_import(ctx, w.prep, args.delete_missing, args.show_values,
                                                              settings.max_tree_secrets)
                        w.labels = await _labels_to_restore(ctx.rv, w)
                except ImportScopeError as e:
                    target.state, target.reason = "skipped", str(e)
                except VaultError as e:
                    target.state, target.reason = "skipped", f"can't plan the import: {e}"
            work.append(w)
        _print(doc, work, t, args, print_plans)
        ready = sum(p.status == "ready" and p.action == "write" for w in work for p in w.plans) + sum(
            len(w.prep.doc.secrets) for w in work if w.target.state == "new")
        dels = sum(p.status == "ready" and p.action == "delete" for w in work for p in w.plans)
        labels = sum(len(w.labels) for w in work)
        new = sum(w.target.state == "new" for w in work)
        clean = all(w.target.state != "skipped" and not w.prep.problems
                    and all(p.status in ("ready", "noop") for p in w.plans) for w in work)
        if args.dry_run:
            print("Dry run: nothing written.")
            return 0 if clean else 1
        if not (ready or dels or labels or new):
            return 0 if clean else 1
        if not args.yes:
            what = ", ".join(x for x in (_count(ready, "secret") if ready or not (dels or labels) else "",
                                         f"delete {dels}" if dels else "",
                                         f"restore {_count(labels, 'label')}" if labels else "",
                                         f"create {_count(new, 'mount')}" if new else "") if x)
            what = " and ".join(what.rsplit(", ", 1))
            if input(f"Write {what} in {t.addr}? [y/N] ").strip().lower() not in ("y", "yes"):
                print("Nothing written.")
                return 1
        ok = clean
        for w in work:
            if w.target.state == "skipped":
                continue
            ok &= await _apply(w, client, conn_in(w.target.namespace), fside_name, settings, args)
    finally:
        await revoke(conn, settings)
    return 0 if ok else 1


def _ns_pairs(items: list[str]) -> list[tuple[str, str]]:
    out = []
    for item in items:
        old, sep, new = item.partition("=")
        if not sep:
            raise CliError(f"--map-namespace takes OLD=NEW, not {item!r}.")
        if bad_segments(new):
            raise CliError(f"--map-namespace {item}: {new} has an empty, . or .. segment.")
        out.append((old.strip("/"), new.strip("/")))
    return out


def _ctx(w: _Section, conn, name: str, settings) -> _Ctx:
    fside = FileSide(export=w.prep.doc, name=name)
    return _Ctx.direct(side_connection(fside, None), conn, fside,
                       Side(conn_id=conn.id, mount=w.target.mount, prefix=""), settings)


async def _labels_to_restore(v: VaultClient, w: _Section) -> list[str]:
    return await core.labels_to_restore(v, w.target.mount, w.prep, w.plans)


def _who(conn) -> dict:
    """Who is writing, and where, for the audit log."""
    return {"vault": conn.name, "url": conn.url, "namespace": conn.namespace,
            "actor": {"identity": conn.display_name, "auth": conn.auth_method}}


async def _write_labels(v: VaultClient, w: _Section, paths: list[str], where: str, conn) -> int:
    """Write the file's custom metadata on these paths; the number that failed."""
    failed = await core.write_labels(v, w.target.mount, w.prep, paths, who=_who(conn))
    for path, err in failed:
        print(f"  failed    {where}/{path}: its custom metadata wasn't written: {err}")
    return len(failed)


async def _apply(w: _Section, client, conn, name: str, settings, args) -> bool:
    """Create the mount (new), plan again from fresh reads, write, then the labels."""
    where = _where(w.target.namespace, w.target.mount)
    if w.target.state == "new":
        try:
            async with client(w.target.namespace) as v:
                await create_mount(v, w.target.mount, w.section, _who(conn))
        except MountSettingsError as e:
            print(f"  failed    {where}: created, but its settings weren't set: {e}")
            return False
        except VaultError as e:
            print(f"  failed    {where}: couldn't create the mount: {e}")
            return False
        print(f"Created {where} (KV v2).")
    async with _ctx(w, conn, name, settings) as ctx:
        if w.target.state == "new":
            try:
                w.plans, _ = await plan_import(ctx, w.prep, args.delete_missing, False, settings.max_tree_secrets)
            except (ImportScopeError, VaultError) as e:
                print(f"  failed    {where}: {e}")
                return False
        label_failed = await _write_labels(ctx.rv, w, w.labels, where, conn)
        if w.labels:
            print(f"{where}: restored {_count(len(w.labels) - label_failed, 'label')}.")
        ready = [p for p in w.plans if p.status == "ready"]
        if not ready:
            return not label_failed and all(p.status in ("ready", "noop") for p in w.plans)
        expected = {p.path: p.target.version if p.target.state != "absent" else None for p in ready}
        changes = import_changes(w.prep, expected, args.delete_missing)
        out = await apply_changes(ctx, changes)
        labels = {s.path for s in w.prep.doc.secrets if s.custom_metadata}
        for r in out.results:
            if r.status != "applied":
                print(f"  {r.status:<9} {where}/{r.path}: {r.message}")
        written = [r.path for r in out.results if r.status == "applied" and r.action != "delete" and r.path in labels]
        failed = label_failed + await _write_labels(ctx.rv, w, written, where, conn)
    s = out.summary
    n_del = sum(r.status == "applied" and r.action == "delete" for r in out.results)
    print(f"{where}: wrote {_count(s['applied'] - n_del, 'secret')}" + (f", deleted {n_del}" if n_del else "")
          + (f"; {s['conflict']} changed meanwhile (not written)" if s["conflict"] else "")
          + (f"; {s['denied'] + s['error']} failed" if s["denied"] + s["error"] else "") + ".")
    return s["applied"] == len(changes) and not failed and all(p.status in ("ready", "noop") for p in w.plans)


def _print(doc: vx.VaultExportDoc, work: list[_Section], t, args, print_plans) -> None:
    h = vx.header_of(doc)
    print(f"From: {args.file} ({doc.vault}, {_count(h.mounts, 'mount')}, {_count(h.secrets, 'secret')}, "
          f"exported {doc.created_at})")
    print(f"To:   {t.addr}" + (f" (namespace {t.namespace})" if t.namespace else ""))
    totals = {"ready": 0, "noop": 0, "delete": 0, "blocked": 0}
    for w in work:
        src = _where(w.section.namespace, w.section.mount)
        dst = _where(w.target.namespace, w.target.mount)
        name = src if src == dst else f"{src} → {dst}"
        state = {"existing": "existing mount", "new": "new mount (KV v2)"}.get(w.target.state,
                                                                             f"skipped, {w.target.reason}")
        print(f"\n{name}: {state}")
        if w.target.state == "skipped":
            continue
        for path, msg in sorted(w.prep.problems.items()):
            print(f"  skipped   {path}: {msg}")
        for msg in w.warnings:
            print(f"  warning   {msg}")
        for path in w.labels:
            print(f"  labels    {path}  (custom metadata differs)")
        if w.target.state == "new":
            width = max((len(s.path) for s in w.prep.doc.secrets), default=0)
            for s in w.prep.doc.secrets:
                print(f"  {'new':<9} {s.path:<{width}}  {', '.join(f'{k} (add)' for k in s.data or {})}")
            totals["ready"] += len(w.prep.doc.secrets)
            continue
        print_plans(w.plans, args)
        totals["ready"] += sum(p.status == "ready" for p in w.plans if p.action == "write")
        totals["noop"] += sum(p.status == "noop" for p in w.plans if p.action == "write")
        totals["delete"] += sum(p.status == "ready" for p in w.plans if p.action == "delete")
        totals["blocked"] += sum(p.status not in ("ready", "noop") for p in w.plans)
    new = sum(w.target.state == "new" for w in work)
    skipped = sum(w.target.state == "skipped" for w in work)
    labels = sum(len(w.labels) for w in work)
    print(f"\n{totals['ready']} to write, {totals['noop']} already the same"
          + (f", {totals['delete']} to delete" if args.delete_missing else "")
          + (f", {_count(labels, 'label')} to restore" if labels else "")
          + (f", {totals['blocked']} can't be done" if totals["blocked"] else "")
          + (f", {_count(new, 'mount')} to create" if new else "")
          + (f", {_count(skipped, 'section')} skipped" if skipped else "") + ".")

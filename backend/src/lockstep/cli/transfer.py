"""`lockstep export` and `lockstep import`: secret-engine exports from the command line.

Both act on one Vault, logged in like the other commands (--vault-addr, VAULT_ADDR,
VAULT_TOKEN, ~/.vault-token, --vault-auth userpass/ldap/jwt…). The format, encryption and
import rules are the same as the web UI's (see lockstep/exports.py).
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from .. import exports as ex
from .. import kvdump
from ..api.compare import FileSide, Side, side_connection
from ..api.connections import client_for
from ..api.exports import ImportScopeError, import_changes, plan_import
from ..api.sync import _Ctx, apply_changes
from ..rules import IgnoreKey
from ..vault import VaultError
from .connect import CliError, add_side_args, add_tls_args, cli_settings, connect, default_name, revoke

KEY_ENV = "LOCKSTEP_EXPORT_KEY"
PASSPHRASE_ENV = "LOCKSTEP_EXPORT_PASSPHRASE"


def add_parsers(sub) -> None:
    e = sub.add_parser("export", help="export a KV mount (a mount export), or many (a Vault export), with values",
                       description="Export every secret under a mount (and prefix), with values and versions, to "
                                   "a JSON file: a mount export. With --all-mounts, a --mount wildcard, "
                                   "--exclude-mount or --namespaces, it's a Vault export: every chosen KV mount in "
                                   "one file, with each secret's custom metadata and each mount's KV settings. "
                                   "It's encrypted with a one-time key, printed once (or written to --key-file), "
                                   "unless you choose a passphrase (--passphrase), age public keys (--recipient, "
                                   "--recipients-file) or --no-encrypt.")
    e.add_argument("--mount", metavar="MOUNT|GLOB", action="append", default=[],
                   help="the KV mount; a wildcard, or repeating it, makes a Vault export")
    e.add_argument("--all-mounts", action="store_true", help="a Vault export of every KV mount the token can list")
    e.add_argument("--exclude-mount", metavar="GLOB", action="append", default=[],
                   help="leave these mounts out of a Vault export (repeatable)")
    e.add_argument("--namespaces", action="store_true",
                   help="a Vault export that also walks every child namespace (Vault Enterprise, OpenBao)")
    e.add_argument("--max-secrets", metavar="N", type=int,
                   help="stop each mount at N secrets (default LOCKSTEP_MAX_TREE_SECRETS, 5000)")
    e.add_argument("--prefix", default="", help="only export under this path (a mount export only)")
    _rule_args(e)
    e.add_argument("--profile", metavar="FILE|NAME", help="take ignore rules from a comparison profile")
    e.add_argument("--profile-name", metavar="NAME", help="which profile, when the --profile file holds several")
    e.add_argument("--no-encrypt", action="store_true", help="write values in plain text (anyone with the file can read them)")
    e.add_argument("--key-file", metavar="FILE", help="write the key to this file (mode 600) instead of printing it")
    e.add_argument("--passphrase", action="store_true",
                   help=f"encrypt with a passphrase instead (from ${PASSPHRASE_ENV}, or asked twice)")
    e.add_argument("-r", "--recipient", metavar="AGE_KEY", action="append", default=[],
                   help="encrypt to this age public key (age1…) instead; repeatable. Open with lockstep or age -d")
    e.add_argument("-R", "--recipients-file", metavar="FILE", action="append", default=[],
                   help="encrypt to the age public keys in this file, one per line (repeatable)")
    e.add_argument("-o", "--output", metavar="FILE", required=True, help="the export file ('-' for stdout)")
    add_side_args(e, "vault", locations=False)
    add_tls_args(e)

    i = sub.add_parser("import", help="import an export file into a KV v2 mount",
                       description="Import an export into a mount, after optional rules: leave out paths and "
                                   "keys, then transforms. Values are merged into each target secret with "
                                   "check-and-set; keys only on the target are kept and nothing is deleted, unless "
                                   "--delete-missing makes the target match the file. "
                                   f"An encrypted file's key comes from --key-file, ${KEY_ENV}, or a prompt.")
    i.add_argument("file", help="the export file; or `vault kv get -format=json` output: one file, a JSON object of "
                                "path: output, or a folder of such files (paths from the file names)")
    i.add_argument("--mount", help="KV v2 mount to import a mount export into (a Vault export names its own)")
    i.add_argument("--prefix", default="", help="import under this path (a mount export only)")
    i.add_argument("--only-mount", metavar="GLOB", action="append", default=[],
                   help="Vault export: import only these mounts (repeatable)")
    i.add_argument("--map-mount", metavar="OLD=NEW", action="append", default=[],
                   help="Vault export: import mount OLD into mount NEW (repeatable)")
    i.add_argument("--map-namespace", metavar="OLD=NEW", action="append", default=[],
                   help="Vault export: import namespace OLD's mounts into namespace NEW (relative; repeatable)")
    i.add_argument("--create-mounts", action="store_true",
                   help="Vault export: create missing mounts, as KV v2 with the exported description and settings")
    i.add_argument("--max-secrets", metavar="N", type=int,
                   help="the most secrets per target mount to list for --delete-missing (default 5000)")
    i.add_argument("--key-file", metavar="FILE",
                   help="the export key, the passphrase, or an age identity file, whichever the file needs "
                        f"(default: ${KEY_ENV}, ${PASSPHRASE_ENV} for a passphrase, or ask)")
    i.add_argument("--rules", metavar="FILE", help="import rules: YAML/JSON with ignore_paths, ignore_keys, transforms "
                                                   "(the web UI's Save rules writes one)")
    _rule_args(i)
    i.add_argument("--replace", metavar="FIND=WITH", action="append", default=[],
                   help="replace text in string values (after --rules' transforms; repeatable). "
                        "Text starting with '-' needs the = form: --replace=-dev-=-test-")
    i.add_argument("--replace-path", metavar="FIND=WITH", action="append", default=[],
                   help="replace text in secret paths (repeatable)")
    i.add_argument("--delete-missing", action="store_true",
                   help="make the target match the file: remove keys the file doesn't have from each imported "
                        "secret, and soft-delete secrets under --prefix that aren't in the file (entries with "
                        "\"keep\": true are left alone). Deleted versions can be restored with vault kv undelete")
    i.add_argument("-y", "--yes", action="store_true", help="don't ask before writing")
    i.add_argument("-n", "--dry-run", action="store_true", help="show what would be written; write nothing")
    i.add_argument("--show-values", action="store_true", help="show old and new values (prints secrets!)")
    i.add_argument("--audit-log", metavar="FILE", help="append a JSON audit line per write to this file")
    add_side_args(i, "vault", locations=False)
    add_tls_args(i)


def _rule_args(p) -> None:
    p.add_argument("--ignore-path", metavar="GLOB", action="append", default=[], help="leave out matching secrets (repeatable)")
    p.add_argument("--ignore-key", metavar="KEY[@PATH]", action="append", default=[],
                   help="leave out keys matching KEY, under secrets matching PATH (default: everywhere; repeatable)")


def _ignore_keys(items: list[str]) -> list[IgnoreKey]:
    out = []
    for item in items:
        key, _, path = item.partition("@")
        if not key:
            raise CliError(f"--ignore-key {item!r}: give a key pattern, e.g. password or *_token@services/**")
        out.append(IgnoreKey(key=key, path=path or "**"))
    return out


def _pairs(items: list[str], flag: str) -> list[tuple[str, str]]:
    out = []
    for item in items:
        find, sep, with_ = item.partition("=")
        if not sep or not find:
            raise CliError(f"{flag} {item!r}: use FIND=WITH")
        out.append((find, with_))
    return out


def _vault(args):
    from .connect import resolve_targets
    return resolve_targets(args, sides=("vault",))["vault"]


# --------------------------------------------------------------------------- export


def is_vault_export(args) -> bool:
    """A Vault export unless the command names exactly one mount, literally, and nothing else
    that only a Vault export has."""
    return not (len(args.mount) == 1 and not any(c in args.mount[0] for c in "*?[")
                and not (args.all_mounts or args.exclude_mount or args.namespaces))


async def run_export(args, load_profile) -> int:
    if bool(args.mount) == bool(args.all_mounts):
        raise CliError("Give --mount or --all-mounts (one of them).")
    vault_export = is_vault_export(args)
    if vault_export and args.prefix.strip("/"):
        raise CliError("--prefix applies to one mount: it can't be used with a Vault export.")
    settings = cli_settings(args)
    if args.max_secrets is not None:
        if args.max_secrets < 1:
            raise CliError("--max-secrets must be at least 1.")
        settings = settings.model_copy(update={"max_tree_secrets": args.max_secrets})
    rules = ex.ExportRules(ignore_paths=list(args.ignore_path), ignore_keys=_ignore_keys(args.ignore_key))
    if args.profile:
        _, prof_rules = load_profile(args.profile, settings, args.profile_name)
        if prof_rules:
            rules.ignore_paths += prof_rules.ignore_paths
            rules.ignore_keys += prof_rules.ignore_keys
    recipients, passphrase = _export_protection(args)
    if vault_export:
        return await _export_vault(args, settings, rules, recipients, passphrase)
    args.mount = args.mount[0]
    t = _vault(args)
    to_stdout = args.output == "-"
    out = _Output(args.output) if args.no_encrypt else None  # a plain export goes straight to the file
    packer = None if args.no_encrypt else ex.Packer()
    conn = await connect(t, settings, default_name(t.addr))
    try:
        source = ex.ExportSource(vault=conn.name, url=t.addr, namespace=t.namespace, mount=args.mount.strip("/"),
                                 identity=conn.display_name)
        async with client_for(conn, settings) as v:
            try:
                built = await ex.stream(v, mount=args.mount.strip("/"), prefix=args.prefix, rules=rules, source=source,
                                        write=out.write if out else packer.write,
                                        max_secrets=settings.max_tree_secrets, tool=f"lockstep {_ver()}")
            except VaultError as e:
                raise CliError(f"Export failed: {e}") from e
    except BaseException:
        if out:
            out.abandon()
        raise
    finally:
        await revoke(conn, settings)

    key = None
    if out:
        await out.write(b"\n")
        out.close()
    else:
        packed = packer.done(built)
        try:
            if recipients:
                data = ex.seal_age(packed, recipients).dump()
            elif passphrase is not None:
                data = ex.seal_passphrase(packed, passphrase).dump()
            else:
                env, key = ex.seal_key(packed)
                data = env.dump()
        except ex.ExportError as e:
            raise CliError(str(e)) from e
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        if to_stdout:
            sys.stdout.write(text)
        else:
            _write_private(Path(args.output), text)
    log = sys.stderr if to_stdout else sys.stdout
    n_keys = built.keys
    where = f"{args.mount.strip('/')}" + (f"/{built.source.prefix}" if built.source.prefix else "")
    print(f"Exported {built.secrets} secret{'s' if built.secrets != 1 else ''} ({n_keys} keys) from "
          f"{t.addr} {where}{'' if to_stdout else f' to {args.output}'}"
          f"{_protection(args, recipients, passphrase is not None)}.", file=log)
    sk = built.skipped
    if sk.ignored_paths or sk.ignored_keys:
        print(f"Left out by the rules: {sk.ignored_paths} secret(s), {sk.ignored_keys} key(s).", file=log)
    for label, items in (("unreadable", sk.unreadable), ("deleted (latest version)", sk.deleted),
                         ("folders you can't list", sk.denied_folders)):
        if items:
            print(f"Not exported, {label}: {', '.join(items)}", file=log)
    if sk.truncated:
        print("Warning: the listing hit the limit (LOCKSTEP_MAX_TREE_SECRETS); some secrets weren't exported.", file=log)
    if key:
        if args.key_file:
            _write_private(Path(args.key_file), key + "\n")
            print(f"Key written to {args.key_file}. Keep it apart from the export.", file=log)
        else:
            print(f"Key (shown once, keep it apart from the file): {key}", file=sys.stderr)
    return 0


def _seal(packed: ex.Packed, recipients: list[str], passphrase: str | None,
          envelope: type[ex.EncryptedExport] | None = None) -> tuple[dict, str | None]:
    """The encrypted file's JSON, and the one-time key when there is one."""
    try:
        if recipients:
            return ex.seal_age(packed, recipients, envelope).dump(), None
        if passphrase is not None:
            return ex.seal_passphrase(packed, passphrase, envelope).dump(), None
        env, key = ex.seal_key(packed, envelope)
        return env.dump(), key
    except ex.ExportError as e:
        raise CliError(str(e)) from e


def _save(args, data: dict, key: str | None, log) -> None:
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if args.output == "-":
        sys.stdout.write(text)
    else:
        _write_private(Path(args.output), text)
    _show_key(args, key, log)


def _show_key(args, key: str | None, log) -> None:
    if not key:
        return
    if args.key_file:
        _write_private(Path(args.key_file), key + "\n")
        print(f"Key written to {args.key_file}. Keep it apart from the export.", file=log)
    else:
        print(f"Key (shown once, keep it apart from the file): {key}", file=sys.stderr)


async def _export_vault(args, settings, rules: ex.ExportRules, recipients: list[str], passphrase: str | None) -> int:
    """A Vault export: every chosen KV mount, optionally across child namespaces, in one file."""
    from contextlib import asynccontextmanager

    from .. import vaultexport as vx
    t = _vault(args)
    to_stdout = args.output == "-"
    log = sys.stderr if to_stdout else sys.stdout
    out = _Output(args.output) if args.no_encrypt else None
    packer = None if args.no_encrypt else ex.Packer()
    conn = await connect(t, settings, default_name(t.addr))

    @asynccontextmanager
    async def client(rel: str):
        c = conn.model_copy(update={"namespace": vx.join_ns(conn.namespace, rel)})
        async with client_for(c, settings) as v:
            yield v

    try:
        try:
            built = await vx.stream_vault(client, include=[] if args.all_mounts else args.mount,
                                          exclude=args.exclude_mount, namespaces=args.namespaces, rules=rules,
                                          write=out.write if out else packer.write,
                                          max_secrets=settings.max_tree_secrets, tool=f"lockstep {_ver()}",
                                          vault=conn.name, url=t.addr, namespace=t.namespace,
                                          identity=conn.display_name)
        except VaultError as e:
            raise CliError(f"Export failed: {e}") from e
    except BaseException:
        if out:
            out.abandon()
        raise
    finally:
        await revoke(conn, settings)

    key = None
    if out:
        await out.write(b"\n")
        out.close()
    else:
        data, key = _seal(packer.done_header(built.created_at, built.header), recipients, passphrase,
                          vx.EncryptedVaultExport)
        _save(args, data, key, log)
        key = None  # already shown
    h = built.header
    n_keys = sum(s.built.keys for s in built.sections)
    spaces = f" in {_count(h.namespaces, 'namespace')}" if args.namespaces else ""
    print(f"Exported {_count(h.secrets, 'secret')} ({n_keys} keys) from {_count(h.mounts, 'mount')}{spaces} of "
          f"{t.addr}{'' if to_stdout else f' to {args.output}'}{_protection(args, recipients, passphrase is not None)}.", file=log)
    if args.no_encrypt:
        print(f"Warning: this file holds {_count(h.secrets, 'secret')} from {_count(h.mounts, 'mount')} in plain text.",
              file=log)
    problems = False
    for s in built.sections:
        where = "/".join(p for p in (s.namespace, s.mount) if p)
        sk = s.built.skipped
        if sk.ignored_paths or sk.ignored_keys:
            print(f"  {where}: left out by the rules: {sk.ignored_paths} secret(s), {sk.ignored_keys} key(s).", file=log)
        for label, items in (("unreadable", sk.unreadable), ("deleted (latest version)", sk.deleted),
                             ("folders you can't list", sk.denied_folders)):
            if items:
                print(f"  {where}: not exported, {label}: {', '.join(items)}", file=log)
        if sk.truncated:
            print(f"  {where}: cut off at {_count(settings.max_tree_secrets, 'secret')} (--max-secrets).", file=log)
        problems |= bool(sk.unreadable or sk.denied_folders or sk.truncated)
    if built.denied.mounts:
        print(f"Denied mounts: {', '.join(built.denied.mounts)}", file=log)
    if built.denied.namespaces:
        print(f"Denied namespaces: {', '.join(built.denied.namespaces)}", file=log)
    if built.settings_unread:
        print("Settings couldn't be read (created with Vault's defaults on import): "
              f"{', '.join(built.settings_unread)}", file=log)
    return 1 if problems or built.denied.mounts or built.denied.namespaces else 0


def _export_protection(args) -> tuple[list[str], str | None]:
    """The age public keys and the passphrase to encrypt with (checked before connecting)."""
    keys = list(args.recipient)
    for f in args.recipients_file:
        try:
            keys.append(Path(f).read_text())
        except OSError as e:
            raise CliError(f"Can't read the recipients file {f}: {e}") from e
    chosen = [n for n, on in (("--no-encrypt", args.no_encrypt), ("--passphrase", args.passphrase),
                              ("--recipient", bool(keys))) if on]
    if len(chosen) > 1:
        raise CliError(f"Choose one of {', '.join(chosen)}.")
    try:
        recipients = ex.parse_recipients(keys) if keys else []
        passphrase = None
        if args.passphrase:
            passphrase = os.environ.get(PASSPHRASE_ENV)
            if passphrase is None:
                if not sys.stdin.isatty():
                    raise CliError(f"--passphrase: set ${PASSPHRASE_ENV}, or run in a terminal to be asked.")
                passphrase = getpass.getpass("Passphrase for the export: ")
                if getpass.getpass("The same passphrase again: ") != passphrase:
                    raise CliError("The passphrases don't match.")
            ex.check_passphrase(passphrase)
    except ex.ExportError as e:
        raise CliError(str(e)) from e
    return recipients, passphrase


def _protection(args, recipients: list[str], with_passphrase: bool) -> str:
    """How the file is protected, in words. Takes whether there's a passphrase, never the passphrase."""
    if args.no_encrypt:
        return " in PLAIN TEXT: anyone with the file can read the values"
    if recipients:
        return f" (encrypted to {len(recipients)} age key{'s' if len(recipients) != 1 else ''})"
    return " (encrypted with your passphrase)" if with_passphrase else " (encrypted)"


class _Output:
    """Where a plain export is written as it's read: stdout, or a new file readable by its owner
    only, written beside the target and renamed into place when complete."""

    def __init__(self, name: str) -> None:
        self.name = name
        if name == "-":
            self._f = sys.stdout.buffer
            self._tmp = None
            return
        target = Path(name)
        self._tmp = target.with_name(f".{target.name}.{os.getpid()}.part")
        try:
            fd = os.open(self._tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
        except OSError as e:
            raise CliError(f"Can't write {name}: {e}") from e
        self._f = os.fdopen(fd, "wb")

    async def write(self, b: bytes) -> None:
        self._f.write(b)

    def close(self) -> None:
        self._f.flush()
        if self._tmp:
            self._f.close()
            try:
                os.replace(self._tmp, self.name)
            except OSError as e:
                raise CliError(f"Can't write {self.name}: {e}") from e

    def abandon(self) -> None:
        if self._tmp:
            self._f.close()
            self._tmp.unlink(missing_ok=True)


def _write_private(path: Path, text: str) -> None:
    """Create the file readable by its owner only (it holds values or a key)."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w") as f:
            f.write(text)
    except OSError as e:
        raise CliError(f"Can't write {path}: {e}") from e


def _ver() -> str:
    from importlib.metadata import PackageNotFoundError, version
    try:
        return version("lockstep")
    except PackageNotFoundError:
        return "unknown"


# --------------------------------------------------------------------------- import


def _load_rules(args) -> ex.ImportRules:
    data: dict = {}
    if args.rules:
        try:
            data = yaml.safe_load(Path(args.rules).read_text()) or {}
        except (OSError, yaml.YAMLError) as e:
            raise CliError(f"Can't read the rules file {args.rules}: {e}") from e
    try:
        rules = ex.ImportRules.model_validate(data)
    except ValidationError as e:
        err = e.errors()[0]
        raise CliError(f"{args.rules} isn't valid import rules ({'.'.join(map(str, err['loc']))}: {err['msg']}).") from e
    rules.ignore_paths += list(args.ignore_path)
    rules.ignore_keys += _ignore_keys(args.ignore_key)
    rules.transforms += [ex.Transform(op="replace", find=f, with_=w) for f, w in _pairs(args.replace, "--replace")]
    rules.transforms += [ex.Transform(op="replace", target="paths", find=f, with_=w)
                         for f, w in _pairs(args.replace_path, "--replace-path")]
    return rules


def _key(args, scheme: str = "key") -> str | None:
    """What opens the file: the one-time key, the passphrase or an age identity."""
    if args.key_file:
        try:
            text = Path(args.key_file).read_text()
        except OSError as e:
            raise CliError(f"Can't read the key file: {e}") from e
        return text.rstrip("\r\n") if scheme == "passphrase" else text.strip()
    if k := os.environ.get(PASSPHRASE_ENV if scheme == "passphrase" else KEY_ENV):
        return k
    if sys.stdin.isatty():
        return getpass.getpass({"key": "Export key: ", "passphrase": "Passphrase: ",
                                "age": "age identity (AGE-SECRET-KEY-1…): "}.get(scheme, "Export key: "))
    return None


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as e:
        raise CliError(f"Can't read {path} as JSON: {e}") from e


def _load_source(args) -> ex.ExportDoc:
    """The export to import: a Lockstep export (plain or encrypted), `vault kv get -format=json`
    output, or a folder of such files."""
    src = Path(args.file)
    if src.is_dir():
        files = [(p.relative_to(src).as_posix(), _read_json(p)) for p in sorted(src.rglob("*.json"))]
        if not files:
            raise CliError(f"{src} has no .json files.")
        return _from_kv_get(files, src.name)
    raw = _read_json(src)
    from .. import vaultexport as vx
    if vx.is_vault_export(raw):
        encrypted = raw.get("format") == vx.ENCRYPTED_FORMAT
        try:
            return vx.load_any(raw, _key(args, raw.get("scheme", "key")) if encrypted else None)
        except ex.ExportError as e:
            raise CliError(f"{args.file}: {e}") from e
    if not (isinstance(raw, dict) and str(raw.get("format", "")).startswith(ex.FORMAT)):
        return _from_kv_get([(src.name, raw)], src.name)
    encrypted = raw.get("format") == ex.ENCRYPTED_FORMAT
    try:
        return ex.load(raw, _key(args, raw.get("scheme", "key")) if encrypted else None)
    except ex.ExportError as e:
        hint = {"passphrase": f" Use --key-file or ${PASSPHRASE_ENV}.",
                "age": " Use --key-file with your age identity file."}.get(raw.get("scheme"), f" Use --key-file or ${KEY_ENV}.")
        raise CliError(f"{args.file}: {e}" + (hint if encrypted and "This export is encrypted" in str(e) else "")) from e


def _from_kv_get(files: list[tuple[str, Any]], name: str) -> ex.ExportDoc:
    try:
        return kvdump.convert(files, name, f"lockstep {_ver()}")
    except ex.ExportError as e:
        raise CliError(str(e)) from e
    except ValidationError as e:
        raise CliError(f"Couldn't read {name}: {e.errors()[0]['msg']}") from e


async def run_import(args) -> int:
    from .. import vaultexport as vx
    doc = _load_source(args)
    settings = cli_settings(args)
    if args.max_secrets is not None:
        if args.max_secrets < 1:
            raise CliError("--max-secrets must be at least 1.")
        settings = settings.model_copy(update={"max_tree_secrets": args.max_secrets})
    if isinstance(doc, vx.VaultExportDoc):
        if args.mount:
            raise CliError("A Vault export names its own mounts: use --map-mount OLD=NEW.")
        if args.prefix.strip("/"):
            raise CliError("--prefix applies to one mount: it can't be used with a Vault export.")
        _audit_log(args)
        from .vaultimport import run_vault_import
        return await run_vault_import(args, doc, settings, _vault(args), _load_rules, _print_plans)
    if not args.mount:
        raise CliError("--mount is needed to import a mount export.")
    used = [f for f, on in (("--only-mount", args.only_mount), ("--map-mount", args.map_mount),
                            ("--map-namespace", args.map_namespace), ("--create-mounts", args.create_mounts)) if on]
    if used:
        raise CliError(f"{', '.join(used)}: only for a Vault export.")
    rules = _load_rules(args)
    prep = ex.prepare(doc, rules)
    if not (args.yes or args.dry_run) and not sys.stdin.isatty():
        raise CliError("Not running in a terminal, so I can't ask before writing: add --yes or --dry-run.")
    _audit_log(args)
    t = _vault(args)
    conn = await connect(t, settings, default_name(t.addr))
    try:
        fside = FileSide(export=prep.doc, name=Path(args.file).name)
        target = Side(conn_id=conn.id, mount=args.mount, prefix=args.prefix)
        ctx = _Ctx.direct(side_connection(fside, None), conn, fside, target, settings)
        async with ctx:
            try:
                plans, warnings = await plan_import(ctx, prep, args.delete_missing, args.show_values,
                                                    settings.max_tree_secrets)
            except ImportScopeError as e:
                raise CliError(str(e)) from e
            _print_preview(prep, plans, warnings, doc, t.addr, args)
            ready = [p for p in plans if p.status == "ready"]
            if not ready or args.dry_run:
                if args.dry_run:
                    print("Dry run: nothing written.")
                return 0 if all(p.status in ("ready", "noop") for p in plans) else 1
            if not args.yes:
                n_del = sum(p.action == "delete" for p in ready)
                what = _count(len(ready) - n_del, "secret") + (f" and delete {_count(n_del, 'secret')}" if n_del else "")
                answer = input(f"Write {what} in {t.addr} {args.mount.strip('/')}? [y/N] ").strip().lower()
                if answer not in ("y", "yes"):
                    print("Nothing written.")
                    return 1
            changes = import_changes(prep, {p.path: p.target.version if p.target.state != "absent" else None
                                            for p in ready}, args.delete_missing)
            out = await apply_changes(ctx, changes)
    finally:
        await revoke(conn, settings)
    for r in out.results:
        if r.status != "applied":
            print(f"  {r.status:<9} {r.path}: {r.message}")
    s = out.summary
    n_del = sum(r.status == "applied" and r.action == "delete" for r in out.results)
    print(f"Wrote {_count(s['applied'] - n_del, 'secret')}" + (f", deleted {n_del}" if n_del else "")
          + (f"; {s['conflict']} changed meanwhile (not written)" if s["conflict"] else "")
          + (f"; {s['denied'] + s['error']} failed" if s["denied"] + s["error"] else "") + ".")
    return 0 if s["applied"] == len(changes) and all(p.status in ("ready", "noop") for p in plans) else 1


def _audit_log(args) -> None:
    if args.audit_log:
        import logging
        h = logging.FileHandler(args.audit_log)
        h.setFormatter(logging.Formatter("%(message)s"))
        log = logging.getLogger("lockstep.audit")
        log.addHandler(h)
        log.setLevel(logging.INFO)
        log.propagate = False


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}{'s' if n != 1 else ''}"


def _print_preview(prep: ex.Prepared, plans, warnings: list[str], doc: ex.ExportDoc, addr: str, args) -> None:
    src = doc.source
    print(f"From: {args.file} ({src.vault} {src.mount}{'/' + src.prefix if src.prefix else ''}, "
          f"exported {doc.created_at}, {len(doc.secrets)} secrets)")
    print(f"To:   {addr} {args.mount.strip('/')}{'/' + args.prefix.strip('/') if args.prefix.strip('/') else ''}")
    if prep.ignored_paths or prep.ignored_keys:
        print(f"Left out by the rules: {prep.ignored_paths} secret(s), {prep.ignored_keys} key(s).")
    if prep.paths_changed or prep.keys_changed or prep.values_changed:
        print(f"Transforms changed {prep.paths_changed} path(s), {prep.keys_changed} key name(s), "
              f"{prep.values_changed} value(s).")
    if prep.kept:
        print(f"Kept as they are: {', '.join(prep.kept)}.")
    for path, msg in sorted(prep.problems.items()):
        print(f"  skipped   {path}: {msg}")
    for w in warnings:
        print(f"  warning   {w}")
    print()
    _print_plans(plans, args)
    writes = [p for p in plans if p.action == "write"]
    ready = sum(p.status == "ready" for p in writes)
    noop = sum(p.status == "noop" for p in writes)
    dels = sum(p.status == "ready" for p in plans if p.action == "delete")
    blocked = sum(p.status not in ("ready", "noop") for p in plans)
    print(f"\n{ready} to write, {noop} already the same" + (f", {dels} to delete" if args.delete_missing else "")
          + (f", {blocked} can't be done" if blocked else "") + ".")


def _print_plans(plans, args) -> None:
    """A line per write or delete (and the values with --show-values)."""
    width = max((len(p.path) for p in plans), default=0)
    for p in plans:
        changed = [k for k in p.keys if k.action != "unchanged"]
        if p.status == "noop":
            continue
        if p.action == "delete":
            label = "delete" if p.status == "ready" else p.status
            detail = f"{_count(len(p.keys), 'key')}, v{p.target.version}" if p.status == "ready" else "; ".join(p.problems)
        else:
            label = {"ready": "new" if p.target.state == "absent" else "update"}.get(p.status, p.status)
            detail = ", ".join(f"{k.key} ({k.action})" for k in changed) if p.status == "ready" else "; ".join(p.problems)
        print(f"  {label:<9} {p.path:<{width}}  {detail}")
        if args.show_values and p.status == "ready":
            for k in changed:
                if k.action == "remove":
                    print(f"            {k.key}: {json.dumps(k.target_value)} -> (removed)")
                    continue
                old = "" if k.action == "add" else f"{json.dumps(k.target_value)} -> "
                print(f"            {k.key}: {old}{json.dumps(k.source_value)}")

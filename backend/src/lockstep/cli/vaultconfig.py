"""`lockstep config compare`: two Vaults' secrets engines and auth methods, compared.
`lockstep config compare --tofu-state`: one Vault compared with OpenTofu state.
`lockstep config codify`: one Vault's structure as OpenTofu that adopts it.

Exit codes: compare, like diff(1): 0 = the same, 1 = differences, 2 = couldn't compare.
codify: 0 = written, 2 = couldn't.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from .. import codify, configdrift
from ..api.connections import client_for
from ..api.vaultconfig import run_compare
from ..policy.compare import ConfigProfile
from ..vault import VaultError
from . import config_check, config_report
from .config_report import _one_line
from .connect import CliError, SIDES, add_side_args, add_tls_args, cli_settings, connect_both, default_name, revoke

def load_profile(ref: str, settings) -> ConfigProfile:
    import yaml
    from pydantic import ValidationError
    p = Path(ref)
    if not p.is_file():
        for prof in settings.config_profiles:
            if prof.name == ref:
                return prof
        raise CliError(f"No file {ref!r} and no configuration profile of that name in LOCKSTEP_CONFIG_PROFILES")
    raw = yaml.safe_load(p.read_text())
    if isinstance(raw, dict) and "profiles" in raw:
        raw = raw["profiles"][0] if raw["profiles"] else {}
    if isinstance(raw, list):
        raw = raw[0] if raw else {}
    try:
        return ConfigProfile.model_validate({"name": p.stem, **(raw or {})})
    except ValidationError as e:
        raise CliError(f"{ref}: not a configuration profile: {e.errors()[0]['msg']}") from e


LABEL = {"equal": "equal", "different": "different", "left_only": "left only", "right_only": "right only"}


def add_parsers(sub) -> None:
    p = sub.add_parser("config", help="compare two Vaults' configuration, or turn one's into OpenTofu",
                       description="Vault configuration. Read-only.")
    psub = p.add_subparsers(dest="config_command", required=True, metavar="ACTION")
    c = psub.add_parser("compare", help="compare the secrets engines and auth methods of two Vaults",
                        description="Compare two Vaults' secrets engines and auth methods: type, plugin version, "
                                    "tuning (TTLs, listing visibility, audit settings), options, auth method "
                                    "configuration, and the roles and keys of engines both have (PKI, database, "
                                    "Transit, SSH, Kubernetes, AWS, and others such as TOTP, Consul and Nomad compared generically), "
                                    "and system settings (audit devices, password policies, token roles, quotas, MFA "
                                    "methods and enforcements, registered plugins, identity entities), with sensitive "
                                    "fields left out. Exit codes: 0 same, 1 differences, 2 error.")
    c.add_argument("--profile", metavar="FILE|NAME",
                   help="configuration profile: a YAML/JSON file or a name from $LOCKSTEP_CONFIG_PROFILES "
                        "(mappings between mount paths, value rewrites, paths to ignore)")
    c.add_argument("--include-system", action="store_true", help="also compare sys/, identity/, cubbyhole/ and token/")
    c.add_argument("--show-equal", action="store_true", help="list equal ones too")
    c.add_argument("--json", action="store_true", help="print the full result as JSON")
    d = c.add_argument_group("against OpenTofu state, instead of another Vault")
    d.add_argument("--tofu-state", action="append", metavar="FILE",
                   help="compare one Vault (--vault-addr) with the output of `tofu show -json` (state, not a plan): "
                        "what differs, what's missing from Vault, and what's in Vault that no state manages; "
                        "repeatable for several states")
    d.add_argument("--managed-only", action="store_true", help="leave out what no state manages")
    d.add_argument("--ignore", action="append", default=[], metavar="PATH",
                   help="leave out this path and everything under it (* patterns): pki-dev, auth/jwt/role/ci-*; repeatable")
    config_check.add_args(d)
    for which in (*SIDES, "vault"):
        add_side_args(c, which, locations=False)
    add_tls_args(c)

    t = psub.add_parser("codify", help="a Vault's configuration as OpenTofu that adopts it without changes",
                        description="Write a Vault's secrets engines, auth methods, policies, auth roles, PKI roles, "
                                    "database connections and roles, Transit keys, system settings and identity groups "
                                    "as OpenTofu or Terraform (1.11 or newer), with import blocks: the first plan imports everything and changes "
                                    "nothing. Read-only. Secrets are never written: each one Vault doesn't return "
                                    "becomes a variable. Exit codes: 0 written, 2 error.")
    t.add_argument("--out", required=True, metavar="PATH",
                   help="a new or empty directory, a file ending in .zip, or - for a zip on standard output")
    t.add_argument("--only", action="append", default=[], choices=codify.KINDS,
                   help="only these; repeatable. Without it, everything but users (userpass users: see README.md "
                        "for what they mean for passwords)")
    t.add_argument("--ignore", action="append", default=[], metavar="PATH",
                   help="leave out this path and everything under it (* patterns): pki-dev, auth/jwt/role/ci-*, "
                        "policy:test-*, sys/namespaces/team-c; repeatable")
    t.add_argument("--namespaces", action="store_true",
                   help="every namespace below this one too (Vault Enterprise, OpenBao), each in a folder of its path")
    add_side_args(t, "vault", locations=False)
    add_tls_args(t)

    m = psub.add_parser("managed", help="list what an OpenTofu state manages, without its values",
                        description="Reduce `tofu show -json` state to the names of the objects it manages, for a "
                                    "Lockstep server to know what OpenTofu owns (a preset's managed_state). The "
                                    "state holds secrets in plain text; the list holds none. No Vault connection "
                                    "needed. Exit codes: 0 written, 2 error.")
    m.add_argument("--tofu-state", action="append", required=True, metavar="FILE",
                   help="the output of `tofu show -json` (state, not a plan); repeatable")
    m.add_argument("--out", default="-", metavar="FILE", help="write the list here, replacing it (default: standard output)")

    x = psub.add_parser("strip-state", help="an OpenTofu state without its secrets, for drift checks to read",
                        description="Reduce `tofu show -json` state to what Lockstep compares: the configuration, "
                                    "auth role and policy resources of the Vault provider, with only their names and "
                                    "compared settings. Secrets are left out, so it can be kept where a state can't, such as "
                                    "a ConfigMap for a scheduled check. `config compare`, `policy diff` and `config managed` "
                                    "read it like the state. No Vault connection needed. Exit codes: 0 written, 2 error.")
    x.add_argument("--tofu-state", action="append", required=True, metavar="FILE",
                   help="the output of `tofu show -json` (state, not a plan); repeatable")
    x.add_argument("--out", default="-", metavar="FILE", help="write it here, replacing it (default: standard output)")


async def run_codify(args) -> int:
    from .connect import connect, resolve_targets
    out = Path(args.out).expanduser()
    to_zip = args.out == "-" or out.suffix == ".zip"
    if args.out == "-":
        if sys.stdout.isatty():
            raise CliError("--out - writes a zip: send it to a file or a pipe")
    elif to_zip and out.exists():
        raise CliError(f"{out} exists already")
    elif not to_zip and out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise CliError(f"{out} isn't an empty directory")
    settings = cli_settings(args)
    t = resolve_targets(args, sides=("vault",))["vault"]
    conn = await connect(t, settings, default_name(t.addr))
    kinds = set(args.only) or None
    try:
        async with client_for(conn, settings) as v:
            spaces = await codify.read_spaces(v, lambda ns: client_for(conn, settings, ns), kinds, base=conn.namespace, children=args.namespaces,
                                              ignore=args.ignore)
    except VaultError as e:
        raise CliError(f"Vault: {e}") from e
    except codify.CodifyError as e:
        raise CliError(str(e)) from e
    finally:
        await revoke(conn, settings)
    c = codify.codify_spaces(spaces, kinds, args.ignore)
    if not c.resources:
        raise CliError("Nothing to codify" + (": missing " + ", ".join(c.missing) if c.missing else ""))
    fs = codify.tree_files(c, source=conn.name)
    try:
        if args.out == "-":
            sys.stdout.buffer.write(codify.zipped(fs))
        elif to_zip:
            out.write_bytes(codify.zipped(fs))
        else:
            out.mkdir(parents=True, exist_ok=True)
            for name, body in fs.items():
                (out / name).parent.mkdir(parents=True, exist_ok=True)
                (out / name).write_bytes(body.encode())
    except OSError as e:
        raise CliError(f"can't write {args.out}: {e.strerror or e}") from e
    say = [f"{len(c.resources)} object{'' if len(c.resources) == 1 else 's'}. "
           + ", ".join(f"{codify.LABELS[k]}: {n}" for k, n in c.counts.items()) + "."]
    say += [f"Missing right: {m}" for m in c.missing]
    if c.secrets:
        say.append(f"{len(c.secrets)} secret{'' if len(c.secrets) == 1 else 's'} Vault doesn't return: see README.md.")
    say.append("README.md says what's left out. Next: tofu init, then tofu plan, which should import and change nothing.")
    print("\n".join(say), file=sys.stderr)
    return 0


async def run_state(args) -> int:
    from .connect import connect, resolve_targets
    t = resolve_targets(args, sides=("vault",))["vault"]
    try:
        managed, warnings = configdrift.read_states(args.tofu_state, t.namespace)
    except configdrift.DriftError as e:
        raise CliError(str(e)) from e
    settings = cli_settings(args)
    run_ = config_check.start(args, settings, host=default_name(t.addr), namespace=t.namespace, policies=False)

    async def read() -> codify.Source:
        conn = await connect(t, settings, run_.name)
        try:
            async with client_for(conn, settings) as v:
                return await codify.read(v, set(configdrift.KINDS))
        except VaultError as e:
            raise CliError(f"Vault: {e}") from e
        except codify.CodifyError as e:
            raise CliError(str(e).replace("codifying needs", "comparing needs")) from e
        finally:
            await revoke(conn, settings)

    source = await run_.compare(read)
    out = configdrift.compare(managed, source, ignore=args.ignore, managed_only=args.managed_only)
    out.warnings += warnings
    check = config_report.Check(out, run_.baseline, run_.waivers)
    print(config_report.render(check, "json" if args.json else "text", run_.where, show_equal=args.show_equal), end="")
    for note in run_.notes:
        print(note, file=sys.stderr)
    return run_.finish(check)


def run_strip_state(args) -> int:
    from .. import ownership, tofu
    docs = []
    for path in args.tofu_state:
        try:
            docs.append(ownership.stripped(tofu.load(path)[1]))
        except tofu.TofuError as e:
            raise CliError(str(e) if path in str(e) else f"{path}: {e}") from e
    resources = [r for d in docs for r in d["values"]["root_module"]["resources"]]
    docs[0]["values"]["root_module"]["resources"] = resources
    _write(args.out, json.dumps(docs[0], indent=1, ensure_ascii=False) + "\n")
    print(f"{len(resources)} resource{'' if len(resources) == 1 else 's'}.", file=sys.stderr)
    return 0


def _write(path: str, text: str) -> None:
    if path == "-":
        sys.stdout.write(text)
        return
    try:
        Path(path).expanduser().write_text(text)
    except OSError as e:
        raise CliError(f"can't write {path}: {e.strerror or e}") from e


def run_managed(args) -> int:
    from .. import ownership, tofu
    lists = []
    for path in args.tofu_state:
        try:
            lists.append(ownership.load(path))
        except tofu.TofuError as e:
            raise CliError(str(e) if path in str(e) else f"{path}: {e}") from e
    if len({x.tool for x in lists if x.objects}) > 1:
        raise CliError("Some of these states are OpenTofu's and some Terraform's: make a list for each")
    out = ownership.ManagedList(tool=next((x.tool for x in lists if x.objects), "opentofu"),
                                objects=sorted((o for x in lists for o in x.objects), key=lambda o: (o.namespace or "", o.key)))
    text = out.model_dump_json(indent=1, exclude_none=True) + "\n"
    _write(args.out, text)
    print(f"{len(out.objects)} object{'' if len(out.objects) == 1 else 's'}.", file=sys.stderr)
    return 0


async def run(args) -> int:
    if args.config_command == "managed":
        return run_managed(args)
    if args.config_command == "strip-state":
        return run_strip_state(args)
    if args.config_command == "compare":
        if args.tofu_state:
            if args.profile:
                raise CliError("--profile pairs two Vaults: it doesn't go with --tofu-state")
            if args.include_system:
                raise CliError("--include-system doesn't go with --tofu-state")
            return await run_state(args)
        if args.managed_only or args.ignore or any(getattr(args, o) for o in config_check.OPTIONS):
            raise CliError("--managed-only, --ignore, --baseline, --waivers, --require-signed, --name, --output and "
                           "--pushgateway go with --tofu-state")
    if args.config_command == "codify":
        return await run_codify(args)
    from .connect import resolve_targets
    settings = cli_settings(args)
    targets = resolve_targets(args)
    lconn, rconn = await connect_both(targets, settings, {w: default_name(targets[w].addr) for w in SIDES})
    try:
        async with client_for(lconn, settings) as lv, client_for(rconn, settings) as rv:
            out = await run_compare(lv, rv, load_profile(args.profile, settings) if args.profile else None)
    except VaultError as e:
        raise CliError(f"Vault: {e}") from e
    finally:
        await asyncio.gather(revoke(lconn, settings), revoke(rconn, settings))
    rows = ([("secrets engine", p) for p in out["mounts"]] + [("auth method", p) for p in out["auth"]]
            + [({"keys": "key", "config": "connection"}.get(p["path"].rsplit("/", 2)[-2], "role"), p) for p in out["engines"]]
            + [(p["type"], p) for p in out["system"]])
    rows = [(k, p) for k, p in rows if args.include_system or not p["system"]]
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        lo, ro = out["overview"]["left"], out["overview"]["right"]
        print(f"{lo.get('product') or 'Vault'} {lo.get('version')} ⇄ {ro.get('product') or 'Vault'} {ro.get('version')}"
              + ("  (versions differ)" if lo.get("version") != ro.get("version") else ""))
        for side, o in (("left", lo), ("right", ro)):
            if lic := o.get("licence"):
                print(f"Licence ({side}): " + (lic["error"] if lic.get("error") else
                      f"expires {(lic.get('expires') or '?')[:10]}" + (f" ({lic['days_left']} days left)" if lic.get("days_left") is not None else "")))
        lf, rf = (set((o.get("licence") or {}).get("features") or []) for o in (lo, ro))
        if lf and rf and lf != rf:
            for side, only in (("left", lf - rf), ("right", rf - lf)):
                if only:
                    print(f"Licence features only on the {side}: {', '.join(sorted(only))}")
        for kind, p in rows:
            if p["status"] == "equal" and not args.show_equal:
                continue
            print(f"{LABEL[p['status']]:<11} {kind} {p['path']}" + (f" ⇄ {p['right_path']}" if p.get("right_path") else "") + f" ({p['type']})")
            for f in p["fields"]:
                print(f"              {f['field']}: {_one_line(f['left'])} → {_one_line(f['right'])}")
            if p.get("not_compared") and p["status"] != "equal":
                print("              not compared (secret): " + ", ".join(f["field"] for f in p["not_compared"]))
        counts = {s: sum(p["status"] == s for _, p in rows) for s in LABEL}
        print(f"\n{len(rows)} compared: " + ", ".join(f"{n} {LABEL[s]}" for s, n in counts.items() if n) + ".")
        for side in ("left", "right"):
            for w in out["warnings"][side]:
                print(f"Warning ({side}): {w}")
            for t in out["truncated"][side]:
                print(f"Cut off ({side}): {t}")
            for m in out["missing"][side]:
                print(f"Missing right ({side}): {m}")
    return 1 if any(p["status"] != "equal" for _, p in rows) else 0

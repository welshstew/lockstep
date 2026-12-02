"""`lockstep config compare`: two Vaults' secrets engines and auth methods, compared.

Exit codes, like diff(1): 0 = the same, 1 = differences, 2 = couldn't compare.
"""

from __future__ import annotations

import asyncio
import json

from ..api.connections import client_for
from ..api.vaultconfig import run_compare
from ..policy.compare import ConfigProfile
from ..vault import VaultError
from .connect import CliError, SIDES, add_side_args, add_tls_args, cli_settings, connect_both, default_name, revoke

def load_profile(ref: str, settings) -> ConfigProfile:
    from pathlib import Path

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


def _one_line(v, width: int = 60) -> str:
    """A value on one line (a password policy's rules span several), cut to `width`."""
    if v is None:
        return "—"
    text = " ".join(str(v).split())
    return text if len(text) <= width else text[:width - 1] + "…"


LABEL = {"equal": "equal", "different": "different", "left_only": "left only", "right_only": "right only"}


def add_parsers(sub) -> None:
    p = sub.add_parser("config", help="compare two Vaults' configuration (secrets engines, auth methods, system settings)",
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
    for which in SIDES:
        add_side_args(c, which, locations=False)
    add_tls_args(c)


async def run(args) -> int:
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

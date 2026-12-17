"""`lockstep policy explain` and `lockstep policy compare`. Read-only: never values, never writes.

explain: what Vault policies allow on each secret of a KV v2 mount. Logs in with --vault-*.
  Exit codes: 0 = explained, 1 = a policy has errors Vault would refuse (or couldn't be read or
  parsed), 2 = couldn't run.
compare: every policy on two Vaults, compared by meaning. Logs in with --left-* / --right-*.
  Exit codes, like diff(1): 0 = the same, 1 = differences, 2 = couldn't compare.
suggest: policies suggested from a mount's layout (or a suggestion pattern). Logs in with --vault-*.
export: a bundle for an admin from policy files (HCL, apply.sh, optional Terraform/OpenTofu). Offline.
review: the access changes in an OpenTofu plan (`tofu show -json plan.out`). Offline.
  Exit codes: 0 = nothing that --fail-on counts, 1 = something it counts, 2 = couldn't review.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import yaml
from pydantic import ValidationError

from .. import configdrift
from ..api.connections import client_for
from ..api.policies import (
    ExplainError,
    PastedPolicy,
    SidePolicies,
    compare_sets,
    read_all,
    run_compare,
    run_explain,
    run_suggest,
)
from ..policy.bundle import BundlePolicy, TerraformOptions, build_bundle
from ..policy.compare import PolicyProfile
from ..vault import VaultError
from . import config_check, config_report
from .connect import (
    SIDES,
    CliError,
    add_side_args,
    add_tls_args,
    cli_settings,
    connect,
    connect_both,
    default_name,
    revoke,
)

MARK = {True: "✓", False: "·"}


def add_parsers(sub) -> None:
    p = sub.add_parser("policy", help="explain Vault ACL policies on a KV v2 mount",
                       description="Work with Vault ACL policies. Read-only.")
    psub = p.add_subparsers(dest="policy_command", required=True, metavar="ACTION")
    e = psub.add_parser("explain", help="show what policies allow on each secret of a mount",
                        description="Show what a set of policies allows on every secret of a KV v2 mount, in plain "
                                    "columns (see names, read, write, delete, destroy, history), which rule decided "
                                    "each one, and mistakes or risky grants. Policies come from Vault by name, from "
                                    "HCL/JSON files, or from your own token (--self).")
    e.add_argument("names", nargs="*", metavar="NAME", help="policies to read from Vault")
    e.add_argument("--file", "-f", action="append", default=[], metavar="FILE", help="a policy file (HCL or JSON); repeatable")
    e.add_argument("--self", dest="me", action="store_true", help="your token's own policies")
    e.add_argument("--mount", required=True, help="KV v2 mount")
    e.add_argument("--prefix", default="", help="only secrets under this path")
    e.add_argument("--allowed-only", action="store_true", help="only list secrets where something is allowed")
    e.add_argument("--why", metavar="PATH", help="explain one secret in detail: the deciding rule for each column")
    e.add_argument("--json", action="store_true", help="print the full result as JSON")
    add_side_args(e, "vault", locations=False)
    add_tls_args(e)

    c = psub.add_parser("compare", help="compare every policy on two Vaults",
                        description="Compare the ACL policies of two Vaults by meaning: comments, whitespace, rule "
                                    "order and how capabilities are listed don't count. A policy profile pairs names "
                                    "that differ (*-dev with *-prod), rewrites the left policies' paths before "
                                    "comparing, and leaves policies out. Exit codes: 0 same, 1 differences, 2 error.")
    c.add_argument("--profile", metavar="FILE|NAME",
                   help="a policy profile: a YAML/JSON file (one profile, or a list with --profile-name), or a name "
                        "from $LOCKSTEP_POLICY_PROFILES")
    c.add_argument("--profile-name", metavar="NAME", help="which profile, when the file holds several")
    c.add_argument("--map", action="append", default=[], metavar="LEFT=RIGHT",
                   help="pair names, with * patterns (e.g. '*-dev=*-prod'); repeatable, added to the profile")
    c.add_argument("--rewrite", action="append", default=[], metavar="FIND=REPLACE",
                   help="rewrite the left policies' paths before comparing (e.g. /dev/=/prod/); repeatable")
    c.add_argument("--show-equal", action="store_true", help="list equal policies too")
    c.add_argument("--json", action="store_true", help="print the full result as JSON")
    for which in SIDES:
        add_side_args(c, which, locations=False)
    add_tls_args(c)

    d = psub.add_parser("diff", help="compare policy files, or OpenTofu state, with a Vault's policies",
                        description="Compare the HCL or JSON policy files in a directory (as kept in Git), or the "
                                    "vault_policy resources in OpenTofu state (`tofu show -json`), with the live "
                                    "Vault's ACL policies, by meaning: a file's name without .hcl/.json is the "
                                    "policy name. With state, policies in Vault that no state manages are "
                                    "'unmanaged'. Read-only. Exit codes: 0 same, 1 differences, 2 error.")
    src = d.add_mutually_exclusive_group(required=True)
    src.add_argument("--dir", metavar="DIR", help="the directory of policy files (searched recursively)")
    src.add_argument("--tofu-state", action="append", metavar="FILE",
                     help="the output of `tofu show -json` (state, not a plan); repeatable for several states")
    d.add_argument("--files-only", action="store_true",
                   help="only compare policies that have a file (or that the state manages); "
                        "leave out the ones only in Vault")
    d.add_argument("--ignore", action="append", default=[], metavar="NAME",
                   help="leave out policies with this name (* patterns); repeatable. root is always left out")
    d.add_argument("--profile", metavar="FILE|NAME", help="a policy profile, as for `policy compare` (files are the left side)")
    d.add_argument("--profile-name", metavar="NAME", help="which profile, when the file holds several")
    d.add_argument("--map", action="append", default=[], metavar="FILE=VAULT",
                   help="pair a file's name with a Vault policy's, with * patterns; repeatable")
    d.add_argument("--rewrite", action="append", default=[], metavar="FIND=REPLACE",
                   help="rewrite the files' paths before comparing; repeatable")
    d.add_argument("--show-equal", action="store_true", help="list equal policies too")
    d.add_argument("--json", action="store_true", help="print the full result as JSON")
    config_check.add_args(d.add_argument_group("as a check"))
    add_side_args(d, "vault", locations=False)
    add_tls_args(d)

    r = psub.add_parser("review", help="the access changes in an OpenTofu plan",
                        description="Read `tofu show -json plan.out` and say what its changes to Vault policies and "
                                    "auth roles do to access: capabilities gained or lost per path, formatting-only "
                                    "changes, roles that let more in, and findings. Reads only vault_policy and "
                                    "Kubernetes, JWT/OIDC and AppRole role resources: everything else in the plan, "
                                    "secret values included, is skipped. With --vault-addr, also what it changes "
                                    "on real secrets and who holds each policy (read-only). "
                                    "Exit codes: 0 nothing --fail-on counts, 1 something it counts, 2 error.")
    r.add_argument("--plan", required=True, metavar="FILE", help="the output of `tofu show -json plan.out`")
    r.add_argument("--fail-on", default="widen", choices=("widen", "finding", "change", "never"),
                   help="what exits 1: access that widens (or can't be judged; the default), findings, any change "
                        "in access, or nothing")
    r.add_argument("--format", default="text", choices=("text", "markdown", "json", "sarif"), help="output format")
    r.add_argument("--out", metavar="FILE", help="write the review here instead of to standard output")
    r.add_argument("-o", "--output", dest="outputs", action="append", default=[], metavar="FILE",
                   help="also write the review here, in the format its name gives (.md, .sarif, .json; "
                        "anything else is text); repeatable")
    r.add_argument("--mount", action="append", default=[], metavar="MOUNT",
                   help="KV v2 mount to count secrets on (default: the mounts the changed paths touch); repeatable")
    add_side_args(r, "vault", locations=False)
    add_tls_args(r)

    s = psub.add_parser("suggest", help="suggest policies from how a mount's secrets are laid out",
                        description="Detect a layout such as <app>/<env>/... (or use --pattern) and suggest policies "
                                    "for it, as HCL. --bundle writes them as a zip for an admin.")
    s.add_argument("--mount", required=True, help="KV v2 mount")
    s.add_argument("--prefix", default="", help="only look under this path")
    s.add_argument("--pattern", metavar="FILE", help="a suggestion pattern (YAML or JSON); see `lockstep schema suggest-pattern`")
    s.add_argument("--only", action="append", default=[], metavar="NAME", help="keep only these suggestions; repeatable")
    s.add_argument("--profile-out", metavar="FILE", help="write the pattern's policy profile (for `policy compare`) here")
    s.add_argument("--json", action="store_true", help="print the full result as JSON")
    _bundle_args(s)
    add_side_args(s, "vault", locations=False)
    add_tls_args(s)

    x = psub.add_parser("export", help="bundle policy files for an admin: HCL, apply.sh, optional Terraform/OpenTofu",
                        description="Bundle policy files into a zip an admin can review and apply: policies/*.hcl, "
                                    "apply.sh (vault CLI, with --dry-run), and optionally Terraform or OpenTofu with "
                                    "the hashicorp/vault provider pinned. Each policy is named after its file. "
                                    "No Vault connection needed.")
    x.add_argument("files", nargs="*", metavar="FILE",
                   help="policy files (HCL or JSON); with none, every policy and role on the Vault is read")
    _bundle_args(x, required=True)
    add_side_args(x, "vault", locations=False)
    add_tls_args(x)

    m = psub.add_parser("promote", help="a script that makes the right Vault's policies and roles match the left's",
                        description="Compare two Vaults' policies and auth roles (as `policy compare` does) and "
                                    "bundle what differs: policies/*.hcl and apply.sh, for an admin to review and "
                                    "run against the right Vault. --bundle - writes the zip to standard output. "
                                    "Exit codes: 0 written, 3 nothing to promote, 2 error.")
    m.add_argument("--bundle", metavar="ZIP", required=True, help="write the zip here (- for standard output)")
    m.add_argument("--deletes", action="store_true", help="also delete what only the right Vault has")
    m.add_argument("--no-roles", action="store_true", help="policies only, no auth roles")
    m.add_argument("--map-mount", action="append", default=[], metavar="SRC=DST",
                   help="promote roles of auth mount SRC to mount DST on the right; repeatable")
    m.add_argument("--profile", metavar="FILE|NAME", help="a policy profile, as for `policy compare`")
    m.add_argument("--profile-name", metavar="NAME", help="which profile, when the file holds several")
    m.add_argument("--map", action="append", default=[], metavar="LEFT=RIGHT",
                   help="pair names, with * patterns (e.g. '*-dev=*-prod'); repeatable, added to the profile")
    m.add_argument("--rewrite", action="append", default=[], metavar="FIND=REPLACE",
                   help="rewrite the left policies' paths before comparing; repeatable")
    for which in SIDES:
        add_side_args(m, which, locations=False)
    add_tls_args(m)


def _bundle_args(p, required: bool = False) -> None:
    p.add_argument("--bundle", metavar="ZIP", required=required, help="write a zip for an admin here")
    tool = p.add_mutually_exclusive_group()
    tool.add_argument("--terraform", action="store_const", dest="tf_tool", const="terraform", help="add Terraform files")
    tool.add_argument("--opentofu", action="store_const", dest="tf_tool", const="opentofu", help="add OpenTofu files")
    p.add_argument("--provider", default="~> 5.0", choices=("~> 5.0", "~> 4.0"), help="hashicorp/vault provider pin")
    p.add_argument("--tf-files", action="store_true", help="one .tf file per policy instead of one policies.tf")


def _write_bundle(args, policies: list[BundlePolicy], existing: list[str] | None = None, source: str = "") -> None:
    from .transfer import _ver
    tf = TerraformOptions(tool=args.tf_tool, provider=args.provider,
                          layout="files" if args.tf_files else "single") if args.tf_tool else None
    Path(args.bundle).write_bytes(build_bundle(policies, version=_ver(), terraform=tf, existing=existing, source=source))
    print(f"Wrote {len(policies)} polic{'y' if len(policies) == 1 else 'ies'} to {args.bundle}"
          f"{f' with {args.tf_tool} files' if tf else ''}. Unzip it and run ./apply.sh --dry-run.")


async def run(args) -> int:
    if args.policy_command == "compare":
        return await run_compare_cli(args)
    if args.policy_command == "diff":
        return await run_diff_cli(args)
    if args.policy_command == "suggest":
        return await run_suggest_cli(args)
    if args.policy_command == "export":
        return await run_export_vault_cli(args) if not args.files else run_export_cli(args)
    if args.policy_command == "promote":
        return await run_promote_cli(args)
    if args.policy_command == "review":
        return await run_review_cli(args)
    if args.policy_command != "explain":
        raise CliError(f"unknown action {args.policy_command}")
    if not (args.names or args.file or args.me):
        raise CliError("name policies, give --file, or use --self")
    pasted = []
    for f in args.file:
        try:
            pasted.append(PastedPolicy(name=Path(f).stem, text=Path(f).read_text()))
        except OSError as e:
            raise CliError(f"can't read {f}: {e.strerror}") from e

    from .connect import resolve_targets
    settings = cli_settings(args)
    t = resolve_targets(args, sides=("vault",))["vault"]
    conn = await connect(t, settings, default_name(t.addr))
    try:
        async with client_for(conn, settings) as v:
            try:
                out = await run_explain(v, args.mount, args.prefix, names=args.names, pasted=pasted, token=args.me,
                                        max_secrets=settings.max_tree_secrets)
            except ExplainError as e:
                raise CliError(e.message) from e
            except VaultError as e:
                raise CliError(f"Vault: {e}") from e
    finally:
        await revoke(conn, settings)

    bad = any(f["level"] == "error" for f in out["findings"]) or any(s.error for s in out["policies"]
                                                                     if s.origin != "token")
    if args.json:
        out["policies"] = [s.model_dump() for s in out["policies"]]
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        _print(out, args)
    return 1 if bad else 0


def _print(out: dict, args) -> None:
    for s in out["policies"]:
        print(f"  {s.name} ({s.origin}): " + (s.error if s.error else f"{s.rules} rule{'s' if s.rules != 1 else ''}"))
    if out["root"]:
        print("  root: everything is allowed")
    print(f"  {out.get('product') or 'Vault'} {out.get('vault_version') or '(version unknown)'}: evaluated as {out['evaluation']}")
    if out.get("evaluation_known") is False:
        print("  Couldn't tell which policy rules this server follows: a few answers about trailing slashes "
              "and wildcards may be wrong.")
    if out["mode"] == "vault":
        print("  Some of your token's policies can't be read, so the answers below come from Vault "
              "(sys/capabilities-self), without the deciding rules.")
    for m in out["missing"]:
        print(f"  Missing right: {m}")
    print()

    cols = out["columns"]
    rows = out["rows"]
    if args.allowed_only:
        rows = [r for r in rows if any(c["ok"] for c in r["cells"].values())]
    if args.why:
        _why(out, args.why)
    else:
        width = max([len("secret")] + [len(r["path"]) for r in rows])
        print(f"{'secret':<{width}}  " + "  ".join(c["label"] for c in cols))
        for r in rows:
            cells = "  ".join(f"{('✗' if r['cells'][c['id']]['deny'] else MARK[r['cells'][c['id']]['ok']]):^{len(c['label'])}}"
                              for c in cols)
            print(f"{r['path']:<{width}}  {cells}")
        print(f"\n{len(rows)} secret{'s' if len(rows) != 1 else ''}. ✓ allowed  · not allowed  ✗ denied by a deny rule"
              + ("  (listing was cut short)" if out["truncated"] else ""))
    if out["findings"]:
        print()
        for f in out["findings"]:
            where = f"{f['policy']}" + (f":{f['line']}" if f["line"] else "")
            print(f"{f['level']:>5}  {where}  {f['path'] or ''}: {f['message']}")


def _why(out: dict, path: str) -> None:
    row = next((r for r in out["rows"] if r["path"] == path.strip("/")), None)
    if row is None:
        raise CliError(f"{path} isn't among the secrets listed under {out['mount']}/{out['prefix']}")
    print(f"{out['mount']}/{row['path']}")
    for c in out["columns"]:
        cell = row["cells"][c["id"]]
        rule = out["rules"][cell["rule"]] if cell["rule"] is not None else None
        why = ("no rule matches" if rule is None and out["mode"] == "policies"
               else "from Vault" if rule is None
               else "; ".join(f'{s["policy"]}:{s["line"] or "?"} path "{s["path"]}" {s["capabilities"]}' for s in rule["sources"]))
        print(f"  {c['label']:<10} {'yes' if cell['ok'] else 'no ':<4} {why}")


# --------------------------------------------------------------------------- compare


def load_profile(args, settings) -> PolicyProfile | None:
    prof = None
    if args.profile:
        path = Path(args.profile).expanduser()
        if path.is_file():
            try:
                raw = yaml.safe_load(path.read_text())
            except yaml.YAMLError as e:
                raise CliError(f"{args.profile} isn't valid YAML or JSON: {e}") from e
            if isinstance(raw, dict) and "profiles" in raw:
                raw = raw["profiles"]
            if isinstance(raw, list):
                names = [p.get("name") for p in raw if isinstance(p, dict)]
                if args.profile_name in names:
                    raw = raw[names.index(args.profile_name)]
                elif len(raw) == 1 and not args.profile_name:
                    raw = raw[0]
                else:
                    raise CliError(f"{args.profile} holds {', '.join(map(str, names))}: pick one with --profile-name.")
            try:
                prof = PolicyProfile.model_validate({"name": path.stem, **(raw or {})})
            except (ValidationError, TypeError) as e:
                raise CliError(f"{args.profile} isn't a valid policy profile: {e}") from e
        else:
            prof = next((p for p in settings.policy_profiles if p.name == args.profile), None)
            if prof is None:
                raise CliError(f"No policy profile file or $LOCKSTEP_POLICY_PROFILES entry named {args.profile!r}.")
    if args.map or args.rewrite:
        prof = prof.model_copy(deep=True) if prof else PolicyProfile(name="command line")
        try:
            for m in args.map:
                left, _, right = m.partition("=")
                prof.mappings.append(PolicyProfile.model_validate({"name": "x", "mappings": [{"left": left, "right": right}]}).mappings[0])
            for r in args.rewrite:
                find, sep, replace = r.partition("=")
                if not sep or not find:
                    raise CliError(f"--rewrite needs FIND=REPLACE, got {r!r}")
                prof.rewrites.append(PolicyProfile.model_validate({"name": "x", "rewrites": [{"find": find, "replace": replace}]}).rewrites[0])
        except ValidationError as e:
            raise CliError(f"--map: {e.errors()[0]['msg']}") from e
    return prof


async def run_compare_cli(args) -> int:
    from .connect import resolve_targets
    settings = cli_settings(args)
    profile = load_profile(args, settings)
    targets = resolve_targets(args)
    lconn, rconn = await connect_both(targets, settings, {w: default_name(targets[w].addr) for w in SIDES})
    try:
        async with client_for(lconn, settings) as lv, client_for(rconn, settings) as rv:
            out = await run_compare(lv, rv, profile)
    except VaultError as e:
        raise CliError(f"Vault: {e}") from e
    finally:
        await asyncio.gather(revoke(lconn, settings), revoke(rconn, settings))

    for side in ("left", "right"):
        if out[side].error:
            raise CliError(f"{side}: {out[side].error}")
    return _report_pairs(out, args)


def _report_pairs(out: dict, args, label: dict[str, str] | None = None, notes: dict[str, str] | None = None) -> int:
    if args.json:
        print(json.dumps({**out, "left": out["left"].model_dump(), "right": out["right"].model_dump(),
                          "pairs": [p.model_dump() for p in out["pairs"]]}, indent=2, ensure_ascii=False))
    else:
        label = label or {"equal": "equal", "different": "different", "left_only": "left only",
                          "right_only": "right only", "error": "error"}
        width = max(11, *(len(v) for v in label.values()))
        for p in out["pairs"]:
            if p.status == "equal" and not args.show_equal:
                continue
            name = p.left if p.left == p.right or not p.right else p.right if not p.left else f"{p.left} ⇄ {p.right}"
            extra = " (formatting differs)" if p.formatting else ""
            print(f"{label[p.status]:<{width}} {name}{extra}" + (f"  [{p.note}]" if p.note else "") + (notes or {}).get(p.right or p.left or "", ""))
            for r in p.rules:
                if r["change"] == "same":
                    continue
                caps = lambda c: "—" if c is None else "[" + ", ".join(c) + "]"  # noqa: E731
                print(f"{'':<{width + 3}}path \"{r['path']}\"  {caps(r['left'])} → {caps(r['right'])}")
        s = out["summary"]
        print(f"\n{sum(s.values())} policies: " + ", ".join(f"{n} {label[k]}" for k, n in s.items() if n) + ".")
        for m in out["missing"]:
            print(f"Missing right: {m}")
        for w in out.get("warnings", []):
            print(f"Warning: {w}")
    s = out["summary"]
    return 1 if s["different"] or s["left_only"] or s["right_only"] or s["error"] else 0


POLICY_SUFFIXES = (".hcl", ".json")
MAX_POLICY_FILE = 256 * 1024


def read_policy_dir(path: str) -> tuple[dict[str, str | None], dict[str, str], list[str]]:
    """{name: text} from the .hcl and .json files under a directory, the read errors, and warnings."""
    root = Path(path).expanduser()
    if not root.is_dir():
        raise CliError(f"{path} isn't a directory.")
    texts: dict[str, str | None] = {}
    errors: dict[str, str] = {}
    where: dict[str, Path] = {}
    warnings = []
    for f in sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in POLICY_SUFFIXES):
        name = f.stem
        if name in where:
            raise CliError(f"Two files are policy {name!r}: {where[name].relative_to(root)} and {f.relative_to(root)}.")
        where[name] = f
        if f.stat().st_size > MAX_POLICY_FILE:
            texts[name], errors[name] = None, f"{f.relative_to(root)} is larger than 256 KB"
            continue
        try:
            texts[name] = f.read_text()
        except (OSError, UnicodeDecodeError) as e:
            texts[name], errors[name] = None, f"can't read {f.relative_to(root)}: {e}"
    if not texts:
        warnings.append(f"No .hcl or .json files under {path}.")
    return texts, errors, warnings


def read_policy_states(paths: list[str], namespace: str | None) -> tuple[dict[str, str | None], dict[str, str], list[str]]:
    """{name: text} of the vault_policy resources in OpenTofu state files (in this namespace), errors, warnings."""
    from .. import tofu
    texts: dict[str, str | None] = {}
    where: dict[str, str] = {}
    other = 0
    for path in paths:
        try:
            _, doc = tofu.load(path)
            objects = tofu.read_state(doc)
        except tofu.TofuError as e:
            raise CliError(f"{path}: {e}" if path not in str(e) else str(e)) from e
        for o in objects:
            if o.type != "vault_policy":
                continue
            # a resource without a namespace is in the provider's, which is the one we compare with
            if o.namespace and o.namespace.strip("/") != (namespace or "").strip("/"):
                other += 1
                continue
            name = str(o.values.get("name") or o.address)
            if name in where:
                raise CliError(f"Two states manage policy {name!r}: {where[name]} and {path}.")
            where[name] = path
            texts[name] = o.values.get("policy")
    warnings = []
    if other:
        warnings.append(f"{other} polic{'y' if other == 1 else 'ies'} in another namespace left out "
                        f"(--vault-namespace picks the namespace).")
    if not texts:
        warnings.append("No vault_policy resources in " + ", ".join(paths) + ".")
    errors = {n: "its text is only known after apply" for n, t in texts.items() if t is None}
    return texts, errors, warnings


async def run_diff_cli(args) -> int:
    from .connect import resolve_targets
    settings = cli_settings(args)
    profile = load_profile(args, settings) or PolicyProfile(name="command line")
    profile = profile.model_copy(update={"ignore": [*profile.ignore, *args.ignore]})
    t = resolve_targets(args, sides=("vault",))["vault"]
    if args.tofu_state:
        ftexts, ferrors, warnings = read_policy_states(args.tofu_state, t.namespace)
    else:
        ftexts, ferrors, warnings = read_policy_dir(args.dir)
    run_ = config_check.start(args, settings, host=default_name(t.addr), namespace=t.namespace, policies=True)
    missing: list[str] = []

    async def read():
        conn = await connect(t, settings, run_.name)
        try:
            async with client_for(conn, settings) as v:
                found = await read_all(v, "right", missing)
        except VaultError as e:
            raise CliError(f"Vault: {e}") from e
        finally:
            await revoke(conn, settings)
        if found[2].error:
            raise CliError(f"Vault: {found[2].error}")
        return found

    vault = await run_.compare(read)
    out = compare_sets((ftexts, ferrors, SidePolicies(count=len(ftexts))), vault, profile, missing)
    if args.files_only:
        out["pairs"] = [p for p in out["pairs"] if p.status != "right_only"]
        out["summary"]["right_only"] = 0
    out["warnings"] = warnings
    label = ({"equal": "in step", "different": "different", "left_only": "missing from Vault",
              "right_only": "unmanaged", "error": "error"} if args.tofu_state else
             {"equal": "equal", "different": "different", "left_only": "only in files",
              "right_only": "only in Vault", "error": "error"})
    check = config_report.Check(drift_result(out), run_.baseline, run_.waivers,
                                subject=config_report.POLICIES if args.tofu_state else config_report.POLICY_FILES)
    notes = {o["path"].removeprefix("policy:"): f"  (waived until {w.expires}: {w.reason})" for o in check.waived if (w := check.waiver(o))}
    notes |= {o["path"].removeprefix("policy:"): "  (in the baseline)" for o in check.accepted}
    _report_pairs(out, args, label, notes)
    for line in (*run_.notes, *check.summary_lines()):
        print(line, file=sys.stderr if args.json else sys.stdout)
    return run_.finish(check)


def drift_result(out: dict) -> configdrift.Result:
    """`policy diff`'s pairs as the drift reports have them: a policy is an object, a path in it a field."""
    status = {"left_only": "missing", "right_only": "unmanaged"}

    def caps(r: dict, side: str) -> str | None:
        if r[side] is None:
            return None
        return ", ".join(r[side]) + (f" {json.dumps(r[f'{side}_extra'], sort_keys=True, default=str)}" if r[f"{side}_extra"] else "")

    objects = []
    for p in out["pairs"]:
        o = {"kind": "policies", "path": f"policy:{p.right or p.left}", "status": status.get(p.status, p.status)}
        fields = [{"field": f'path "{r["path"]}"', "state": caps(r, "left"), "vault": caps(r, "right")}
                  for r in p.rules if r["change"] != "same"]
        objects.append(o | ({"reason": p.note} if p.status == "error" and p.note else {}) | ({"fields": fields} if fields else {}))
    return configdrift.Result(objects=sorted(objects, key=lambda o: o["path"]), missing=list(out["missing"]),
                              warnings=list(out.get("warnings", [])))


# --------------------------------------------------------------------------- review (OpenTofu plans)

async def run_review_cli(args) -> int:
    import os

    from .. import tofu
    from ..policy.review import VaultContext, fails, review
    from .review_report import format_for_path, render
    try:
        _, doc = tofu.load(args.plan)
        changes, meta = tofu.read_plan(doc)
    except tofu.TofuError as e:
        raise CliError(str(e) if args.plan in str(e) else f"{args.plan}: {e}") from e
    r = review(changes, meta)
    # Only when asked: $VAULT_ADDR alone (set for tofu itself) never turns the Vault part on
    if args.vault_addr or os.environ.get("LOCKSTEP_VAULT_ADDR"):
        from ..policy.review_vault import meaning_only
        from .connect import resolve_targets
        t = resolve_targets(args, sides=("vault",))["vault"]
        note = meaning_only(doc, t.namespace)
        if note:
            r.vault = VaultContext(addr=t.addr, namespace=t.namespace, product="", version=None, notes=[note])
        else:
            await _review_on_vault(r, changes, t, args)
    source = Path(args.plan).name
    targets = [(args.out, args.format)] if args.out or not args.outputs else []
    targets += [(o, format_for_path(o)) for o in args.outputs]
    for path, fmt in targets:
        text = render(r, fmt, args.fail_on, source)
        if not path:
            print(text, end="")
            continue
        try:
            Path(path).write_text(text)
        except OSError as e:
            raise CliError(f"can't write {path}: {e.strerror}") from e
    return 1 if fails(r, args.fail_on) else 0


async def _review_on_vault(r, changes, t, args) -> None:
    from ..policy.review_vault import add_vault_context
    settings = cli_settings(args)
    try:
        conn = await connect(t, settings, default_name(t.addr))
    except VaultError as e:
        raise CliError(f"Vault: {e}") from e
    try:
        async with client_for(conn, settings) as v:
            await add_vault_context(r, changes, v, addr=t.addr, namespace=t.namespace, mounts=args.mount,
                                    max_secrets=settings.max_tree_secrets)
    except VaultError as e:
        raise CliError(f"Vault: {e}") from e
    finally:
        await revoke(conn, settings)


# --------------------------------------------------------------------------- suggest, export


async def run_suggest_cli(args) -> int:
    from .connect import resolve_targets
    pattern = None
    if args.pattern:
        try:
            pattern = Path(args.pattern).read_text()
        except OSError as e:
            raise CliError(f"can't read {args.pattern}: {e.strerror}") from e
    settings = cli_settings(args)
    t = resolve_targets(args, sides=("vault",))["vault"]
    conn = await connect(t, settings, default_name(t.addr))
    try:
        async with client_for(conn, settings) as v:
            try:
                out = await run_suggest(v, args.mount, args.prefix, pattern, settings.max_tree_secrets)
            except ValueError as e:
                raise CliError(f"--pattern {e}") from e
            except VaultError as e:
                raise CliError(f"Vault: {e}") from e
            existing = None
            if args.bundle:
                try:
                    existing = await v.policy_names()
                except VaultError:
                    pass  # can't tell which exist: no import blocks
    finally:
        await revoke(conn, settings)
    sugg = [x for x in out["suggestions"] if not args.only or x.name in args.only]
    if args.json:
        print(json.dumps({**out, "suggestions": [x.model_dump() for x in sugg],
                          "profile": out["profile"].model_dump() if out["profile"] else None}, indent=2))
    else:
        print(f"Layout: {out['layout']}  ({out['secrets']} secrets)")
        for w in out["why"] + out["notes"]:
            print(f"  {w}")
        print()
        for x in sugg:
            print(f"--- {x.name}" + (f": {x.description}" if x.description else ""))
            print(x.hcl)
    if args.profile_out and out["profile"]:
        Path(args.profile_out).write_text(json.dumps(out["profile"].model_dump(), indent=2) + "\n")
        print(f"Policy profile written to {args.profile_out} (use it with `lockstep policy compare --profile`).")
    if args.bundle:
        _write_bundle(args, [BundlePolicy(name=x.name, text=x.hcl) for x in sugg], existing, conn.name)
    return 0


def run_export_cli(args) -> int:
    from ..policy.hcl import PolicyParseError, parse_policy
    policies = []
    for f in args.files:
        path = Path(f)
        try:
            text = path.read_text()
            parse_policy(text, path.stem)
            policies.append(BundlePolicy(name=path.stem, text=text))
        except OSError as e:
            raise CliError(f"can't read {f}: {e.strerror}") from e
        except PolicyParseError as e:
            raise CliError(f"{f} can't be parsed: {e}") from e
        except ValidationError as e:
            raise CliError(f"{f}: the file name isn't a valid policy name ({e.errors()[0]['msg']})") from e
    _write_bundle(args, policies)
    return 0


def _write_zip(args, data: bytes) -> None:
    if args.bundle == "-":
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        return
    try:
        Path(args.bundle).expanduser().write_bytes(data)
    except OSError as e:
        raise CliError(f"can't write {args.bundle}: {e.strerror or e}") from e


def _check_bundle_out(args) -> None:
    if args.bundle == "-" and sys.stdout.isatty():
        raise CliError("--bundle - writes a zip: send it to a file or a pipe")


def _emit_plan(args, plan, source, target=None) -> None:
    from ..api.promotion import bundle_of
    from .transfer import _ver
    data = bundle_of(plan, _ver(), source, target)
    _write_zip(args, data)
    nd = len(plan.deletes.policies) + len(plan.deletes.roles)
    print(f"Wrote {len(plan.policies)} polic{'y' if len(plan.policies) == 1 else 'ies'}, "
          f"{len(plan.roles)} role{'' if len(plan.roles) == 1 else 's'}, "
          f"{nd} delete{'' if nd == 1 else 's'} to {'standard output' if args.bundle == '-' else args.bundle}.",
          file=sys.stderr)
    for n in plan.notes:
        print(n, file=sys.stderr)


async def run_export_vault_cli(args) -> int:
    from ..api.promotion import read_export
    from ..codify import CodifyError
    from .connect import resolve_targets
    if args.tf_tool:
        raise CliError("--terraform and --opentofu need policy files: they aren't added when reading a Vault.")
    _check_bundle_out(args)
    settings = cli_settings(args)
    t = resolve_targets(args, sides=("vault",))["vault"]
    conn = await connect(t, settings, default_name(t.addr))
    try:
        async with client_for(conn, settings) as v:
            plan = await read_export(v)
    except CodifyError as e:
        raise CliError(str(e)) from e
    except VaultError as e:
        raise CliError(f"Vault: {e}") from e
    finally:
        await revoke(conn, settings)
    if plan.empty:
        print("Nothing to export.", file=sys.stderr)
        return 3
    _emit_plan(args, plan, conn)
    return 0


async def run_promote_cli(args) -> int:
    from ..api.promotion import read_promotion
    from ..codify import CodifyError
    from .connect import resolve_targets
    mounts = {}
    for m in args.map_mount:
        src, sep, dst = m.partition("=")
        if not sep or not src.strip("/") or not dst.strip("/"):
            raise CliError(f"--map-mount needs SRC=DST, got {m!r}")
        mounts[src.strip("/")] = dst.strip("/")
    _check_bundle_out(args)
    settings = cli_settings(args)
    profile = load_profile(args, settings)
    targets = resolve_targets(args)
    lconn, rconn = await connect_both(targets, settings, {w: default_name(targets[w].addr) for w in SIDES})
    try:
        async with client_for(lconn, settings) as lv, client_for(rconn, settings) as rv:
            plan = await read_promotion(lv, rv, profile, roles=not args.no_roles, mounts=mounts,
                                        deletes=args.deletes)
    except CodifyError as e:
        raise CliError(str(e)) from e
    except VaultError as e:
        raise CliError(f"Vault: {e}") from e
    finally:
        await asyncio.gather(revoke(lconn, settings), revoke(rconn, settings))
    if plan.empty:
        print("Nothing to promote.", file=sys.stderr)
        for n in plan.notes:
            print(n, file=sys.stderr)
        return 3
    _emit_plan(args, plan, lconn, rconn)
    return 0

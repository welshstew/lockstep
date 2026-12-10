"""A plan review, checked against a live Vault (`lockstep policy review --vault-addr`).

Read-only: policies, auth mounts and roles, identity groups, KV v2 mounts and secret names. Never a
secret's value. What the token can't read becomes a note on the review, not a failure; any other
Vault error is raised for the caller to report.
"""

from __future__ import annotations

from ..api.roles import scan_grants
from ..tofu import TofuChange, provider_namespace, vault_providers
from ..vault import TreeResult, VaultClient, VaultError
from .acl import behaviour_for
from .explain import COLUMNS, explain
from .hcl import PolicyParseError, parse_policy
from .review import Review, SecretEffect, VaultContext, _glob, granted

MAX_MOUNTS = 10
MAX_EXAMPLES = 10

COVERAGE = ("who's affected covers Kubernetes, JWT/OIDC and AppRole roles and identity groups; userpass users, "
            "LDAP groups, token roles and entities in Vault aren't looked up")


def _same(ns: str | None, connection: str | None) -> bool:
    """A resource without a namespace uses the provider's, which is the connection's."""
    return not ns or (ns.strip("/") == (connection or "").strip("/"))


def meaning_only(doc: dict, namespace: str | None) -> str | None:
    """Why a plan can't be matched to one Vault connection (a note for the review), or None."""
    n, pns = vault_providers(doc), provider_namespace(doc)
    if n > 1:
        return (f"this plan configures {n} Vault providers (aliases), so there's no telling which resources are for "
                "this Vault: meaning only")
    if pns == "?":
        return ("the plan's vault provider sets its namespace from an expression, so it can't be matched with the "
                "connection's namespace: meaning only")
    if pns is not None and pns != (namespace or "").strip("/"):
        return (f"the plan's vault provider uses the provider's namespace {pns}, not "
                f"{namespace or 'the root namespace'} (the connection's): meaning only")
    return None


async def add_vault_context(r: Review, changes: list[TofuChange], v: VaultClient, *, addr: str,
                            namespace: str | None, mounts: list[str], max_secrets: int) -> None:
    """Fill in who holds each changed policy, policies that won't exist, and the Vault's notes."""
    product, version = await v.server_info()
    r.vault = VaultContext(addr=addr, namespace=namespace, product=product, version=version, notes=[])
    notes = r.vault.notes  # the model's own list (pydantic copies what it's given)
    for c in changes:
        if not _same(c.namespace, namespace):
            notes.append(f"{c.address}: in namespace {c.namespace}, not {namespace or 'the root namespace'}: "
                         "meaning only")
    scope = [c for c in changes if _same(c.namespace, namespace)]
    await _holders(r, scope, v, namespace, notes)
    await _missing(r, scope, v, namespace, notes)
    await _secrets(r, scope, v, namespace, mounts, max_secrets, notes, product, version)
    notes.append(COVERAGE)


async def _holders(r: Review, scope: list[TofuChange], v: VaultClient, namespace: str | None,
                   notes: list[str]) -> None:
    try:
        scan = await scan_grants(v)
    except VaultError as e:
        if not e.denied:
            raise
        notes.append("can't list auth methods (read on sys/auth): holders in Vault aren't shown")
        scan = None
    if r.vault is not None:
        r.vault.holders_complete = scan is not None and not scan.unreadable and not scan.groups_missing
    in_vault: dict[str, list[str]] = {}
    if scan is not None:
        for m, _, n, pols in scan.roles:
            for p in pols:
                in_vault.setdefault(p, []).append(f"auth/{m}/role/{n}")
        for g, pols in scan.groups.items():
            for p in pols:
                in_vault.setdefault(p, []).append(f"identity/group/{g}")
        notes += [f"auth/{m}: can't list its roles" for m in scan.unreadable]
        notes += [f"identity groups: can't read {x}" for x in scan.groups_missing]
    touched = {c.key for c in scope}  # the plan's version of these wins over Vault's
    for p in r.policies:
        if not _same(p.namespace, namespace):
            continue
        if p.name == "default":
            p.granted_by = ["every token"]
            continue
        mine = sorted(f"{c.key} (this plan)" for c in scope if p.name in granted(c))
        p.granted_by = mine + sorted(h for h in in_vault.get(p.name, []) if h not in touched)


async def _missing(r: Review, scope: list[TofuChange], v: VaultClient, namespace: str | None,
                   notes: list[str]) -> None:
    try:
        existing = set(await v.policy_names())
    except VaultError as e:
        if not e.denied:
            raise
        notes.append("can't list policies (list on sys/policies/acl): policies that won't exist aren't checked")
        return
    mine = [p for p in r.policies if _same(p.namespace, namespace)]
    planned = {p.name for p in mine if not p.deleted}  # created or updated: apply writes them
    deleted = {p.name for p in mine if p.deleted}
    found = []
    for c in scope:
        for p in sorted(granted(c) - {"default", "root"}):
            if p in deleted or (p not in existing and p not in planned):
                found.append(f"{c.key} names {p}, which won't exist after this plan")
    if found:  # these include the offline "still names … which this plan deletes" ones, in scope
        keys = {c.key for c in scope}
        r.findings = [f for f in r.findings
                      if not (f.endswith("which this plan deletes") and f.split(" still names ", 1)[0] in keys)] + found


def _touches(path: str, mount: str) -> bool:
    return (path.startswith(f"{mount}/") or bool(_glob(path).fullmatch(f"{mount}/data/x"))
            or bool(_glob(path).fullmatch(f"{mount}/metadata/x")))


async def _kv2(v: VaultClient, mounts: list[str], notes: list[str]) -> list[str] | None:
    """The given mounts that are KV v2 (a note for the others), or every KV v2 mount when none given."""
    if not mounts:
        try:
            return [m.path for m in (await v.list_kv2_mounts())[0]]
        except VaultError as e:
            if not e.denied:
                raise
            notes.append("can't list secrets engines: give --mount to count secrets")
            return None
    out = []
    for m in dict.fromkeys(x.strip("/") for x in mounts):
        try:
            ok = await v.describe_mount(m) is not None
        except VaultError as e:
            if not e.denied and e.status not in (400, 404):
                raise
            ok = False
        if ok:
            out.append(m)
        else:
            notes.append(f"{m} isn't a KV v2 mount this token can see: its secrets aren't counted")
    return out


async def _secrets(r: Review, scope: list[TofuChange], v: VaultClient, namespace: str | None, mounts: list[str],
                   max_secrets: int,
                   notes: list[str], product: str, version: str | None) -> None:
    """For each policy whose access changes, the secrets whose Explain answers change."""
    todo = [p for p in r.policies if p.kind in ("widens", "narrows", "mixed") and _same(p.namespace, namespace)]
    if not todo:
        return
    kv2 = await _kv2(v, mounts, notes)
    if not kv2:
        return
    behaviour = behaviour_for(version, product)
    texts_of = {c.address: tuple(str((o.values.get("policy") if o else "") or "") for o in (c.before, c.after))
                for c in scope if c.type == "vault_policy"}
    trees: dict[str, TreeResult] = {}
    for p in todo:
        paths = [rule["path"] for rule in p.rules]
        hit = kv2 if mounts else [m for m in kv2 if any(_touches(x, m) for x in paths)]
        if len(hit) > MAX_MOUNTS:
            notes.append(f"{p.name}: touches {len(hit)} KV v2 mounts; secrets are counted on the first {MAX_MOUNTS}")
            hit = hit[:MAX_MOUNTS]
        texts = texts_of.get(p.address)
        if texts is None:
            continue
        for m in hit:
            if m not in trees:
                trees[m] = await v.kv_tree(m, "", max_secrets=max_secrets)
                if trees[m].truncated:
                    notes.append(f"{m}: more than {max_secrets} secrets, so the list was cut short: counts are "
                                 "at least these")
                if trees[m].denied:
                    notes.append(f"{m}: can't list {len(trees[m].denied)} folder(s): their secrets aren't counted")
            p.secrets += _effects(texts, m, trees[m], behaviour)


def _effects(texts: tuple[str, str], mount: str, tree: TreeResult, behaviour) -> list[SecretEffect]:
    def cells(text: str) -> dict[str, dict[str, bool]]:
        if not text.strip():
            return {s: {c: False for c, *_ in COLUMNS} for s in tree.secrets}
        out = explain([parse_policy(text, "review")], mount, tree.secrets, behaviour)
        return {row["path"]: {c: row["cells"][c]["ok"] for c in row["cells"]} for row in out["rows"]}

    try:
        before, after = cells(texts[0]), cells(texts[1])
    except PolicyParseError:
        return []
    effects = []
    for col, label, *_ in COLUMNS:
        gained = sorted(s for s in tree.secrets if after[s][col] and not before[s][col])
        lost = sorted(s for s in tree.secrets if before[s][col] and not after[s][col])
        if gained or lost:
            effects.append(SecretEffect(mount=mount, column=col, label=label, gained=len(gained), lost=len(lost),
                                        examples=(gained + lost)[:MAX_EXAMPLES], at_least=tree.truncated))
    return effects

"""Codify: a live Vault's structure as OpenTofu (or Terraform) that adopts it without changes.

`read()` reads one Vault, read-only; `generate()` turns what it read into files: one .tf per area, an
`import` block for every object, and a README. The bar for every resource type here is a first
`tofu plan` that imports and changes nothing (scripts/codify-check.sh checks it against real Vaults).
What can't meet it is left out, and the README says so.

Covered: secrets engine mounts, auth methods (with JWT/OIDC and Kubernetes configuration), ACL
policies, Kubernetes, JWT/OIDC and AppRole auth roles, PKI roles, database connections and dynamic
roles, Transit keys, and system settings: password policies, rate-limit and lease-count quotas,
audit devices, and identity groups.

Secrets: Vault doesn't return a database password, an OIDC client secret or a Kubernetes reviewer
token. Each becomes a pair of variables feeding the provider's write-only arguments: left null, Vault
keeps the secret it has. Write-only arguments need OpenTofu or Terraform 1.11. No value Vault does
return that could hold a secret is ever written to a file.

Namespaces (Vault Enterprise, OpenBao): the provider block names the namespace codified from.
`read_spaces()` reads the namespaces below too, and `codify_spaces()` gives each a folder of its path
with the provider set to that namespace, its own state, and a `vault_namespace` in the parent that
adopts it. Importing a resource into a namespace goes through the provider's namespace, so one
configuration can't adopt several namespaces at once. Codified from a namespace below the root, a
`namespace-path/` folder adopts it and each namespace above it, with a provider for each level: on
a new Vault it's applied first, and it's left out where another configuration owns those namespaces.

Userpass users (the `users` kind, only when asked for): Vault never returns a password, and the
provider needs one for every user and sends it with any change to the user. So each user gets a
password variable without a default: adopting changes nothing, but a later change to a user sets
the password given. The README says so.

See docs/proposals/opentofu-state-and-codify.md.
"""

from __future__ import annotations

import asyncio
import io
import json
import re
import time
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .policy.compare import _regex
from .policy.roles import TF_RESOURCE, TOKEN_FIELDS, kind_of, normalise, normalise_fields, seconds
from .vault import VaultClient, VaultError, _q

KINDS = ("mounts", "auth", "policies", "roles", "pki", "database", "transit", "system", "users")
DEFAULT_KINDS = frozenset(KINDS) - {"users"}  # userpass users only when asked for: see the passwords above
PROVIDER = "~> 5.10"
TOOL_VERSION = ">= 1.11.0"  # write-only arguments, ephemeral variables
MAX_NAMES = 5000
MAX_NAMESPACES = 200

# Mounts every Vault has, and that nothing may disable
SYSTEM_TYPES = {"system", "identity", "cubbyhole", "token", "agent_registry", "ns_system", "ns_identity",
                "ns_cubbyhole", "ns_token"}
BUILT_IN_POLICIES = {"root", "default", "default-ceiling"}


class CodifyError(Exception):
    """Can't codify this Vault (the message says why)."""


# --------------------------------------------------------------------------- reading


@dataclass
class Source:
    """What was read from Vault, unprocessed. Keys of the object maps are (mount, name)."""

    mounts: dict[str, dict] = field(default_factory=dict)
    auth: dict[str, dict] = field(default_factory=dict)
    auth_tune: dict[str, dict] = field(default_factory=dict)
    auth_config: dict[str, dict] = field(default_factory=dict)
    policies: dict[str, str] = field(default_factory=dict)
    roles: dict[tuple[str, str], dict] = field(default_factory=dict)
    pki: dict[tuple[str, str], dict] = field(default_factory=dict)
    connections: dict[tuple[str, str], dict] = field(default_factory=dict)
    database: dict[tuple[str, str], dict] = field(default_factory=dict)
    transit: dict[tuple[str, str], dict] = field(default_factory=dict)
    system: dict[str, dict] = field(default_factory=dict)  # by path: "sys/quotas/rate-limit/api", "identity/group/ops"
    users: dict[tuple[str, str], dict] = field(default_factory=dict)  # userpass: (mount, username)
    missing: list[str] = field(default_factory=list)


def _path(*parts: str) -> str:
    return "/".join("/".join(_q(s) for s in p.strip("/").split("/")) for p in parts)


async def read(v: VaultClient, kinds: set[str] | None = None) -> Source:
    want = kinds or set(DEFAULT_KINDS)
    s = Source()
    sem = asyncio.Semaphore(16)

    async def call(method: str, path: str, what: str) -> dict | None:
        async with sem:
            try:
                return (await v.request(method, path)).get("data")
            except VaultError as e:
                if e.denied:
                    s.missing.append(what)
                    return None
                if e.status in (404, 405) or (e.status == 400 and "root namespace" in e.message):
                    return None  # audit devices and quotas are only in the root namespace
                raise

    async def settings(base: str, shown: str) -> None:
        async def one(n: str) -> None:
            d = await call("GET", f"{base}/{_path(n)}", f"read on {base}/*")
            if d is not None:
                s.system[f"{shown}/{n}"] = d
        await asyncio.gather(*(one(n) for n in await names(base)))

    async def audit() -> None:
        for p, d in (await call("GET", "sys/audit", "read on sys/audit") or {}).items():
            if isinstance(d, dict) and d.get("type"):
                s.system[f"sys/audit/{p.strip('/')}"] = d

    async def names(path: str) -> list[str]:
        data = await call("LIST", path, f"list on {path}")
        out = [n for n in (data or {}).get("keys") or [] if not n.endswith("/")]
        if len(out) > MAX_NAMES:
            raise CodifyError(f"{path} lists {len(out)} objects, more than the {MAX_NAMES} Lockstep codifies at once")
        return out

    async def each(base: str, into: dict[tuple[str, str], dict], mount: str) -> None:
        async def one(n: str) -> None:
            d = await call("GET", f"{base}/{_path(n)}", f"read on {base}/*")
            if d is not None:
                into[(mount, n)] = d
        await asyncio.gather(*(one(n) for n in await names(base)))

    mounts = await call("GET", "sys/mounts", "read on sys/mounts")
    auth = await call("GET", "sys/auth", "read on sys/auth")
    if mounts is None or auth is None:
        raise CodifyError("codifying needs read on sys/mounts and sys/auth")
    s.mounts = {p.strip("/"): m for p, m in mounts.items() if m.get("type") not in SYSTEM_TYPES}
    s.auth = {p.strip("/"): m for p, m in auth.items() if m.get("type") not in SYSTEM_TYPES}

    jobs = []
    for p, m in s.mounts.items():
        t = m.get("type")
        if t == "pki" and "pki" in want:
            jobs.append(each(f"{_path(p)}/roles", s.pki, p))
        elif t == "database" and "database" in want:
            jobs += [each(f"{_path(p)}/config", s.connections, p), each(f"{_path(p)}/roles", s.database, p)]
        elif t == "transit" and "transit" in want:
            jobs.append(each(f"{_path(p)}/keys", s.transit, p))

    async def auth_details(p: str, t: str) -> None:
        tune = await call("GET", f"sys/auth/{_path(p)}/tune", f"read on sys/auth/{p}/tune")
        if tune is not None:
            s.auth_tune[p] = tune
        if t in ("jwt", "oidc", "kubernetes"):
            config = await call("GET", f"auth/{_path(p)}/config", f"read on auth/{p}/config")
            if config is not None:
                s.auth_config[p] = config

    async def policies() -> None:
        async def one(n: str) -> None:
            d = await call("GET", f"sys/policies/acl/{_path(n)}", "read on sys/policies/acl/*")
            if d is not None and d.get("policy"):
                s.policies[n] = d["policy"]
        await asyncio.gather(*(one(n) for n in await names("sys/policies/acl") if n not in BUILT_IN_POLICIES))

    for p, m in s.auth.items():
        t = m.get("type") or ""
        if "auth" in want:
            jobs.append(auth_details(p, t))
        if kind_of(t) and "roles" in want:
            jobs.append(each(f"auth/{_path(p)}/role", s.roles, p))
        if t == "userpass" and "users" in want:
            jobs.append(each(f"auth/{_path(p)}/users", s.users, p))
    if "policies" in want:
        jobs.append(policies())
    if "system" in want:
        jobs += [audit(), settings("identity/group/name", "identity/group"),
                 *(settings(p, p) for p in ("sys/policies/password", "sys/quotas/rate-limit", "sys/quotas/lease-count"))]
    await asyncio.gather(*jobs)
    s.missing = sorted(set(s.missing))
    return s


@dataclass
class Space:
    """One namespace and what was read from it. Paths are relative to the namespace codified from."""

    path: str = ""  # "" for that namespace, "team-a", "team-a/apps"
    namespace: str | None = None  # in full, as the provider takes it
    source: Source | None = None  # None: couldn't be read
    children: dict[str, dict] = field(default_factory=dict)  # direct child name -> its custom metadata
    missing: list[str] = field(default_factory=list)
    # The namespace codified from, when below the root, and each one above it, from the top:
    # (full path, custom metadata, or None where it couldn't be read)
    parents: list[tuple[str, dict | None]] = field(default_factory=list)


def _join(*parts: str | None) -> str:
    return "/".join(p.strip("/") for p in parts if p and p.strip("/"))


async def read_spaces(v: VaultClient, open_namespace: Callable[[str], VaultClient], kinds: set[str] | None = None, *,
                      base: str | None = None, children: bool = False, ignore: list[str] | None = None) -> list[Space]:
    """The namespace `v` is in (`base`), and with `children` every namespace below it, parents first.
    `open_namespace(full path)` gives a client for one. Namespaces `ignore` names (`sys/namespaces/team-c`)
    aren't read. A child that can't be read is noted in `missing`; the namespace codified from must be."""
    ignored = ignorer(ignore or [])
    out: list[Space] = []

    async def visit(path: str, client: VaultClient) -> None:
        space = Space(path=path, namespace=_join(base, path) or None)
        out.append(space)
        try:
            space.source = await read(client, kinds)
        except CodifyError:
            if not path:
                raise
            space.missing.append("read on sys/mounts and sys/auth")
            return
        except VaultError as e:
            if not path or not e.denied:
                raise
            space.missing.append(e.message)
            return
        if not children:
            return
        try:
            data = (await client.request("LIST", "sys/namespaces")).get("data") or {}
        except VaultError as e:
            if e.denied:
                space.missing.append("list on sys/namespaces")
            elif e.status not in (400, 404, 405):  # 404: none, or a Vault without namespaces
                raise
            return
        info = data.get("key_info") or {}
        for key in sorted(data.get("keys") or []):
            name = key.strip("/")
            if ignored(f"sys/namespaces/{_join(path, name)}"):
                continue
            space.children[name] = dict((info.get(key) or {}).get("custom_metadata") or {})
            if len(out) >= MAX_NAMESPACES:
                raise CodifyError(f"more than {MAX_NAMESPACES} namespaces: leave some out (sys/namespaces/…)")
            async with open_namespace(_join(base, path, name)) as child:
                await visit(_join(path, name), child)

    await visit("", v)
    out[0].parents = await _read_parents(base or "", open_namespace)
    return out


async def _read_parents(base: str, open_namespace: Callable[[str], VaultClient]) -> list[tuple[str, dict | None]]:
    """Each namespace on the way down to `base`, and its custom metadata where the token can read it
    (a token from inside a namespace usually can't see the ones above)."""
    parts = [p for p in base.split("/") if p]
    out: list[tuple[str, dict | None]] = []
    for i, name in enumerate(parts):
        meta: dict | None = None
        try:
            async with open_namespace("/".join(parts[:i])) as up:
                meta = dict(((await up.request("GET", f"sys/namespaces/{_path(name)}")).get("data") or {}).get("custom_metadata") or {})
        except VaultError:
            pass
        out.append(("/".join(parts[: i + 1]), meta))
    return out


# --------------------------------------------------------------------------- HCL


class Ref(str):
    """An HCL expression, written as it is, and the value it comes to (None: not known)."""

    value: str | None

    def __new__(cls, expression: str, value: str | None = None) -> Ref:
        self = super().__new__(cls, expression)
        self.value = value
        return self


def literal(v: Any) -> str:
    if isinstance(v, Ref):
        return str(v)
    if isinstance(v, str):
        return _string(v)
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(literal(x) for x in v) + "]"
    return json.dumps(v)


def _string(s: str) -> str:
    # JSON's escapes are HCL's, except that HCL has no \b or \f; ${ and %{ start a template
    out = json.dumps(s, ensure_ascii=False).replace("\\b", "\\u0008").replace("\\f", "\\u000c")
    return out.replace("${", "$${").replace("%{", "%%{")


def text(s: str) -> str:
    """Multi-line text as a heredoc, exact to the byte; a quoted string where a heredoc can't be."""
    if "\r" in s or not s.strip() or any(ord(c) < 32 and c not in "\n\t" for c in s):
        return _string(s)
    end = "EOT"
    while any(line.strip() == end for line in s.split("\n")):
        end += "_"
    body = s.replace("${", "$${").replace("%{", "%%{")
    if s.endswith("\n"):
        return f"<<{end}\n{body}{end}"
    return f"chomp(<<{end}\n{body}\n{end}\n  )"


Attrs = list[tuple[str, Any]]


@dataclass
class Block:
    """A nested block: `tune { … }`."""

    attrs: Attrs


class Text(str):
    """Text to write as a heredoc."""


def _body(attrs: Attrs, pad: str = "  ") -> str:
    """Attributes as `tofu fmt` writes them: the = of neighbouring one-line attributes lined up."""
    out: list[str] = []
    run: list[tuple[str, str]] = []

    def flush() -> None:
        width = max((len(k) for k, _ in run), default=0)
        out.extend(f"{pad}{k.ljust(width)} = {v}" for k, v in run)
        run.clear()

    for k, v in attrs:
        if isinstance(v, Block):
            flush()
            out += ["", f"{pad}{k} {{", _body(v.attrs, pad + "  "), f"{pad}}}"]
        elif isinstance(v, dict):
            flush()
            width = max(len(literal(str(x))) for x in v)
            out += [f"{pad}{k} = {{", *(f"{pad}  {literal(str(x)).ljust(width)} = {literal(y)}" for x, y in v.items()),
                    f"{pad}}}"]
        else:
            value = text(v) if isinstance(v, Text) else literal(v)
            if value.startswith("<<"):  # a heredoc lines up with the attributes above it
                run.append((k, value))
                flush()
            elif "\n" in value:
                flush()
                out.append(f"{pad}{k} = {value}")
            else:
                run.append((k, value))
    flush()
    return "\n".join(out)


def _cidr(x: str) -> str:
    return x if "/" in x else f"{x}/{128 if ':' in x else 32}"


def _tf_name(s: str) -> str:
    n = re.sub(r"[^a-z0-9_]+", "_", s.lower()).strip("_") or "x"
    return n if n[0].isalpha() or n[0] == "_" else f"_{n}"


# --------------------------------------------------------------------------- the objects

# PKI role fields: what the provider assumes when a field is left out. Anything else is written.
_PKI: dict[str, Any] = {
    "issuer_ref": "default", "ttl": "0", "max_ttl": "0", "allow_localhost": True, "allowed_domains": [],
    "allowed_domains_template": False, "allow_bare_domains": False, "allow_subdomains": False,
    "allow_glob_domains": False, "allow_any_name": False, "allow_wildcard_certificates": True,
    "enforce_hostnames": True, "allow_ip_sans": True, "allowed_uri_sans": [], "allowed_uri_sans_template": False,
    "allowed_other_sans": [], "allowed_serial_numbers": [], "allowed_user_ids": [], "server_flag": True,
    "client_flag": True, "code_signing_flag": False, "email_protection_flag": False, "key_type": "rsa",
    "key_bits": 2048, "signature_bits": None, "use_pss": False, "key_usage": None, "ext_key_usage": [],
    "ext_key_usage_oids": [], "use_csr_common_name": True, "use_csr_sans": True, "ou": [], "organization": [],
    "country": [], "locality": [], "province": [], "street_address": [], "postal_code": [],
    "generate_lease": False, "no_store": False, "require_cn": True, "policy_identifiers": [],
    "basic_constraints_valid_for_non_ca": False, "not_before_duration": "30s", "not_after": "",
    "cn_validations": ["email", "hostname"], "serial_number_source": "json-csr",
}
_TRANSIT: dict[str, Any] = {
    "type": "aes256-gcm96", "derived": False, "convergent_encryption": False, "exportable": False,
    "allow_plaintext_backup": False, "deletion_allowed": False, "auto_rotate_period": 0,
    "min_decryption_version": 1, "min_encryption_version": 0, "key_size": 0, "parameter_set": "",
    "hybrid_key_type_pqc": "", "hybrid_key_type_ec": "",
}
JWT_FIELDS = ("oidc_discovery_url", "oidc_discovery_ca_pem", "oidc_client_id", "oidc_response_mode", "oidc_response_types",
              "jwks_url", "jwks_ca_pem", "jwt_validation_pubkeys", "jwt_supported_algs", "bound_issuer", "default_role",
              "provider_config")
# Database plugins: the block their connection goes in. Each has password_wo.
_PLUGINS = {"postgresql-database-plugin": "postgresql", "mysql-database-plugin": "mysql",
            "mysql-aurora-database-plugin": "mysql_aurora", "mysql-rds-database-plugin": "mysql_rds",
            "mysql-legacy-database-plugin": "mysql_legacy", "mssql-database-plugin": "mssql",
            "mongodb-database-plugin": "mongodb"}
_CONNECTION = ("username", "max_open_connections", "max_idle_connections", "max_connection_lifetime",
               "username_template", "auth_type", "disable_escaping", "password_authentication", "contained_db",
               "write_concern")
_KNOWN_DETAILS = {"connection_url", *_CONNECTION}


def inline_password(url: str) -> bool:
    """Whether a connection URL or string holds its password, rather than {{password}}."""
    rest = re.sub(r"\{\{\s*password\s*\}\}", "", url, flags=re.IGNORECASE)
    if re.search(r"(password|passwd|pwd)\s*=\s*[^;&\s]", rest, re.IGNORECASE):
        return True
    return rest == url and ":" in url.split("://", 1)[-1].rpartition("@")[0]


_PLACEHOLDER = re.compile(r"\{\{\s*\w+\s*\}\}")
_SQL_SECRET = re.compile(
    r"""(\b(?:password|passwd|pwd|identified\s+by)\b\s*=?\s*N?)('(?:[^']|'')+'|"[^"]+")"""  # quoted
    r"""|(\b(?:password|passwd|pwd)\b\s*=\s*)([^\s;'",)]+)""",  # unquoted, after =
    re.IGNORECASE)


def redact_sql(sql: str) -> str:
    """A database statement with any password written into it replaced by …: what {{password}}
    stands in for is left as it is."""
    def one(m: re.Match) -> str:
        head, value = (m[1], m[2]) if m[1] is not None else (m[3], m[4])
        quote = value[0] if value[0] in "'\"" else ""
        inner = value[1:-1] if quote else value
        return m[0] if _PLACEHOLDER.fullmatch(inner.strip()) else f"{head}{quote}…{quote}"
    return _SQL_SECRET.sub(one, sql)


def redact_statements(v: Any) -> Any:
    """A list of statements, each through redact_sql; anything else as it is."""
    return [redact_sql(x) if isinstance(x, str) else x for x in v] if isinstance(v, list) else v


_TUNE_LISTS = ("audit_non_hmac_request_keys", "audit_non_hmac_response_keys", "passthrough_request_headers",
               "allowed_response_headers")

# An audit device's options, besides those that may hold credentials (an HTTP device's headers)
AUDIT_OPTIONS = ("file_path", "path", "mode", "format", "prefix", "log_raw", "hmac_accessor", "elide_list_responses", "filter",
                 "fallback", "exclude", "facility", "tag", "address", "socket_type", "write_timeout")
# Quota fields, and the provider's default for each
QUOTA_FIELDS: dict[str, Any] = {"rate": None, "max_leases": None, "path": "", "role": "", "interval": 1, "block_interval": 0,
                                "group_by": "ip", "secondary_rate": 0}

# What of each engine or method this doesn't cover, for the README
_ENGINE_REST = {"kv": "its secrets, and KV settings such as versions kept",
                "pki": "issuers, keys, and URL, CRL and ACME settings", "database": "static roles"}
_AUTH_REST = {"jwt": "", "oidc": "", "kubernetes": "", "approle": "secret IDs",
              "userpass": "its users (asked for separately, as Userpass users)"}


@dataclass
class Resource:
    kind: str
    path: str  # as people write it: "pki/roles/web", "auth/jwt", "policy:payments"
    type: str
    name: str
    import_id: str
    attrs: Attrs
    protect: bool = False  # prevent_destroy: destroying it loses data
    unread: str = ""  # an argument the provider doesn't read back on import
    provider: str = ""  # an aliased provider: "vault.org"

    @property
    def address(self) -> str:
        return f"{self.type}.{self.name}"

    def hcl(self) -> str:
        body = _body(self.attrs)
        inside = ["prevent_destroy = true"] if self.protect else []
        if self.unread:
            pad = "  " if self.protect else " "
            inside.append(f"ignore_changes{pad}= [{self.unread}] # the provider doesn't read it when importing")
        if inside:
            body += "\n\n  lifecycle {\n    " + "\n    ".join(inside) + "\n  }"
        return f'resource "{self.type}" "{self.name}" {{\n{body}\n}}\n'

    def import_hcl(self) -> str:
        attrs: Attrs = [("to", Ref(self.address)), ("id", self.import_id)]
        if self.provider:
            attrs.append(("provider", Ref(self.provider)))
        return f"import {{\n{_body(attrs)}\n}}\n"


@dataclass
class Secret:
    variable: str
    description: str
    required: bool = False  # no default: a plan asks for it (a userpass password)


@dataclass
class Codified:
    resources: list[Resource] = field(default_factory=list)
    secrets: list[Secret] = field(default_factory=list)
    left_out: list[dict[str, str]] = field(default_factory=list)  # {"path", "reason"}
    missing: list[str] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        return {k: n for k in _FILES if (n := sum(r.kind == k for r in self.resources))}


def _set(attrs: Attrs, name: str, value: Any, default: Any = None) -> None:
    if value not in (None, "", [], {}) and value != default:
        attrs.append((name, value))


def _pki_value(k: str, v: Any) -> Any:
    if k in ("ttl", "max_ttl"):
        return str(v or 0)
    if k == "not_before_duration":
        return duration(v) if isinstance(v, int) else v
    if k == "key_usage" and isinstance(v, list):
        return sorted(v)
    return v


def ignorer(patterns: list[str]) -> Callable[[str], bool]:
    """Whether a pattern names a path, or something it's under."""
    compiled = [_regex(p.strip("/")) for p in patterns]

    def ignored(path: str) -> bool:
        parts = path.split("/")
        tries = {path} | {"/".join(parts[:i]) for i in range(1, len(parts))}
        return any(p.match(t) for p in compiled for t in tries)
    return ignored


def codify(s: Source, kinds: set[str] | None = None, ignore: list[str] | None = None) -> Codified:
    from .api.vaultconfig import sensitive  # which imports this module
    want = kinds or set(DEFAULT_KINDS)
    out = Codified(missing=list(s.missing))
    taken: set[tuple[str, str]] = set()
    refs: dict[tuple[str, str], Ref] = {}  # ("mount" | "auth", path) -> the resource's path attribute
    ignored = ignorer(ignore or [])

    def add(kind: str, path: str, type_: str, label: str, import_id: str, attrs: Attrs, protect: bool = False) -> Resource:
        base = name = _tf_name(label)
        n = 2
        while (type_, name) in taken:
            name, n = f"{base}_{n}", n + 1
        taken.add((type_, name))
        r = Resource(kind, path, type_, name, import_id, attrs, protect)
        out.resources.append(r)
        return r

    def leave(path: str, reason: str) -> None:
        out.left_out.append({"path": path, "reason": reason})

    def secret(label: str, what: str, argument: str, required: bool = False) -> Attrs:
        """A pair of variables for a secret Vault doesn't return, and the arguments they feed."""
        base = name = _tf_name(label)
        n = 2
        while any(x.variable == name for x in out.secrets):
            name, n = f"{base}_{n}", n + 1
        out.secrets.append(Secret(name, what, required))
        return [(argument, Ref(f"var.{name}")), (f"{argument}_version", Ref(f"var.{name}_version"))]

    def backend(area: str, path: str) -> Any:
        return refs.get((area, path), path)

    # Secrets engines
    for path, m in sorted(s.mounts.items()):
        t, c = m.get("type") or "", m.get("config") or {}
        if "mounts" not in want or ignored(path):
            continue
        attrs: Attrs = [("path", path), ("type", t)]
        _set(attrs, "description", m.get("description"))
        _set(attrs, "options", dict(sorted((m.get("options") or {}).items())))
        _set(attrs, "default_lease_ttl_seconds", c.get("default_lease_ttl"), 0)
        _set(attrs, "max_lease_ttl_seconds", c.get("max_lease_ttl"), 0)
        _set(attrs, "listing_visibility", c.get("listing_visibility"), "hidden")
        for k in _TUNE_LISTS:
            _set(attrs, k, _items(c.get(k)))
        _set(attrs, "force_no_cache", c.get("force_no_cache"), False)
        _set(attrs, "local", m.get("local"), False)
        _set(attrs, "seal_wrap", m.get("seal_wrap"), False)
        _set(attrs, "external_entropy_access", m.get("external_entropy_access"), False)
        _set(attrs, "plugin_version", m.get("plugin_version"))
        r = add("mounts", path, "vault_mount", path, path, attrs, protect=True)
        refs[("mount", path)] = Ref(f"{r.address}.path", path)
        rest = _ENGINE_REST.get(t, "" if t == "transit" else "everything configured in it")
        if rest:
            leave(f"{path}/", f"{t}: {rest}")

    # Auth methods
    for path, m in sorted(s.auth.items()):
        t = m.get("type") or ""
        if "auth" not in want or ignored(f"auth/{path}"):
            continue
        tune = _tune(m, s.auth_tune.get(path) or {})
        attrs = [("path", path), ("type", t)]
        _set(attrs, "description", m.get("description"))
        _set(attrs, "local", m.get("local"), False)
        config = s.auth_config.get(path) or {}
        resource = "vault_auth_backend"
        if t in ("jwt", "oidc") and config:
            resource = "vault_jwt_auth_backend"
            hidden = [k for k in config.get("provider_config") or {} if sensitive(k) or "service_account" in k]
            if hidden:
                leave(f"auth/{path}", f"{t} method whose provider configuration may hold credentials: {', '.join(hidden)}")
                continue
            for k in JWT_FIELDS:
                _set(attrs, k, Text(config[k]) if k.endswith("_pem") and config.get(k) else config.get(k))
            if config.get("jwks_pairs"):
                leave(f"auth/{path}", "JWT/OIDC method with several JWKS URLs (jwks_pairs)")
                continue
            if config.get("namespace_in_state") is False:
                attrs.append(("namespace_in_state", False))
            if config.get("oidc_client_id"):
                attrs += secret(f"auth_{path}_client_secret", f"OIDC client secret of auth/{path}", "oidc_client_secret_wo")
        if tune:
            attrs.append(("tune", Block(tune)))
        r = add("auth", f"auth/{path}", resource, path, path, attrs, protect=True)
        if resource == "vault_jwt_auth_backend" and m.get("description"):
            r.unread = "description"
        refs[("auth", path)] = Ref(f"{r.address}.path", path)
        if t == "kubernetes" and config:
            k8s: Attrs = [("backend", backend("auth", path)), ("kubernetes_host", config.get("kubernetes_host"))]
            if config.get("kubernetes_ca_cert"):
                k8s.append(("kubernetes_ca_cert", Text(config["kubernetes_ca_cert"])))
            _set(k8s, "pem_keys", config.get("pem_keys"))
            _set(k8s, "issuer", config.get("issuer"))
            for k in ("disable_iss_validation", "disable_local_ca_jwt", "use_annotations_as_alias_metadata"):
                if isinstance(config.get(k), bool):
                    k8s.append((k, config[k]))
            if config.get("token_reviewer_jwt_set", True):
                k8s += secret(f"auth_{path}_reviewer_jwt", f"Token reviewer JWT of auth/{path}", "token_reviewer_jwt_wo")
            add("auth", f"auth/{path}/config", "vault_kubernetes_auth_backend_config", path, f"auth/{path}/config", k8s)
        rest = _AUTH_REST.get(t, "its configuration, users, groups and roles")
        if t == "userpass" and "users" in want:
            rest = ""
        if rest:
            leave(f"auth/{path}/", f"{t}: {rest}")

    # ACL policies
    for name, body in sorted(s.policies.items()):
        if not ignored(f"policy:{name}"):
            add("policies", f"policy:{name}", "vault_policy", name, name, [("name", name), ("policy", Text(body))])

    # Auth roles
    for (path, name), role in sorted(s.roles.items()):
        if ignored(f"auth/{path}/role/{name}"):
            continue
        kind = kind_of(s.auth[path].get("type") or "")
        attrs = [("backend", backend("auth", path)), ("role_name", name)]
        for k, v in normalise(kind, role).items():
            if k == "bound_claims":
                # the provider takes strings, and keeps the order Vault has
                v = {c: ",".join(map(str, x)) if isinstance(x, list) else x for c, x in sorted(role[k].items())}
            if k == "token_bound_cidrs":
                v = [_cidr(x) for x in v]
            attrs.append((k, v))
        add("roles", f"auth/{path}/role/{name}", TF_RESOURCE[kind], f"{path}_{name}", f"auth/{path}/role/{name}", attrs)

    # Userpass users: a password variable each, which the provider needs (see the module's docstring)
    for (path, name), user in sorted(s.users.items()):
        if "users" not in want or ignored(f"auth/{path}/users/{name}"):
            continue
        attrs = [("mount", backend("auth", path)), ("username", name)]
        attrs += normalise_fields(TOKEN_FIELDS, user).items()  # CIDRs as Vault has them: this provider reads them back so
        _set(attrs, "alias_metadata", dict(sorted((user.get("alias_metadata") or {}).items())))
        attrs += secret(f"auth_{path}_{name}_password", f"Password of {name} in auth/{path}", "password_wo", required=True)
        add("users", f"auth/{path}/users/{name}", "vault_userpass_auth_backend_user", f"{path}_{name}",
            f"auth/{path}/users/{name}", attrs)

    # PKI roles
    for (path, name), role in sorted(s.pki.items()):
        if ignored(f"{path}/roles/{name}"):
            continue
        attrs = [("backend", backend("mount", path)), ("name", name)]
        for k, default in _PKI.items():
            v = _pki_value(k, role.get(k))
            if k in role and v != default and v is not None:
                attrs.append((k, v))
        add("pki", f"{path}/roles/{name}", "vault_pki_secret_backend_role", f"{path}_{name}", f"{path}/roles/{name}", attrs)

    # Database connections and dynamic roles
    connections: dict[tuple[str, str], Ref] = {}
    for (path, name), conn in sorted(s.connections.items()):
        where = f"{path}/config/{name}"
        if ignored(where):
            continue
        details = conn.get("connection_details") or {}
        block = _PLUGINS.get(conn.get("plugin_name") or "")
        if not block:
            leave(where, f"database connection: {conn.get('plugin_name') or 'unknown plugin'} isn't covered")
            continue
        if inline_password(details.get("connection_url") or ""):
            leave(where, "database connection with a password inside its URL "
                         "(use {{username}} and {{password}} in the URL instead)")
            continue
        if extra := sorted(k for k, x in details.items() if k not in _KNOWN_DETAILS and x not in (None, "", [], {}, False, 0)):
            leave(where, f"database connection with settings that aren't covered: {', '.join(extra)}")
            continue
        inner: Attrs = []
        _set(inner, "connection_url", details.get("connection_url"))
        for k in _CONNECTION:
            if k == "max_open_connections":  # unset in Vault: 0, or the provider writes its own default
                inner.append((k, details.get(k) or 0))
                continue
            _set(inner, k, seconds(details[k]) if k == "max_connection_lifetime" and k in details else details.get(k))
        if block == "postgresql" and not details.get("password_authentication"):
            inner.append(("password_authentication", ""))
        inner += secret(f"{path}_{name}_password", f"Password of the database connection {where}", "password_wo")
        attrs = [("backend", backend("mount", path)), ("name", name)]
        _set(attrs, "plugin_name", conn.get("plugin_name"))
        _set(attrs, "plugin_version", conn.get("plugin_version"))
        _set(attrs, "allowed_roles", conn.get("allowed_roles"))
        _set(attrs, "root_rotation_statements", conn.get("root_credentials_rotate_statements"))
        _set(attrs, "password_policy", conn.get("password_policy"))
        for k in ("rotation_period", "rotation_window"):
            _set(attrs, k, conn.get(k), 0)
        _set(attrs, "rotation_schedule", conn.get("rotation_schedule"))
        _set(attrs, "disable_automated_rotation", conn.get("disable_automated_rotation"), False)
        _set(attrs, "skip_static_role_import_rotation", conn.get("skip_static_role_import_rotation"), False)
        # The provider doesn't read this on import and takes it as false, so true needs ignoring at first
        verify = bool(conn.get("verify_connection"))
        attrs.append(("verify_connection", verify))
        attrs.append((block, Block(inner)))
        r = add("database", where, "vault_database_secret_backend_connection", f"{path}_{name}", where, attrs)
        if verify:
            r.unread = "verify_connection"
        connections[(path, name)] = Ref(f"{r.address}.name", name)
    for (path, name), role in sorted(s.database.items()):
        if ignored(f"{path}/roles/{name}"):
            continue
        if any(redact_statements(role.get(k)) != role.get(k) for k in role if k.endswith("_statements")):
            leave(f"{path}/roles/{name}", "database role with a password inside its statements "
                                         "(use {{password}} instead)")
            continue
        db = role.get("db_name") or ""
        attrs = [("backend", backend("mount", path)), ("name", name), ("db_name", connections.get((path, db), db)),
                 ("creation_statements", role.get("creation_statements") or [])]
        for k in ("revocation_statements", "rollback_statements", "renew_statements"):
            _set(attrs, k, role.get(k))
        _set(attrs, "default_ttl", role.get("default_ttl"), 0)
        _set(attrs, "max_ttl", role.get("max_ttl"), 0)
        _set(attrs, "credential_type", role.get("credential_type"), "password")
        _set(attrs, "credential_config", {k: str(v) for k, v in sorted((role.get("credential_config") or {}).items())})
        add("database", f"{path}/roles/{name}", "vault_database_secret_backend_role", f"{path}_{name}",
            f"{path}/roles/{name}", attrs)

    # Transit keys
    for (path, name), key in sorted(s.transit.items()):
        where = f"{path}/keys/{name}"
        if ignored(where):
            continue
        if key.get("imported_key") or key.get("type") == "managed_key":
            leave(where, "Transit key made outside Vault, which OpenTofu can't recreate")
            continue
        attrs = [("backend", backend("mount", path)), ("name", name)]
        for k, default in _TRANSIT.items():
            _set(attrs, k, key.get(k), default)
        add("transit", where, "vault_transit_secret_backend_key", f"{path}_{name}", where, attrs, protect=True)

    # System settings
    groups: dict[str, Resource] = {}  # by ID
    for path, d in sorted(s.system.items() if "system" in want else ()):
        area, name = system_area(path)
        if ignored(path):
            continue
        if area == "sys/policies/password":
            attrs = [("name", name), ("policy", Text(d.get("policy") or ""))]
            _set(attrs, "entropy_source", d.get("entropy_source"))
            add("system", path, "vault_password_policy", name, name, attrs)
        elif area == "sys/audit":
            options = {k: v for k, v in sorted((d.get("options") or {}).items()) if v not in (None, "")}
            if unknown := sorted(options.keys() - set(AUDIT_OPTIONS)):
                leave(path, f"audit device with options that aren't covered: {', '.join(unknown)}")
                continue
            attrs = [("path", name), ("type", d.get("type"))]
            _set(attrs, "description", d.get("description"))
            _set(attrs, "local", d.get("local"), False)
            attrs.append(("options", options or Ref("{}")))
            r = add("system", path, "vault_audit", name, name, attrs, protect=True)
            if d.get("local"):
                r.unread = "local"
        elif area.startswith("sys/quotas/"):
            attrs = [("name", name)]
            for k, default in QUOTA_FIELDS.items():
                _set(attrs, k, d.get(k), default)
            # one for the whole Vault always is, and the provider doesn't read it on import
            inherited = bool(d.get("inheritable") and d.get("path"))
            _set(attrs, "inheritable", inherited, False)
            r = add("system", path, f"vault_quota_{area.rpartition('/')[2].replace('-', '_')}", name, name, attrs)
            if inherited:
                r.unread = "inheritable"
        elif area == "identity/group":
            external = d.get("type") == "external"
            attrs = [("name", d.get("name") or name), ("type", d.get("type") or "internal")]
            _set(attrs, "policies", sorted(d.get("policies") or []))
            if not external:  # signing in decides who's in an external one
                _set(attrs, "member_entity_ids", sorted(d.get("member_entity_ids") or []))
            _set(attrs, "metadata", dict(sorted((d.get("metadata") or {}).items())))
            groups[d["id"]] = r = add("system", path, "vault_identity_group", name, d["id"], attrs)
            if alias := d.get("alias"):
                accessor = alias.get("mount_accessor") or ""
                method = next((p for p, m in s.auth.items() if m.get("accessor") == accessor), None)
                if ("auth", method) in refs:
                    accessor = Ref(f"{refs['auth', method].rpartition('.')[0]}.accessor", accessor)
                add("system", alias_path(alias), "vault_identity_group_alias", name, alias["id"], [
                    ("name", alias.get("name")), ("mount_accessor", accessor),
                    ("canonical_id", Ref(f"{r.address}.id", d["id"]))])
    for i, r in groups.items():
        d = next(x for x in s.system.values() if x.get("id") == i)
        if d.get("type") != "external":
            _set(r.attrs, "member_group_ids", [Ref(f"{groups[m].address}.id", m) if m in groups else m
                                               for m in sorted(d.get("member_group_ids") or [])])

    return out


SYSTEM_AREAS = ("sys/policies/password", "sys/audit", "sys/quotas/rate-limit", "sys/quotas/lease-count",
                "identity/group-alias", "identity/group")


def system_area(path: str) -> tuple[str, str]:
    """"sys/audit/a/b" -> ("sys/audit", "a/b")."""
    area = next(a for a in SYSTEM_AREAS if path.startswith(f"{a}/"))
    return area, path[len(area) + 1:]


def alias_path(alias: dict) -> str:
    return f"identity/group-alias/{alias.get('mount_accessor')}/{alias.get('name')}"


def _items(v: list | None) -> list:
    """Vault reports a list the provider left unset as [""]."""
    return [x for x in v or [] if x != ""]


def _tune(m: dict, tune: dict) -> Attrs:
    """An auth method's `tune` block, or nothing when it's all defaults. The provider compares what the
    tune endpoint reports, so TTLs the method inherits are written as Vault resolves them."""
    c = m.get("config") or {}
    if not (c.get("default_lease_ttl") or c.get("max_lease_ttl") or c.get("listing_visibility") not in (None, "", "hidden")
            or c.get("token_type") not in (None, "", "default-service") or any(_items(c.get(k)) for k in _TUNE_LISTS)):
        return []
    attrs: Attrs = []
    for k in ("default_lease_ttl", "max_lease_ttl"):
        if tune.get(k):
            attrs.append((k, duration(tune[k])))
    _set(attrs, "listing_visibility", tune.get("listing_visibility"))
    _set(attrs, "token_type", tune.get("token_type"))
    for k in _TUNE_LISTS:
        _set(attrs, k, _items(tune.get(k)))
    return attrs


def duration(n: int) -> str:
    """90 -> 1m30s, 3600 -> 1h: how the provider writes it."""
    h, rest = divmod(int(n), 3600)
    m, sec = divmod(rest, 60)
    return "".join(f"{x}{u}" for x, u in ((h, "h"), (m, "m"), (sec, "s")) if x) or "0s"


# --------------------------------------------------------------------------- files

_FILES = {"mounts": "mounts.tf", "auth": "auth.tf", "policies": "policies.tf", "roles": "roles.tf",
          "users": "users.tf", "pki": "pki.tf", "database": "database.tf", "transit": "transit.tf",
          "system": "system.tf", "namespaces": "namespaces.tf"}
LABELS = {"mounts": "Secrets engines", "auth": "Auth methods", "policies": "Policies", "roles": "Auth roles",
          "users": "Userpass users", "pki": "PKI roles", "database": "Database connections and roles",
          "transit": "Transit keys", "system": "System settings and groups", "namespaces": "Namespaces"}
PARENTS = "namespace-path"  # the folder adopting the namespace codified from and those above it


def _versions(providers: str) -> str:
    return f'''terraform {{
  required_version = "{TOOL_VERSION}"
  required_providers {{
    vault = {{
      source  = "hashicorp/vault"
      version = "{PROVIDER}"
    }}
  }}
}}

# The address and token come from VAULT_ADDR and VAULT_TOKEN.
{providers}
'''


def _provider(namespace: str | None, alias: str = "") -> str:
    attrs: Attrs = ([("alias", alias)] if alias else []) + ([("namespace", namespace)] if namespace else [])
    return f'provider "vault" {{\n{_body(attrs)}\n}}' if attrs else 'provider "vault" {}'


def files(c: Codified, *, source: str = "", namespace: str | None = None, folders: list[str] | None = None,
          parents: bool = False) -> dict[str, str]:
    """File name -> text. `namespace`: the one the provider block names. `folders`: the namespaces below,
    each in its own folder. `parents`: whether there's a namespace-path folder (the README says so)."""
    out = {"versions.tf": _versions(_provider(namespace))}
    for kind, name in _FILES.items():
        rs = [r for r in c.resources if r.kind == kind]
        if rs:
            out[name] = "\n".join(r.hcl() for r in rs)
    if c.resources:
        out["imports.tf"] = ("# Adopts what Vault already has into state. Delete this file after the first apply.\n\n"
                             + "\n".join(r.import_hcl() for r in c.resources))
    if c.secrets:
        out["variables.tf"] = ("# Secrets Vault doesn't return. Left null, Vault keeps the one it has.\n"
                               "# To set one, give its value and raise its version.\n"
                               + ("# A userpass password has no default: see README.md before giving one.\n"
                                  if any(x.required for x in c.secrets) else "")
                               + "\n" + "\n".join(_variables(x) for x in c.secrets))
    out["README.md"] = _readme(c, source=source, namespace=namespace, folders=folders or [], parents=parents)
    return out


def _variables(x: Secret) -> str:
    if x.required:
        return f'''variable "{x.variable}" {{
  description = {literal(x.description + ": needed by every plan, and set on the user whenever OpenTofu changes it")}
  type        = string
  sensitive   = true
  ephemeral   = true
}}

variable "{x.variable}_version" {{
  description = {literal(f"Raise this to write a new {x.variable}")}
  type        = number
  default     = null
}}
'''
    return f'''variable "{x.variable}" {{
  description = {literal(x.description)}
  type        = string
  default     = null
  sensitive   = true
  ephemeral   = true
}}

variable "{x.variable}_version" {{
  description = {literal(f"Raise this to write a new {x.variable}")}
  type        = number
  default     = null
}}
'''


def _version() -> str:
    from importlib.metadata import PackageNotFoundError, version
    try:
        return version("lockstep")
    except PackageNotFoundError:
        return "dev"


def _readme(c: Codified, *, source: str, namespace: str | None, folders: list[str], parents: bool) -> str:
    date = time.strftime("%Y-%m-%d", time.gmtime())
    rows = "\n".join(f"| `{_FILES[k]}` | {LABELS[k]}: {n} |" for k, n in c.counts.items())
    users = [x for x in c.secrets if x.required]
    where = (f"\n`versions.tf` names the namespace, `{namespace}`, in the provider block: VAULT_NAMESPACE isn't needed, and is "
             "ignored if set. The token must be valid there (from that namespace, or one above it).\n" if namespace else "")
    parts = [f'''# {source or "Vault"} as OpenTofu

Generated by Lockstep {_version()} on {date}. It describes what this Vault has now, and adopts it: the first plan
imports {len(c.resources)} object{"" if len(c.resources) == 1 else "s"} and changes nothing.

| File | Holds |
|---|---|
{rows}

## First run

Needs OpenTofu or Terraform 1.11 or newer.

```sh
export VAULT_ADDR=https://vault.example.com   # and VAULT_TOKEN{" (and each userpass password: see below)" if users else ""}
tofu init
tofu plan
```
{where}
Add a `backend` block first if your team keeps state somewhere shared.

**Check the plan before applying.** It should say *{len(c.resources)} to import, 0 to add, 0 to change, 0 to destroy*.
Anything else means Vault changed since {date}, or holds something Lockstep couldn't describe exactly. Once it's
clean, run `tofu apply`, then delete `imports.tf`.

Secrets engines, auth methods and Transit keys have `prevent_destroy`, because destroying one destroys what's in it.
Audit devices have it too, because without one Vault stops logging requests.
It only guards a block that's still there: deleting the whole block lets OpenTofu destroy the object.
''']
    if parents:
        parts.append(f"## The namespaces above\n\n`{PARENTS}/` adopts this namespace and each one above it, with its own state. "
                     "Nothing here needs it on this Vault. To build this configuration on a Vault that doesn't have them, "
                     f"apply `{PARENTS}/` there first. Leave it alone where another configuration owns those namespaces: two states "
                     "managing one namespace undo each other's changes.\n")
    if folders:
        parts.append("## Namespaces\n\nThe namespaces below this one each have a folder, with their own state: run `tofu init` and "
                     "`tofu plan` in each the same way. Its `versions.tf` names the namespace. "
                     "This folder's `namespaces.tf` adopts the namespaces themselves.\n\n"
                     + "".join(f"- `{f}/`\n" for f in folders))
    if users:
        parts.append("## Userpass users\n\nVault never returns a password, so none is here. The provider needs one for every user, "
                     "so each has a variable without a default, and `tofu plan` asks for it. Set them as `TF_VAR_<name>` "
                     "(ephemeral: OpenTofu doesn't keep them in state).\n\n"
                     "- **Adopting** (the first plan and apply) imports each user and doesn't change its password, whatever you give.\n"
                     "- **Any later change to a user** (its policies, TTLs, anything) also sets its password to the variable's value, "
                     "and resets it if that isn't the current password. Give each user's real password, or a new one you mean to set and "
                     "tell them.\n"
                     "- **On a new Vault**, each user is created with the password given.\n"
                     "- **The user you sign in with** may be among them: a change to it sets your own password, and deleting its block "
                     "deletes the user, and with it your way in. Keep another way to sign in.\n\n"
                     + "\n".join(f"- `{x.variable}`: {x.description}" for x in users) + "\n")
    others = [x for x in c.secrets if not x.required]
    if others:
        parts.append("## Secrets\n\nVault doesn't return these, so they aren't here. Vault keeps the ones it has until you set "
                     "a variable and raise its version (`variables.tf`). They're write-only: OpenTofu doesn't keep them in state.\n\n"
                     "Set them before changing anything else on the same object: some engines want the secret again with any change.\n\n"
                     + "\n".join(f"- `{x.variable}`: {x.description}" for x in others) + "\n")
    parts.append("## Not included\n\n" + "".join(f"- `{x['path']}`: {x['reason']}\n" for x in c.left_out)
                 + "- Identity entities, token roles, MFA, quota exemptions and other system settings\n")
    if c.missing:
        parts.append("## Couldn't be read\n\nThe token was missing these rights, so some objects aren't here:\n\n"
                     + "\n".join(f"- {m}" for m in c.missing) + "\n")
    return "\n".join(parts)


def _parent_files(chain: list[tuple[str, dict | None]], source: str) -> dict[str, str]:
    """The namespace-path folder: a `vault_namespace` for each namespace on the way down, each
    through a provider for the namespace it's in."""
    providers, resources = [_provider(None)], []
    prev: Resource | None = None
    for full, meta in chain:
        up, _, name = full.rpartition("/")
        attrs: Attrs = []
        r = Resource("namespaces", f"sys/namespaces/{full}", "vault_namespace", _tf_name(full.replace("/", "_")), name, attrs,
                     protect=True, provider=f"vault.{_tf_name(up.replace('/', '_'))}" if up else "")
        if r.provider:
            attrs += [("provider", Ref(r.provider)), ("depends_on", Ref(f"[{prev.address}]"))]  # type: ignore[union-attr]
            providers.append(_provider(up, _tf_name(up.replace("/", "_"))))
        attrs.append(("path", name))
        _set(attrs, "custom_metadata", dict(sorted((meta or {}).items())))
        resources.append(r)
        prev = r
    unread = [full for full, meta in chain if meta is None]
    readme = f'''# The namespaces {chain[-1][0]} is in

Generated by Lockstep {_version()} with the configuration one folder up ({source or "Vault"}). It adopts
{", ".join(f"`{f}`" for f, _ in chain)}, from the top, with its own state, and each has `prevent_destroy`.

On this Vault, nothing needs it. On a Vault that doesn't have these namespaces, apply it before the
configuration one folder up. Leave it out where another configuration owns them: two states managing one
namespace undo each other's changes.

The token (VAULT_TOKEN) must be able to manage namespaces from the root down: one from inside
`{chain[-1][0]}` can't see the namespaces above it.
'''
    if unread:
        readme += ("\nCustom metadata couldn't be read for " + ", ".join(f"`{f}`" for f in unread)
                   + ", so it's left as it is: add `custom_metadata` to set it.\n")
    return {"versions.tf": _versions("\n\n".join(providers)), "namespaces.tf": "\n".join(r.hcl() for r in resources),
            "imports.tf": "# Adopts the namespaces into state. Delete this file after the first apply.\n\n"
                          + "\n".join(r.import_hcl() for r in resources),
            "README.md": readme}


@dataclass
class Tree:
    """Each namespace codified: its folder's resources, and what's left out or missing from all of them,
    with paths that say which namespace (`team-a/kv/`)."""

    parts: list[tuple[Space, Codified]] = field(default_factory=list)  # the namespaces that get a folder
    missing: list[str] = field(default_factory=list)

    @property
    def resources(self) -> list[Resource]:
        return [r for _, c in self.parts for r in c.resources]

    @property
    def secrets(self) -> list[Secret]:
        return [x for _, c in self.parts for x in c.secrets]

    @property
    def counts(self) -> dict[str, int]:
        return {k: n for k in _FILES if (n := sum(r.kind == k for r in self.resources))}

    @property
    def left_out(self) -> list[dict[str, str]]:
        return [{**x, "path": _join(s.path, x["path"]) + ("/" if x["path"].endswith("/") else "")}
                for s, c in self.parts for x in c.left_out]


def codify_spaces(spaces: list[Space], kinds: set[str] | None = None, ignore: list[str] | None = None) -> Tree:
    """`codify` for each namespace, and a `vault_namespace` in each parent that adopts its children.
    `sys/namespaces/team-c` in `ignore` leaves out that namespace and everything in it."""
    ignored = ignorer(ignore or [])
    out = Tree()
    by_path: dict[str, Codified] = {}
    for s in spaces:
        if s.path and ignored(f"sys/namespaces/{s.path}"):
            continue
        c = codify(s.source, kinds, ignore) if s.source is not None else Codified()
        c.missing = sorted(set(c.missing) | set(s.missing))
        out.missing += [f"{s.path}/: {m}" if s.path else m for m in c.missing]
        by_path[s.path] = c
        if s.source is not None:
            out.parts.append((s, c))
        taken: set[str] = set()
        for name, meta in sorted(s.children.items()):
            if ignored(f"sys/namespaces/{_join(s.path, name)}"):
                continue
            base = label = _tf_name(name)
            n = 2
            while label in taken:
                label, n = f"{base}_{n}", n + 1
            taken.add(label)
            attrs: Attrs = [("path", name)]
            _set(attrs, "custom_metadata", dict(sorted(meta.items())))
            c.resources.append(Resource("namespaces", f"sys/namespaces/{name}", "vault_namespace", label, name, attrs,
                                        protect=True))
    for s in spaces:  # one that couldn't be read gets no folder: its parent's README says so
        parent = by_path.get(s.path.rpartition("/")[0])
        if s.source is None and s.path in by_path and parent is not None:
            parent.missing += [f"{s.path}/: {m}" for m in s.missing]
    return out


def tree_files(t: Tree, *, source: str = "") -> dict[str, str]:
    """File name -> text: the namespace codified from at the top, each one below in a folder of its path."""
    if not t.parts:
        return {}
    base, *rest = t.parts
    folders = [s.path for s, c in rest if c.resources]
    out = files(base[1], source=source, namespace=base[0].namespace, folders=folders, parents=bool(base[0].parents))
    for s, c in rest:
        if c.resources:
            out |= {f"{s.path}/{name}": body for name, body in
                    files(c, source=f"{source or 'Vault'}, namespace {s.namespace}", namespace=s.namespace).items()}
    if base[0].parents:
        out |= {f"{PARENTS}/{name}": body for name, body in _parent_files(base[0].parents, source).items()}
    return out


def zipped(fs: dict[str, str], folder: str = "opentofu") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, body in sorted(fs.items()):
            info = zipfile.ZipInfo(f"{folder}/{name}", date_time=time.gmtime()[:6])
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, body)
    return buf.getvalue()

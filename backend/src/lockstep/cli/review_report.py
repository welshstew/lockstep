"""`lockstep policy review` output: text, Markdown, JSON and SARIF.

Like the other reports, none of these holds a secret value: addresses, policy names, paths,
capabilities and role fields only, all of them from the allow-listed part of the plan.
"""

from __future__ import annotations

import hashlib
import json
from typing import Literal, NamedTuple

from ..policy.review import PolicyReview, Review, fails

Format = Literal["text", "markdown", "json", "sarif"]
KIND_LABEL = {"widens": "widens", "narrows": "narrows", "mixed": "mixed", "formatting": "format", "unknown": "unknown"}
FAIL_REASON = {"widen": "access widens", "finding": "findings", "change": "access changes"}
_BY_SUFFIX = {".md": "markdown", ".markdown": "markdown", ".sarif": "sarif", ".json": "json"}


class Item(NamedTuple):
    kind: str
    address: str
    lines: list[str]
    findings: list[str]  # the item's own findings (roles), for SARIF


def format_for_path(path: str) -> Format:
    for suffix, fmt in _BY_SUFFIX.items():
        if path.lower().endswith(suffix):
            return fmt  # type: ignore[return-value]
    return "text"


def _val(v) -> str:
    if v is None or v == [] or v == {}:
        return "(none)"
    if isinstance(v, dict):
        return "{" + ", ".join(f"{k}: {_val(x)}" for k, x in v.items()) + "}"
    if isinstance(v, list):
        return ", ".join(str(x) for x in v)
    return str(v)


def _caps(c: list[str] | None) -> str:
    return "—" if c is None else "[" + ", ".join(c) + "]"


def review_items(r: Review) -> list[Item]:
    """One item per policy and role change, in plan order."""
    out = []
    for p in r.policies:
        note = ("  formatting only, same access" if p.kind == "formatting" else "  new" if p.created
                else "  deleted" if p.deleted else "  can't judge: decided at apply, or doesn't parse"
                if p.kind == "unknown" else "")
        lines = [f"{KIND_LABEL[p.kind]:<9}{p.address}  ({p.name}){note}"]
        for rule in p.rules:
            extra = "  (parameters change)" if rule.get("left_extra") != rule.get("right_extra") else ""
            lines.append(f"{'':11}path \"{rule['path']}\"  {_caps(rule['left'])} → {_caps(rule['right'])}{extra}")
        lines += [f"{'':11}{x}" for x in _on_vault(p, r)]
        out.append(Item(p.kind, p.address, lines, []))
    for x in r.roles:
        note = "  new" if "create" in x.actions and "delete" not in x.actions else (
            "  deleted" if x.actions == ["delete"] else "")
        lines = [f"{KIND_LABEL[x.kind]:<9}{x.address}  ({x.key}){note}"]
        lines += [f"{'':11}{f['label']}  {_val(f['before'])} → {_val(f['after'])}" for f in x.fields]
        lines += [f"{'':11}{'⚠' if f.level in ('error', 'warn') else '·'} {f.message}" for f in x.findings]
        out.append(Item(x.kind, x.address, lines, [f.message for f in x.findings if f.level in ("error", "warn")]))
    return out


def _count(n: int, at_least: bool) -> str:
    return f"{'at least ' if at_least else ''}{n} secret{'' if n == 1 else 's'}"


def _on_vault(p: PolicyReview, r: Review) -> list[str]:
    """The lines a Vault adds under a policy: secrets whose answers change, and who holds it."""
    if r.vault is None or not r.vault.product:
        return []
    out = []
    for e in p.secrets:
        for verb, n, names in (("gained", e.gained, e.examples[:e.gained]), ("lost", e.lost, e.examples[e.gained:])):
            if n:
                more = ", …" if n > len(names) else ""
                out.append(f"on {e.mount}: {e.label.lower()} {verb} on {_count(n, e.at_least)} "
                           f"({', '.join(names)}{more})")
    ns = (p.namespace or "").strip("/")
    if not ns or ns == (r.vault.namespace or "").strip("/"):
        if p.granted_by:
            more = "" if r.vault.holders_complete else " (and maybe others this token couldn't see: see the notes)"
            out.append("granted by: " + ", ".join(p.granted_by) + more)
        else:
            out.append("granted by: " + ("nothing in Vault or this plan" if r.vault.holders_complete
                                         else "nothing this token could see (see the notes)"))
    return out


def _vault_lines(r: Review) -> list[str]:
    if r.vault is None:
        return []
    what = f" ({r.vault.product} {r.vault.version or ''})".rstrip() if r.vault.product else ""
    what = what.replace(" )", ")")
    return [f"Vault: {r.vault.addr}{what}", *[f"· {n}" for n in r.vault.notes]]


def render_text(r: Review, fail_on: str, source: str = "") -> str:
    items = review_items(r)
    n = sum(i.kind != "formatting" for i in items)
    where = ", ".join(x for x in (source, f"OpenTofu {r.tool_version}" if r.tool_version else "") if x)
    lines = [f"lockstep policy review: {n} change{'' if n == 1 else 's'} in access" + (f" ({where})" if where else ""), ""]
    if not items:
        lines.append("No changes to Vault policies or roles in this plan.")
    for i in items:
        lines += [*i.lines, ""]
    lines += [f"⚠ {f}" for f in r.findings] + [f"· {n_}" for n_ in r.notes] + ([""] if r.findings or r.notes else [])
    lines += [*_vault_lines(r), *([""] if r.vault else [])]
    if fails(r, fail_on):
        lines.append(f"Exit 1: {FAIL_REASON[fail_on]} (--fail-on {fail_on}).")
    return "\n".join(lines).rstrip() + "\n"


def _md_code(text: str) -> str:
    return "`" + text.replace("|", "\\|").replace("`", "'") + "`"


def render_markdown(r: Review, fail_on: str, source: str = "") -> str:
    items = review_items(r)
    n = sum(i.kind != "formatting" for i in items)
    md = ["## Vault access changes in this plan", "",
          f"{n} change{'' if n == 1 else 's'} in access" + (f" in `{source}`" if source else "")
          + (f", OpenTofu {r.tool_version}" if r.tool_version else "") + ".", ""]
    if items:
        md += ["| Change | Resource |", "|---|---|"]
        md += [f"| {KIND_LABEL[i.kind]} | {_md_code(i.address)} |" for i in items]
        md.append("")
        for i in items:
            summary = i.address.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            md += ["<details>", f"<summary><code>{summary}</code></summary>", "", "```text", *i.lines, "```",
                   "", "</details>", ""]
    md += [f"- ⚠ {f}" for f in r.findings] + [f"- {n_}" for n_ in r.notes] + ([""] if r.findings or r.notes else [])
    if r.vault:
        head, *rest = _vault_lines(r)
        md += [f"**{head}**", "", *[f"- {x.removeprefix('· ')}" for x in rest], ""]
    if fails(r, fail_on):
        md.append(f"**Fails the check:** {FAIL_REASON[fail_on]} (`--fail-on {fail_on}`).")
    return "\n".join(md).rstrip() + "\n"


def render_json(r: Review, fail_on: str) -> str:
    return json.dumps({**r.model_dump(), "fail_on": fail_on, "fails": fails(r, fail_on)},
                      indent=2, ensure_ascii=False) + "\n"


RULES = {"access/widens": "A change widens access", "access/mixed": "A change both widens and narrows access, or "
         "changes something Lockstep can't rank", "access/unknown": "A change that can't be judged before apply",
         "access/narrows": "A change narrows access", "finding": "A finding on the plan's roles or policies"}


def _failing(kind: str, fail_on: str) -> bool:
    return ((fail_on == "widen" and kind in ("widens", "mixed", "unknown"))
            or (fail_on == "change" and kind != "formatting"))


def render_sarif(r: Review, fail_on: str, source: str = "plan.json") -> str:
    """SARIF 2.1.0, for GitHub code scanning. A plan has no lines, so each result points at the
    plan file and names the resource address as its logical location."""
    results = []

    def add(rule: str, level: str, address: str, text: str) -> None:
        fp = hashlib.sha256(json.dumps([address, rule, text]).encode()).hexdigest()
        results.append({
            "ruleId": rule, "level": level, "message": {"text": text},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": source, "uriBaseId": "PLAN"},
                                                "region": {"startLine": 1}},
                           "logicalLocations": [{"fullyQualifiedName": address, "kind": "resource"}]}],
            "partialFingerprints": {"lockstepFinding/v1": fp},
        })

    for i in review_items(r):
        if i.kind != "formatting":
            level = "error" if _failing(i.kind, fail_on) else "note" if i.kind == "narrows" else "warning"
            add(f"access/{i.kind}", level, i.address, "\n".join(line.strip() for line in i.lines))
        for f in i.findings:
            add("finding", "error" if fail_on == "finding" else "warning", i.address, f)
    for f in r.findings:
        add("finding", "error" if fail_on == "finding" else "warning", f.split(" ", 1)[0], f)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Lockstep", "version": _version(), "informationUri": "https://getlockstep.cloud",
                                "rules": [{"id": k, "name": k, "shortDescription": {"text": v}} for k, v in RULES.items()]}},
            "automationDetails": {"id": "lockstep/policy-review/"},
            "originalUriBaseIds": {"PLAN": {"description": {"text": "The directory of the reviewed plan file"}}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def _version() -> str:
    from .formats import _version as v
    return v()


def render(r: Review, fmt: Format, fail_on: str, source: str = "") -> str:
    if fmt == "json":
        return render_json(r, fail_on)
    if fmt == "sarif":
        return render_sarif(r, fail_on, source or "plan.json")
    if fmt == "markdown":
        return render_markdown(r, fail_on, source)
    return render_text(r, fail_on, source)

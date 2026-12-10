"""`lockstep config compare --tofu-state` output: text, JSON, Markdown, SARIF and JUnit, and a
baseline of drift that's already accepted.

Markdown, SARIF and JUnit go to pull requests and CI, so they name the fields that differ and never
their values. Text and JSON hold both; JSON is what a baseline is made from.
"""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from ..configdrift import Result
from .connect import CliError
from .formats import MARKDOWN_ROWS, _code, _md, _version

Format = Literal["text", "json", "markdown", "sarif", "junit"]
_BY_SUFFIX: dict[str, Format] = {".json": "json", ".md": "markdown", ".markdown": "markdown", ".sarif": "sarif", ".xml": "junit"}
NOUN = {"mounts": "secrets engine", "auth": "auth method", "roles": "auth role", "pki": "PKI role",
        "database": "database", "transit": "Transit key", "system": "system setting"}
STATE_LABEL = {"equal": "in step", "different": "different", "missing": "missing from Vault", "unmanaged": "unmanaged",
               "not_compared": "not compared", "error": "error"}
DRIFT = ("different", "missing", "unmanaged", "error")
RULES = {"different": "Managed by OpenTofu, but changed in Vault outside it.",
         "missing": "Managed by OpenTofu, but gone from Vault.",
         "unmanaged": "In Vault, but no OpenTofu state manages it.",
         "error": "Managed by OpenTofu, but the token couldn't read it."}


def format_for_path(path: str) -> Format:
    return _BY_SUFFIX.get(Path(path).suffix.lower(), "text")


# --------------------------------------------------------------------------- the baseline


def _same(o: dict) -> str:
    """What makes two findings the same one. A field that differs in another way is new drift."""
    return json.dumps([o.get("kind"), o.get("path"), o.get("status"), o.get("fields") or []], sort_keys=True)


class Check:
    """Which findings fail the run: all of them, or with a baseline, those it doesn't have."""

    def __init__(self, out: Result, baseline: set[str] | None = None):
        self.out = out
        self.baseline = baseline

    def known(self, o: dict) -> bool:
        # something that can't be read isn't accepted drift: it may hide any other
        return self.baseline is not None and o["status"] != "error" and _same(o) in self.baseline

    def fails(self, o: dict) -> bool:
        return o["status"] in DRIFT and not self.known(o)

    @property
    def failed(self) -> list[dict]:
        return [o for o in self.out.objects if self.fails(o)]

    @property
    def accepted(self) -> list[dict]:
        return [o for o in self.out.objects if o["status"] in DRIFT and self.known(o)]


def load_baseline(path: str) -> set[str]:
    try:
        doc = json.loads(Path(path).expanduser().read_text())
    except OSError as e:
        raise CliError(f"can't read {path}: {e.strerror or e}") from e
    except ValueError as e:
        raise CliError(f"{path} isn't JSON") from e
    objects = doc.get("objects") if isinstance(doc, dict) else None
    if not isinstance(objects, list) or not all(isinstance(o, dict) and "path" in o and "status" in o for o in objects):
        raise CliError(f"{path} isn't a baseline: make one with `config compare --tofu-state … -o {path}`"
                       + ("" if path.endswith(".json") else " (a name ending in .json)"))
    return {_same(o) for o in objects if o["status"] in DRIFT}


# --------------------------------------------------------------------------- the formats


def _one_line(v, width: int = 60) -> str:
    """A value on one line (a password policy's rules span several), cut to `width`."""
    if v is None:
        return "—"
    text = " ".join(str(v).split())
    return text if len(text) <= width else text[:width - 1] + "…"


def _counts(out: Result) -> str:
    return ", ".join(f"{n} {STATE_LABEL[k]}" for k, n in out.summary.items() if n)


def _what(o: dict) -> str:
    return f"{NOUN.get(o['kind'], o['kind'])} {o['path']}"


def _why(o: dict) -> str:
    return o.get("reason") or ", ".join(f["field"] for f in o.get("fields", []))


def _message(o: dict) -> str:
    why = _why(o)
    return f"{_what(o)}: {STATE_LABEL[o['status']]}" + (f" ({why})" if why else "") + (f", {o['address']}" if o.get("address") else "")


def text(c: Check, *, show_equal: bool = False) -> str:
    lines = []
    for o in c.out.objects:
        if o["status"] == "equal" and not show_equal:
            continue
        note = "  ".join(x for x in (o.get("address"), f"[{o['reason']}]" if o.get("reason") else "",
                                     "(in the baseline)" if o["status"] in DRIFT and c.known(o) else "") if x)
        lines.append(f"{STATE_LABEL[o['status']]:<19} {_what(o)}" + (f"  {note}" if note else ""))
        lines += [f"{'':<22}{f['field']}: {_one_line(f['state'])} → {_one_line(f['vault'])}" for f in o.get("fields", [])]
    lines += ["", f"{len(c.out.objects)} compared, state → Vault: {_counts(c.out) or 'nothing'}."]
    if c.baseline is not None:
        lines.append(f"Against the baseline: {len(c.failed)} new, {len(c.accepted)} known.")
    lines += [f"Missing right: {m}" for m in c.out.missing] + [f"Warning: {w}" for w in c.out.warnings]
    return "\n".join(lines) + "\n"


def json_(c: Check) -> str:
    doc = {"objects": c.out.objects, "summary": c.out.summary, "missing": c.out.missing, "warnings": c.out.warnings}
    if c.baseline is not None:
        doc["new"] = [o["path"] for o in c.failed]
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def markdown(c: Check, where: str) -> str:
    title = "drift from OpenTofu state" if c.failed else "no new drift" if c.baseline is not None else "in step with OpenTofu state"
    lines = [f"### Lockstep: {title}", "", f"{_md(where)}: {len(c.out.objects)} objects, {_counts(c.out) or 'nothing to compare'}."]
    if c.baseline is not None:
        lines.append(f"Against the baseline: **{len(c.failed)} new**, {len(c.accepted)} known.")
    found = c.failed + c.accepted
    if found:
        lines += ["", "| | Object | Status | What differs | Resource |", "|---|---|---|---|---|"]
        for o in found[:MARKDOWN_ROWS]:
            lines.append(f"| {'**new**' if c.fails(o) else 'known'} | {_md(NOUN.get(o['kind'], o['kind']))} {_code(o['path'])} | "
                         f"{STATE_LABEL[o['status']]} | {_md(_why(o))} | {_code(o['address']) if o.get('address') else ''} |")
        if len(found) > MARKDOWN_ROWS:
            lines += ["", f"and {len(found) - MARKDOWN_ROWS} more; see the full report."]
    for label, items in (("Missing right", c.out.missing), ("Warning", c.out.warnings)):
        for x in items:
            lines += ["", f"{label}: {_md(x)}"]
    return "\n".join(lines) + "\n"


def sarif(c: Check, where: str) -> str:
    """SARIF 2.1.0, for GitHub code scanning. Drift in the baseline is a note."""
    results = []
    for o in c.out.objects:
        if o["status"] not in DRIFT:
            continue
        r = {
            "ruleId": f"config-drift/{o['status']}",
            "level": "error" if c.fails(o) else "note",
            "message": {"text": _message(o)},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(o["path"]), "uriBaseId": "VAULT"}},
                           "logicalLocations": [{"fullyQualifiedName": o.get("address") or o["path"], "kind": "resource"}]}],
            "partialFingerprints": {"lockstepFinding/v1": hashlib.sha256(
                json.dumps([where, o["kind"], o["path"], o["status"]]).encode()).hexdigest()},
        }
        if c.baseline is not None:
            r["baselineState"] = "new" if c.fails(o) else "unchanged"
        results.append(r)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Lockstep", "version": _version(), "informationUri": "https://getlockstep.cloud",
                                "rules": [{"id": f"config-drift/{k}", "name": k, "shortDescription": {"text": v}}
                                          for k, v in RULES.items()]}},
            "automationDetails": {"id": f"lockstep/config-drift/{where}/"},
            "originalUriBaseIds": {"VAULT": {"description": {"text": f"The Vault compared with the state, {where}"}}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def junit(c: Check, where: str) -> str:
    """JUnit XML: a test case per object. Drift that fails the run is a failure; the rest is skipped."""
    suite = ET.Element("testsuite", name=f"lockstep config compare {where}")
    counts = {"tests": len(c.out.objects), "failures": 0, "skipped": 0, "errors": 0}
    for o in c.out.objects:
        case = ET.SubElement(suite, "testcase", classname=f"{where}: {NOUN.get(o['kind'], o['kind'])}", name=o["path"])
        if c.fails(o):
            counts["failures"] += 1
            ET.SubElement(case, "failure", message=_message(o), type=o["status"])
        elif o["status"] != "equal":
            counts["skipped"] += 1
            ET.SubElement(case, "skipped", message=("in the baseline: " if o["status"] in DRIFT else "") + _message(o))
    for k, v in counts.items():
        suite.set(k, str(v))
    root = ET.Element("testsuites", name="lockstep", **{k: str(v) for k, v in counts.items()})
    root.append(suite)
    ET.indent(root)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


def render(c: Check, fmt: Format, where: str, *, show_equal: bool = False) -> str:
    if fmt == "json":
        return json_(c)
    if fmt == "text":
        return text(c, show_equal=show_equal)
    return {"markdown": markdown, "sarif": sarif, "junit": junit}[fmt](c, where)

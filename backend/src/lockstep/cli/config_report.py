"""Reports for a Vault compared with OpenTofu state (`config compare --tofu-state`) or with policies
(`policy diff`): text, JSON, Markdown, SARIF, JUnit and Prometheus gauges. Plus what's accepted: a
baseline, and waivers.

Markdown, SARIF and JUnit go to pull requests and CI, so they name the fields that differ and never
their values. Text and JSON hold both; JSON is what a baseline is made from.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, Field

from ..configdrift import Result
from ..rules import _glob
from .connect import CliError
from .formats import MARKDOWN_ROWS, _code, _gauges, _md, _version

Format = Literal["text", "json", "markdown", "sarif", "junit", "prometheus"]
_BY_SUFFIX: dict[str, Format] = {".json": "json", ".md": "markdown", ".markdown": "markdown", ".sarif": "sarif",
                                 ".xml": "junit", ".prom": "prometheus"}
NOUN = {"mounts": "secrets engine", "auth": "auth method", "roles": "auth role", "pki": "PKI role",
        "database": "database", "transit": "Transit key", "system": "system setting", "policies": "policy"}
STATE_LABEL = {"equal": "in step", "different": "different", "missing": "missing from Vault", "unmanaged": "unmanaged",
               "not_compared": "not compared", "error": "error"}
DRIFT = ("different", "missing", "unmanaged", "error")


@dataclass(frozen=True)
class Subject:
    """What's compared with Vault, as the reports name it."""

    id: str  # in SARIF rule and run IDs
    command: str
    source: str
    rules: dict[str, str]


_STATE_RULES = {"different": "Managed by OpenTofu, but changed in Vault outside it.",
                "missing": "Managed by OpenTofu, but gone from Vault.",
                "unmanaged": "In Vault, but no OpenTofu state manages it.",
                "error": "It couldn't be read or compared."}
CONFIG = Subject("config-drift", "config compare", "OpenTofu state",
                 _STATE_RULES | {"error": "Managed by OpenTofu, but the token couldn't read it."})
POLICIES = Subject("policy-drift", "policy diff", "OpenTofu state", _STATE_RULES)
POLICY_FILES = Subject("policy-drift", "policy diff", "the policy files", {
    "different": "The policy in Vault isn't what its file says.",
    "missing": "The policy has a file, but isn't in Vault.",
    "unmanaged": "The policy is in Vault, but has no file.",
    "error": "It couldn't be read or compared."})


def format_for_path(path: str) -> Format:
    return _BY_SUFFIX.get(Path(path).suffix.lower(), "text")


# --------------------------------------------------------------------------- what's accepted


class ConfigWaiver(BaseModel):
    """An accepted difference in configuration, with who accepted it, why, and until when."""

    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1)  # as in the report, or policy:NAME; `*` and `**` globs
    field: str | None = Field(default=None, min_length=1)  # one field of it (`*` patterns); None: all of it
    status: Literal["different", "missing", "unmanaged"] | None = None  # only while it's this
    owner: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    expires: dt.date

    def covers(self, o: dict) -> bool:
        return bool(_glob(self.path).fullmatch(o["path"])) and self.status in (None, o["status"])

    def label(self) -> str:
        return self.path + (f" field {self.field}" if self.field else "") + (f" ({self.status})" if self.status else "")

    def why(self) -> str:
        return f"{self.reason} (owner {self.owner}, until {self.expires})"


def _same(o: dict) -> str:
    """What makes two findings the same one. A field that differs in another way is new drift."""
    return json.dumps([o.get("kind"), o.get("path"), o.get("status"), o.get("fields") or []], sort_keys=True)


class Check:
    """Which findings fail the run: all of them, except those in the baseline or waived. So does an
    expired waiver."""

    def __init__(self, out: Result, baseline: set[str] | None = None, waivers: list[ConfigWaiver] | None = None,
                 *, subject: Subject = CONFIG, today: dt.date | None = None):
        self.out = out
        self.baseline = baseline
        self.waivers = waivers
        self.subject = subject
        today = today or dt.datetime.now(dt.timezone.utc).date()
        active = [w for w in waivers or [] if w.expires >= today]
        self.expired = [w for w in waivers or [] if w.expires < today]
        used: list[ConfigWaiver] = []
        self._waived = {}
        for o in out.objects:
            if hit := self._waiver(o, active, used):
                self._waived[o["kind"], o["path"]] = hit
        self.unused = [w for w in active if not any(w is u for u in used)]

    @staticmethod
    def _waiver(o: dict, active: list[ConfigWaiver], used: list[ConfigWaiver]) -> ConfigWaiver | None:
        # something that can't be read isn't accepted drift: it may hide any other
        if o["status"] not in DRIFT or o["status"] == "error":
            return None
        here = [w for w in active if w.covers(o)]
        for w in here:
            if w.field is None:
                used.append(w)
                return w
        by_field = [next((w for w in here if fnmatchcase(f["field"], w.field)), None) for f in o.get("fields", [])]
        hits = [w for w in by_field if w]
        used += hits
        # a difference in any other field still fails; the first of them to expire says until when
        return min(hits, key=lambda w: w.expires) if hits and len(hits) == len(by_field) else None

    def waiver(self, o: dict) -> ConfigWaiver | None:
        return self._waived.get((o["kind"], o["path"]))

    def known(self, o: dict) -> bool:
        return (self.baseline is not None and o["status"] in DRIFT and o["status"] != "error"
                and not self.waiver(o) and _same(o) in self.baseline)

    def fails(self, o: dict) -> bool:
        return o["status"] in DRIFT and not self.waiver(o) and not self.known(o)

    @property
    def failed(self) -> list[dict]:
        return [o for o in self.out.objects if self.fails(o)]

    @property
    def accepted(self) -> list[dict]:
        return [o for o in self.out.objects if self.known(o)]

    @property
    def waived(self) -> list[dict]:
        return [o for o in self.out.objects if self.waiver(o)]

    @property
    def fails_run(self) -> bool:
        return bool(self.failed or self.expired)

    def summary_lines(self) -> list[str]:
        """What the baseline and the waivers did, for people."""
        lines = []
        if self.baseline is not None or self.waivers is not None:
            parts = [f"{len(self.failed)} new"]
            if self.baseline is not None:
                parts.append(f"{len(self.accepted)} known")
            if self.waivers is not None:
                parts.append(f"{len(self.waived)} waived")
            lines.append(("Against the baseline: " if self.baseline is not None else "Drift: ") + ", ".join(parts) + ".")
        lines += [f"Waiver for {w.label()} expired on {w.expires} (owner {w.owner}): renew or remove it." for w in self.expired]
        lines += [f"Waiver for {w.label()} matches nothing now: remove it if the difference is fixed." for w in self.unused]
        return lines


def load_baseline(path: str) -> set[str]:
    try:
        doc = json.loads(Path(path).expanduser().read_text())
    except OSError as e:
        raise CliError(f"can't read {path}: {e.strerror or e}") from e
    except ValueError as e:
        raise CliError(f"{path} isn't JSON") from e
    objects = doc.get("objects") if isinstance(doc, dict) else None
    if not isinstance(objects, list) or not all(isinstance(o, dict) and "path" in o and "status" in o for o in objects):
        raise CliError(f"{path} isn't a baseline: make one by running the same comparison with -o {path}"
                       + ("" if path.endswith(".json") else " (a name ending in .json)"))
    # what was only waived isn't accepted for good: it's new again once the waiver expires
    return {_same(o) for o in objects if o["status"] in DRIFT and not o.get("waived")}


# --------------------------------------------------------------------------- the formats


def _one_line(v, width: int = 60) -> str:
    """A value on one line (a password policy's rules span several), cut to `width`."""
    if v is None:
        return "—"
    text = " ".join(str(v).split())
    return text if len(text) <= width else text[:width - 1] + "…"


def _counts(out: Result) -> str:
    return ", ".join(f"{n} {STATE_LABEL[k]}" for k, n in out.summary.items() if n)


def _name(o: dict) -> str:
    return o["path"].removeprefix("policy:") if o["kind"] == "policies" else o["path"]


def _what(o: dict) -> str:
    return f"{NOUN.get(o['kind'], o['kind'])} {_name(o)}"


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
        w = c.waiver(o)
        note = "  ".join(x for x in (o.get("address"), f"[{o['reason']}]" if o.get("reason") else "",
                                     f"(waived until {w.expires}: {w.reason})" if w else
                                     "(in the baseline)" if c.known(o) else "") if x)
        lines.append(f"{STATE_LABEL[o['status']]:<19} {_what(o)}" + (f"  {note}" if note else ""))
        lines += [f"{'':<22}{f['field']}: {_one_line(f['state'])} → {_one_line(f['vault'])}" for f in o.get("fields", [])]
    lines += ["", f"{len(c.out.objects)} compared, {c.subject.source.removeprefix('OpenTofu ')} → Vault: {_counts(c.out) or 'nothing'}."]
    lines += c.summary_lines()
    lines += [f"Missing right: {m}" for m in c.out.missing] + [f"Warning: {w}" for w in c.out.warnings]
    return "\n".join(lines) + "\n"


def json_(c: Check) -> str:
    objects = [o | {"waived": w.model_dump(mode="json", include={"owner", "reason", "expires"})} if (w := c.waiver(o)) else o
               for o in c.out.objects]
    doc = {"objects": objects, "summary": c.out.summary, "missing": c.out.missing, "warnings": c.out.warnings}
    if c.baseline is not None or c.waivers is not None:
        doc["new"] = [o["path"] for o in c.failed]
    if c.waivers is not None:
        doc["expired_waivers"] = [w.label() for w in c.expired]
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def markdown(c: Check, where: str) -> str:
    accepting = c.baseline is not None or c.waivers is not None
    title = (f"drift from {c.subject.source}" if c.failed else "expired waivers" if c.expired
             else "no new drift" if accepting else f"in step with {c.subject.source}")
    things = "policies" if c.subject.id == "policy-drift" else "objects"
    lines = [f"### Lockstep: {title}", "", f"{_md(where)}: {len(c.out.objects)} {things}, {_counts(c.out) or 'nothing to compare'}."]
    if accepting:
        lines.append(("Against the baseline: " if c.baseline is not None else "Drift: ") + ", ".join(
            [f"**{len(c.failed)} new**"] + ([f"{len(c.accepted)} known"] if c.baseline is not None else [])
            + ([f"{len(c.waived)} waived"] if c.waivers is not None else [])) + ".")
    found = c.failed + c.accepted + c.waived
    if found:
        lines += ["", "| | Object | Status | What differs | Resource |", "|---|---|---|---|---|"]
        for o in found[:MARKDOWN_ROWS]:
            w = c.waiver(o)
            state = f"waived until {w.expires}" if w else "**new**" if c.fails(o) else "known"
            lines.append(f"| {state} | {_md(NOUN.get(o['kind'], o['kind']))} {_code(_name(o))} | "
                         f"{STATE_LABEL[o['status']]} | {_md(_why(o))} | {_code(o['address']) if o.get('address') else ''} |")
        if len(found) > MARKDOWN_ROWS:
            lines += ["", f"and {len(found) - MARKDOWN_ROWS} more; see the full report."]
    for w in c.expired:
        lines += ["", f"**Expired waiver:** {_code(w.label())}, owner {_md(w.owner)}, expired {w.expires}."]
    for label, items in (("Missing right", c.out.missing), ("Warning", c.out.warnings)):
        for x in items:
            lines += ["", f"{label}: {_md(x)}"]
    return "\n".join(lines) + "\n"


def sarif(c: Check, where: str) -> str:
    """SARIF 2.1.0, for GitHub code scanning. Drift in the baseline is a note; waived drift is
    suppressed, with the waiver's reason."""
    results = []
    for o in c.out.objects:
        if o["status"] not in DRIFT:
            continue
        r = {
            "ruleId": f"{c.subject.id}/{o['status']}",
            "level": "error" if c.fails(o) else "note",
            "message": {"text": _message(o)},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(o["path"]), "uriBaseId": "VAULT"}},
                           "logicalLocations": [{"fullyQualifiedName": o.get("address") or o["path"], "kind": "resource"}]}],
            "partialFingerprints": {"lockstepFinding/v1": hashlib.sha256(
                json.dumps([where, o["kind"], o["path"], o["status"]]).encode()).hexdigest()},
        }
        if c.baseline is not None:
            r["baselineState"] = "unchanged" if c.known(o) else "new"
        if w := c.waiver(o):
            r["suppressions"] = [{"kind": "external", "status": "accepted", "justification": w.why()}]
        results.append(r)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Lockstep", "version": _version(), "informationUri": "https://getlockstep.cloud",
                                "rules": [{"id": f"{c.subject.id}/{k}", "name": k, "shortDescription": {"text": v}}
                                          for k, v in c.subject.rules.items()]}},
            "automationDetails": {"id": f"lockstep/{c.subject.id}/{where}/"},
            "originalUriBaseIds": {"VAULT": {"description": {"text": f"The Vault compared with {c.subject.source.replace('OpenTofu', 'the OpenTofu')}, {where}"}}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def junit(c: Check, where: str) -> str:
    """JUnit XML: a test case per object. Drift that fails the run is a failure; the rest is skipped.
    An expired waiver is a failure too."""
    suite = ET.Element("testsuite", name=f"lockstep {c.subject.command} {where}")
    counts = {"tests": len(c.out.objects) + len(c.expired), "failures": len(c.expired), "skipped": 0, "errors": 0}
    for o in c.out.objects:
        case = ET.SubElement(suite, "testcase", classname=f"{where}: {NOUN.get(o['kind'], o['kind'])}", name=_name(o))
        if c.fails(o):
            counts["failures"] += 1
            ET.SubElement(case, "failure", message=_message(o), type=o["status"])
        elif o["status"] != "equal":
            counts["skipped"] += 1
            w = c.waiver(o)
            ET.SubElement(case, "skipped", message=(f"waived, {w.why()}: " if w else "in the baseline: " if c.known(o) else "") + _message(o))
    for w in c.expired:
        case = ET.SubElement(suite, "testcase", classname=f"{where}: waiver", name=w.label())
        ET.SubElement(case, "failure", message=f"expired on {w.expires}, owner {w.owner}", type="expired_waiver")
    for k, v in counts.items():
        suite.set(k, str(v))
    root = ET.Element("testsuites", name="lockstep", **{k: str(v) for k, v in counts.items()})
    root.append(suite)
    ET.indent(root)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


# --------------------------------------------------------------------------- Prometheus


_SUCCESS = ("lockstep_config_check_success", "1 when the last configuration check ran, 0 when it couldn't (exit code 2).")
_SECONDS = ("lockstep_config_check_duration_seconds", "How long the last configuration check took.")


def prometheus(c: Check, labels: dict[str, str], seconds: float) -> str:
    g = [("lockstep_config_drift_objects", "Objects that differ, by status.", {"status": s}, c.out.summary[s]) for s in DRIFT]
    g += [("lockstep_config_drift_new_objects", "Differences that fail the check: not in the baseline and not waived.", {}, len(c.failed)),
          ("lockstep_config_waivers_expired", "Waivers that have expired, which fail the check.", {}, len(c.expired)),
          ("lockstep_config_check_failed", "1 when the last configuration check failed (exit code 1).", {}, int(c.fails_run)),
          (*_SUCCESS, {}, 1),
          ("lockstep_config_check_last_success_timestamp_seconds", "When a configuration check last ran (Unix time).", {}, round(time.time())),
          (*_SECONDS, {}, round(seconds, 3))]
    return _gauges(g, labels)


def prometheus_failure(seconds: float) -> str:
    """Only what a run that couldn't compare changes, so a Pushgateway keeps the last counts."""
    return _gauges([(*_SUCCESS, {}, 0), (*_SECONDS, {}, round(seconds, 3))], {})


def render(c: Check, fmt: Format, where: str, *, show_equal: bool = False, labels: dict[str, str] | None = None,
           seconds: float = 0) -> str:
    if fmt == "json":
        return json_(c)
    if fmt == "text":
        return text(c, show_equal=show_equal)
    if fmt == "prometheus":
        return prometheus(c, labels or {}, seconds)
    return {"markdown": markdown, "sarif": sarif, "junit": junit}[fmt](c, where)

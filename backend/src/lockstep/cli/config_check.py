"""The options `config compare --tofu-state` and `policy diff` share for running as a check: what's
accepted (a baseline, waivers), report files, and gauges for a Prometheus Pushgateway."""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

from ..config import Settings
from . import config_report, drift, pushgateway
from .config_report import Check, ConfigWaiver
from .connect import CliError

OPTIONS = ("baseline", "waivers", "require_signed", "output", "pushgateway", "name")  # those that ask for a check


def add_args(g) -> None:
    g.add_argument("--baseline", metavar="FILE",
                   help="accept the drift in this file, the .json of an earlier run: only drift it doesn't have "
                        "fails. Something that couldn't be read always fails")
    g.add_argument("--waivers", metavar="FILE",
                   help="accepted differences (YAML), each with path, owner, reason and expires, and optionally field "
                        "and status; an expired one fails the run")
    g.add_argument("--require-signed", action="store_true",
                   help="refuse waivers that aren't signed by a key in $LOCKSTEP_PLAN_TRUSTED_KEYS "
                        "(signed ones are always checked when trusted keys are set)")
    g.add_argument("-o", "--output", action="append", default=[], metavar="FILE",
                   help="also write the result here, in the format its name gives (.json, .md, .sarif, .xml for "
                        "JUnit, .prom for Prometheus; anything else is text); repeatable")
    g.add_argument("--name", metavar="NAME", help="what reports and metrics call this Vault (default: its host)")
    g.add_argument("--pushgateway", metavar="URL",
                   help="push gauges to this Prometheus Pushgateway (default: $LOCKSTEP_PUSHGATEWAY_URL)")
    g.add_argument("--pushgateway-job", metavar="NAME", default="lockstep", help="the Pushgateway job (default: lockstep)")


@dataclass
class Run:
    """A check being run: made before signing in, so a bad file fails first."""

    args: object
    name: str
    namespace: str
    policies: bool
    baseline: set[str] | None = None
    waivers: list[ConfigWaiver] | None = None
    notes: list[str] = field(default_factory=list)
    started: float = field(default_factory=time.perf_counter)

    @property
    def where(self) -> str:
        return self.name + (f" {self.namespace}" if self.namespace else "")

    @property
    def labels(self) -> dict[str, str]:
        return {"vault": self.name, "namespace": self.namespace, "check": "policies" if self.policies else "config"}

    @property
    def gateway(self) -> str | None:
        return self.args.pushgateway or os.environ.get("LOCKSTEP_PUSHGATEWAY_URL")

    async def compare(self, work: Callable[[], Awaitable]):
        """Run the comparison; when it can't, the Pushgateway is told and keeps its last counts."""
        try:
            return await work()
        except CliError:
            if self.gateway:
                try:
                    pushgateway.push(self.gateway, self.args.pushgateway_job, self.labels,
                                     config_report.prometheus_failure(time.perf_counter() - self.started), replace=False)
                except CliError as e:
                    print(f"lockstep: {e}", file=sys.stderr)
            raise

    def finish(self, check: Check) -> int:
        """Write the reports, push the gauges, and say how the run exits."""
        seconds = time.perf_counter() - self.started
        for path in self.args.output:
            body = config_report.render(check, config_report.format_for_path(path), self.where,
                                        show_equal=self.args.show_equal, labels=self.labels, seconds=seconds)
            try:
                Path(path).expanduser().write_text(body)
            except OSError as e:
                raise CliError(f"can't write {path}: {e.strerror or e}") from e
        if self.gateway:
            pushgateway.push(self.gateway, self.args.pushgateway_job, self.labels, config_report.prometheus(check, {}, seconds))
        return 1 if check.fails_run else 0


def start(args, settings: Settings, *, host: str, namespace: str | None, policies: bool) -> Run:
    if args.require_signed and not args.waivers:
        raise CliError("--require-signed checks the --waivers file: give one")
    if args.require_signed and args.baseline:
        raise CliError("--require-signed doesn't go with --baseline, which can't be signed here: use signed --waivers instead")
    run = Run(args=args, name=args.name or host, namespace=(namespace or "").strip("/"), policies=policies)
    if args.baseline:
        run.baseline = config_report.load_baseline(args.baseline)
    if args.waivers:
        f = drift.load_waivers_file(args.waivers, ConfigWaiver)
        note = drift.check_signed("config-waivers", f.body(), f.issuer, f.signature, drift.cli_keys(settings),
                                  args.waivers, args.require_signed or settings.require_signed)
        run.notes += [note] if note else []
        # one file can serve both checks: each takes its own
        run.waivers = [w for w in f.waivers if w.path.startswith("policy:") == policies]
    return run

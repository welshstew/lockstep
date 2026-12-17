"""The policy bundle's apply.sh: roles inline with every field, deletes last, plain POSIX sh."""

import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
from types import SimpleNamespace

from lockstep.policy.bundle import BundlePolicy, Deletes, build_bundle
from lockstep.policy.roles import FIELDS, RoleSpec, full_body
from test_policy_build import DIFF_SHIM

P = BundlePolicy(name="new", text='path "secret/*" { capabilities = ["read"] }\n')
K8S_ROLE = RoleSpec(kind="kubernetes", mount="kubernetes", name="payments",
                    body={"bound_service_account_names": ["a"], "bound_service_account_namespaces": ["n"],
                          "token_policies": ["p"]})

FAKE_VAULT = r"""#!/bin/sh
# records every call; stdin of `write <path> -` goes to $LOG.d/<path with / as _>
echo "$*" >> "$LOG"
case "$1 $2" in
  "policy read")
    case "$3" in
      new) exit 2 ;;
      change) printf 'old text\n'; exit 0 ;;
    esac ;;
  "write auth/"*)
    cat > "$LOG.d/$(echo "$2" | tr / _)" ;;
esac
case "$1" in
  read) exit 1 ;;
esac
exit 0
"""


def _zip(b: bytes) -> zipfile.ZipFile:
    return zipfile.ZipFile(io.BytesIO(b))


def _sh(b: bytes) -> str:
    return _zip(b).read("apply.sh").decode()


def _run(tmp_path, bundle: bytes, *args: str, check: bool = True):
    work = tmp_path / "bundle"
    _zip(bundle).extractall(work)
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "vault").write_text(FAKE_VAULT)
    (bin_ / "vault").chmod(0o755)
    if not shutil.which("diff"):  # slim images have no diffutils
        (bin_ / "diff").write_text(DIFF_SHIM.format(python=sys.executable))
        (bin_ / "diff").chmod(0o755)
    log = tmp_path / "calls.log"
    log.touch()
    (tmp_path / "calls.log.d").mkdir()
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "LOG": str(log)}
    out = subprocess.run(["/bin/sh", "apply.sh", *args], cwd=work, env=env, capture_output=True, text=True, check=check)
    calls = [line.split() for line in log.read_text().splitlines()]
    stdin = {p.name.replace("_", "/"): p.read_text() for p in (tmp_path / "calls.log.d").iterdir()}
    return SimpleNamespace(calls=calls, stdin=stdin, out=out.stdout, err=out.stderr, code=out.returncode)


def test_role_is_written_with_every_field_defaults_included():
    b = full_body("kubernetes", {"bound_service_account_names": ["a"], "bound_service_account_namespaces": ["n"], "token_policies": ["p"]})
    assert b["token_ttl"] == 0 and b["alias_name_source"] == "serviceaccount_uid" and set(b) == set(FIELDS["kubernetes"])


def test_roles_are_lines_in_apply_sh_not_json_files():
    z = _zip(build_bundle([P], version="t", roles=[K8S_ROLE]))
    assert not [n for n in z.namelist() if n.startswith("roles/")]
    sh = z.read("apply.sh").decode()
    assert sh.startswith("#!/bin/sh\n") and "<(" not in sh
    assert "role 'auth/kubernetes/role/payments' <<'JSON'" in sh and '"token_ttl": 0' in sh


def test_deletes_come_last_roles_before_policies():
    sh = _sh(build_bundle([P], version="t", roles=[K8S_ROLE], deletes=Deletes(policies=["legacy-batch"], roles=[("kubernetes", "old")])))
    assert sh.index("vault policy write") < sh.index("role 'auth/") < sh.index("delete_role 'auth/kubernetes/role/old'") < sh.index("delete_policy 'legacy-batch'")


def test_no_deletes_section_without_deletes():
    assert "# --- deletes" not in _sh(build_bundle([P], version="t"))


def test_readme_lists_deletes_and_notes():
    md = _zip(build_bundle([P], version="t", deletes=Deletes(policies=["legacy-batch"]), notes=["Only on the target, left alone: policy x"], target="prod")).read("README.md").decode()
    assert "## Deletes" in md and "`legacy-batch`" in md and "left alone: policy x" in md and "prod" in md


def test_dry_run_writes_nothing_and_counts(tmp_path):
    log = _run(tmp_path, build_bundle([P], version="t", roles=[K8S_ROLE], deletes=Deletes(policies=["legacy-batch"])), "--dry-run")
    assert not [c for c in log.calls if c[0] in ("write", "delete") or c[:2] == ["policy", "write"] or c[:2] == ["policy", "delete"]]
    assert "delete   legacy-batch" in log.out and "1 delete" in log.out


def test_real_run_pipes_role_json_to_vault_write(tmp_path):
    log = _run(tmp_path, build_bundle([P], version="t", roles=[K8S_ROLE]))
    assert ["write", "auth/kubernetes/role/payments", "-"] in log.calls
    assert json.loads(log.stdin["auth/kubernetes/role/payments"])["token_ttl"] == 0


def test_real_run_deletes_after_writes(tmp_path):
    log = _run(tmp_path, build_bundle([P], version="t", roles=[K8S_ROLE], deletes=Deletes(policies=["legacy-batch"], roles=[("kubernetes", "old")])))
    order = [" ".join(c) for c in log.calls if c[0] in ("write", "delete") or c[:2] in (["policy", "write"], ["policy", "delete"])]
    assert order[-2:] == ["delete auth/kubernetes/role/old", "policy delete legacy-batch"]


def test_changed_policy_shows_a_diff(tmp_path):
    ch = BundlePolicy(name="change", text="new text\n")
    log = _run(tmp_path, build_bundle([ch], version="t"), "--dry-run")
    assert "change   change" in log.out and "-old text" in log.out and "+new text" in log.out


def test_role_values_reach_vault_unexpanded(tmp_path):
    weird = RoleSpec(kind="jwt", mount="jwt", name="x", body={"role_type": "jwt", "user_claim": "sub",
                     "bound_claims": {"k": "JSON\n$(touch pwned)`id` '\"$HOME"}})
    log = _run(tmp_path, build_bundle([], version="t", roles=[weird]))
    assert json.loads(log.stdin["auth/jwt/role/x"]) == full_body("jwt", weird.body)
    assert not (tmp_path / "pwned").exists() and not (tmp_path / "bundle" / "pwned").exists()


def _changes(calls):
    return [c for c in calls if c[0] in ("write", "delete") or c[:2] in (["policy", "write"], ["policy", "delete"])]


def test_an_unknown_argument_is_refused_and_runs_nothing(tmp_path):
    b = build_bundle([P], version="t", roles=[K8S_ROLE], deletes=Deletes(policies=["legacy"]))
    for i, arg in enumerate(("--dryrun", "-n", "--dry-run --x")):
        log = _run(tmp_path / str(i), b, *arg.split(), check=False)
        assert log.code == 2 and "usage: sh apply.sh [--dry-run]" in log.err
        assert log.calls == []


def test_warnings_are_printed_exactly_at_the_start_of_every_run(tmp_path):
    note = "Warning: auth/k/role/x names policy a'b\n$(touch pwned)`id`\"q\"\nrm -rf /, which the target won't have"
    note = note.replace("\\n", "\n")
    b = build_bundle([P], version="t", notes=["Only on the target, left alone: policy x", note])
    for i, args in enumerate((("--dry-run",), ())):
        log = _run(tmp_path / str(i), b, *args)
        assert log.out.startswith(note + "\n"), log.out
        assert "left alone" not in log.out
        assert not (tmp_path / str(i) / "bundle" / "pwned").exists()
        assert all(c[0] in ("policy", "read", "write") for c in log.calls)


def test_readme_names_the_namespaces():
    def md(**kw):
        return _zip(build_bundle([P], version="t", **kw)).read("README.md").decode()
    m = md(source="dev", target="prod", source_namespace="team-a/", target_namespace="team-b/")
    assert "namespace `team-a/`" in m and "VAULT_NAMESPACE=team-b/" in m
    m = md(source="dev", target="prod", source_namespace="", target_namespace="")
    assert "root namespace" in m and "unset" in m
    m = md(source="dev", source_namespace="team-a/")
    assert "namespace `team-a/`" in m and "VAULT_NAMESPACE" in m
    assert "namespace" not in md().lower()

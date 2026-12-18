"""The Configuration tab: two Vaults' secrets engines and auth methods compared."""

import zipfile

import httpx
from playwright.sync_api import expect

from conftest import VAULT_B, sign_in_userpass


def test_compare_configuration(page, sandbox, vault_a, vault_b):
    tag = sandbox.replace("/", "")[-6:]
    vault_a.c.post(f"sys/mounts/e2e-cfg-{tag}", json={"type": "kv", "options": {"version": "2"}, "config": {"max_lease_ttl": "1h"}}).raise_for_status()
    vault_b.c.post(f"sys/mounts/e2e-cfg-{tag}", json={"type": "kv", "options": {"version": "2"}, "config": {"max_lease_ttl": "2h"}}).raise_for_status()
    try:
        sign_in_userpass(page, "left", "alice", vault="Vault A")
        sign_in_userpass(page, "right", "alice", vault="Vault B")
        page.get_by_role("tab", name="Configuration").click()
        page.get_by_role("button", name="Compare configuration").click()
        expect(page.locator(".overview.left")).to_contain_text("Version")
        if "+ent" in str(httpx.get(f"{VAULT_B}/v1/sys/seal-status", timeout=5).json().get("version")):
            # Vault Enterprise as Vault B (make test-enterprise): its licence, and none for Vault A.
            # alice is lockstep-admin on Vault B; whether that reads the licence or not, there's a row
            expect(page.locator(".overview.right")).to_contain_text("Licence")
            expect(page.locator(".overview.left")).not_to_contain_text("Licence")
        engines = page.get_by_role("region", name="Secrets engines")
        row = engines.locator(".policy-pair", has_text=f"e2e-cfg-{tag}/")
        expect(row).to_contain_text("Different")
        row.locator(".pair-head").click()
        expect(row.locator(".rule-diff")).to_contain_text("config.max_lease_ttl")
        expect(row.locator(".rule-diff")).to_contain_text("7200")
        expect(engines).to_contain_text("team-a-only/")  # only in Vault A
        expect(engines).not_to_contain_text("cubbyhole/")  # built-in mounts hidden
        page.get_by_text("Built-in mounts").click()
        page.get_by_text("Only differences").click()
        expect(engines).to_contain_text("cubbyhole/")
        roles = page.get_by_role("region", name="Engine roles and keys")
        key = roles.locator(".policy-pair", has_text="transit/keys/app-key")
        expect(key).to_contain_text("Different")
        key.locator(".pair-head").click()
        expect(key.locator(".rule-diff")).to_contain_text("deletion_allowed")
    finally:
        vault_a.c.delete(f"sys/mounts/e2e-cfg-{tag}")
        vault_b.c.delete(f"sys/mounts/e2e-cfg-{tag}")


def test_configuration_profile_pairs_different_paths(page, sandbox, vault_a, vault_b):
    tag = sandbox.replace("/", "")[-6:]
    vault_a.c.post(f"sys/mounts/kv-dev-{tag}", json={"type": "kv", "description": "dev settings", "options": {"version": "2"}}).raise_for_status()
    vault_b.c.post(f"sys/mounts/kv-prod-{tag}", json={"type": "kv", "description": "prod settings", "options": {"version": "2"}}).raise_for_status()
    try:
        sign_in_userpass(page, "left", "alice", vault="Vault A")
        sign_in_userpass(page, "right", "alice", vault="Vault B")
        page.get_by_role("tab", name="Configuration").click()
        page.get_by_role("button", name="New profile…").click()
        page.get_by_label("Name", exact=True).fill(f"e2e {tag}")
        page.get_by_label("Mount mappings").fill("kv-dev-* => kv-prod-*")
        page.get_by_label("Value rewrites").fill("dev => prod")
        page.get_by_role("button", name="Save profile").click()
        expect(page.get_by_label("Configuration profile")).to_have_value(f"personal:e2e {tag}")
        page.get_by_role("button", name="Compare configuration").click()
        engines = page.get_by_role("region", name="Secrets engines")
        page.get_by_text("Only differences").click()
        row = engines.locator(".policy-pair", has_text=f"kv-dev-{tag}/")
        expect(row).to_contain_text(f"⇄ kv-prod-{tag}/")
        expect(row).to_contain_text("Equal")
    finally:
        vault_a.c.delete(f"sys/mounts/kv-dev-{tag}")
        vault_b.c.delete(f"sys/mounts/kv-prod-{tag}")


def test_copy_tuning_to_the_other_side(page, sandbox, vault_a, vault_b):
    tag = sandbox.replace("/", "")[-6:]
    vault_a.c.post(f"sys/mounts/e2e-cp-{tag}", json={"type": "kv", "config": {"max_lease_ttl": "1h"}}).raise_for_status()
    vault_b.c.post(f"sys/mounts/e2e-cp-{tag}", json={"type": "kv", "config": {"max_lease_ttl": "2h"}}).raise_for_status()
    try:
        sign_in_userpass(page, "left", "alice", vault="Vault A")
        sign_in_userpass(page, "right", "alice", vault="Vault B")
        page.get_by_role("tab", name="Configuration").click()
        page.get_by_role("button", name="Compare configuration").click()
        engines = page.get_by_role("region", name="Secrets engines")
        row = engines.locator(".policy-pair", has_text=f"e2e-cp-{tag}/")
        row.locator(".pair-head").click()
        row.get_by_role("button", name="Copy tuning to Vault B…").click()
        dialog = page.get_by_role("dialog", name="Write policies and roles")
        expect(dialog.locator(".plan")).to_contain_text(f"secrets engine e2e-cp-{tag}/ tuning")
        dialog.locator("label.confirm input").check()
        dialog.get_by_role("button", name="Write", exact=True).click()
        expect(dialog.locator(".badge", has_text="Done")).to_have_count(1)
        dialog.get_by_role("button", name="Close").last.click()
        assert vault_b.c.get(f"sys/mounts/e2e-cp-{tag}/tune").json()["data"]["max_lease_ttl"] == 3600
        expect(engines.locator(".policy-pair", has_text=f"e2e-cp-{tag}/")).to_have_count(0)  # equal now, hidden
    finally:
        vault_a.c.delete(f"sys/mounts/e2e-cp-{tag}")
        vault_b.c.delete(f"sys/mounts/e2e-cp-{tag}")


def test_system_settings_and_audit_warning(page, sandbox, vault_a, vault_b):
    tag = sandbox.replace("/", "")[-6:]
    policy = 'length = 20\nrule "charset" {\n  charset = "abcdefghijklmnopqrstuvwxyz"\n}\n'
    vault_a.c.put(f"sys/policies/password/e2e-pp-{tag}", json={"policy": policy}).raise_for_status()
    vault_b.c.put(f"sys/policies/password/e2e-pp-{tag}", json={"policy": policy.replace("20", "32")}).raise_for_status()
    try:
        sign_in_userpass(page, "left", "alice", vault="Vault A")
        sign_in_userpass(page, "right", "alice", vault="Vault B")
        page.get_by_role("tab", name="Configuration").click()
        page.get_by_role("button", name="Compare configuration").click()
        system = page.get_by_role("region", name="System settings")
        row = system.locator(".policy-pair", has_text=f"password-policy/e2e-pp-{tag}")
        expect(row).to_contain_text("password policy")
        expect(row).to_contain_text("Different")
        row.locator(".pair-head").click()
        expect(row.locator(".rule-diff")).to_contain_text("length = 32")
        expect(page.locator(".config-warning").first).to_contain_text("No audit device")  # the dev Vaults log nothing
    finally:
        vault_a.c.delete(f"sys/policies/password/e2e-pp-{tag}")
        vault_b.c.delete(f"sys/policies/password/e2e-pp-{tag}")


def test_download_policies_and_roles_as_hcl_and_script(page, sandbox, tmp_path):
    sign_in_userpass(page, "left", "alice", vault="Vault A")
    page.get_by_role("tab", name="Configuration").click()
    panel = page.get_by_role("region", name="Download as OpenTofu")
    panel.get_by_role("button", name="Download as OpenTofu").click()
    with page.expect_download() as d:
        panel.get_by_role("button", name="Download policies and roles as HCL and script").click()
    d.value.save_as(tmp_path / "x.zip")
    with zipfile.ZipFile(tmp_path / "x.zip") as z:
        names = z.namelist()
    assert "apply.sh" in names and "policies/lockstep-limited.hcl" in names


def test_download_as_opentofu(page, sandbox, vault_a, tmp_path):
    tag = f"e2e-tofu-{sandbox.replace('/', '')[-6:]}"
    vault_a.c.post(f"sys/mounts/{tag}", json={"type": "kv", "options": {"version": "2"}}).raise_for_status()
    try:
        sign_in_userpass(page, "left", "alice", vault="Vault A")
        sign_in_userpass(page, "right", "alice", vault="Vault B")
        page.get_by_role("tab", name="Configuration").click()
        panel = page.get_by_role("region", name="Download as OpenTofu")
        panel.get_by_role("button", name="Download as OpenTofu").click()
        expect(panel.get_by_label("Include child namespaces")).to_have_count(0)  # Vault A has none
        for kind in ("Auth methods", "Policies", "Auth roles", "Database connections and roles", "Transit keys"):
            panel.get_by_label(kind).uncheck()
        panel.get_by_label("Objects to leave out").fill("pki-dev")
        with page.expect_download() as d:
            panel.get_by_role("button", name="Download", exact=True).click()
        assert d.value.suggested_filename.endswith("-opentofu.zip")
        d.value.save_as(tmp_path / "x.zip")
        with zipfile.ZipFile(tmp_path / "x.zip") as z:
            mounts = z.read("opentofu/mounts.tf").decode()
            names = z.namelist()
        assert f'"{tag}"' in mounts and "pki-dev" not in mounts
        assert "opentofu/README.md" in names and "opentofu/policies.tf" not in names
        expect(panel.get_by_role("status")).to_contain_text("Secrets engines:")
    finally:
        vault_a.c.delete(f"sys/mounts/{tag}")


def test_download_userpass_users_as_opentofu_warns_about_passwords(page, tmp_path):
    sign_in_userpass(page, "left", "alice", vault="Vault A")
    page.get_by_role("tab", name="Configuration").click()
    panel = page.get_by_role("region", name="Download as OpenTofu")
    panel.get_by_role("button", name="Download as OpenTofu").click()
    users = panel.get_by_label("Userpass users")
    expect(users).not_to_be_checked()  # only when asked for
    expect(panel.get_by_role("note")).to_have_count(0)
    users.check()
    expect(panel.get_by_role("note")).to_contain_text("any later change to a user through OpenTofu also sets its password")
    for kind in ("Secrets engines", "Policies", "Auth roles", "PKI roles", "Database connections and roles", "Transit keys",
                 "System settings and groups"):
        panel.get_by_label(kind).uncheck()
    with page.expect_download() as d:
        panel.get_by_role("button", name="Download", exact=True).click()
    d.value.save_as(tmp_path / "x.zip")
    with zipfile.ZipFile(tmp_path / "x.zip") as z:
        tf, readme = z.read("opentofu/users.tf").decode(), z.read("opentofu/README.md").decode()
    assert '"alice"' in tf and "password_wo" in tf and "## Userpass users" in readme

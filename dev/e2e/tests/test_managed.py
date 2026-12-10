"""Objects OpenTofu manages (the dev stack's Vault A: policy:e2e-managed-*) in the write review."""

from playwright.sync_api import expect

from conftest import choose_mount, sign_in_userpass


def test_a_managed_policy_is_marked_and_downloads_as_opentofu(page, sandbox, vault_a, tmp_path):
    name = f"e2e-managed-{sandbox.replace('/', '')[-6:]}"
    try:
        sign_in_userpass(page, "left", "alice", vault="Vault A")
        choose_mount(page, "left", "app-config", "payments")
        page.get_by_role("tab", name="Policies", exact=True).click()
        page.get_by_role("tab", name="Build & suggest").click()
        page.get_by_role("button", name="＋ New policy").click()
        page.get_by_label("Policy name").fill(name)
        page.get_by_label("Rule 1 where").fill("payments/**")
        expect(page.get_by_label("Generated HCL")).to_contain_text("payments")
        page.get_by_role("button", name="Write or download…").click()
        page.get_by_role("dialog", name="Download for an admin").get_by_role("button", name="Write to Vault A · app-config/payments…").click()

        dialog = page.get_by_role("dialog", name="Write policies and roles")
        expect(dialog.locator(".badge", has_text="OpenTofu")).to_be_visible()
        expect(dialog.locator(".notice.warn")).to_contain_text("its next apply reverts this")
        with page.expect_download() as dl:
            dialog.get_by_role("button", name="Download as OpenTofu change").click()
        path = tmp_path / dl.value.suggested_filename
        dl.value.save_as(path)
        assert path.name == "lockstep-change.tf"
        assert f'name   = "{name}"' in path.read_text() and "app-config/data/payments/*" in path.read_text()

        dialog.locator("label.confirm input").check()  # a warning only: it may still be written
        dialog.get_by_role("button", name="Write", exact=True).click()
        expect(dialog.locator(".badge", has_text="Done")).to_have_count(1)
    finally:
        vault_a.c.delete(f"sys/policies/acl/{name}")

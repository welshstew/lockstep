"""Certificate expiry dashboard through the UI."""

import re

import httpx
from playwright.sync_api import expect

from conftest import VAULT_B, choose_mount, sign_in_userpass


def test_expiry_dashboard(page):
    sign_in_userpass(page, "left", "alice", vault="Vault A")
    sign_in_userpass(page, "right", "alice", vault="Vault B")
    choose_mount(page, "left", "certs")
    choose_mount(page, "right", "certs")
    page.get_by_role("tab", name="Certificate expiry").click()
    page.get_by_role("button", name="Scan for certificates").click()

    table = page.locator(".expiry-table")
    expect(table.locator("tbody tr").first).to_be_visible()
    expired_tile = page.locator(".tile", has_text="Expired or not yet valid")
    expect(expired_tile.locator(".tile-n")).not_to_have_text("0")
    total = int(page.locator(".tile", has_text="All certificates").locator(".tile-n").inner_text())
    buckets = sum(int(t.locator(".tile-n").inner_text()) for t in page.locator(".tile").all()[:4])
    assert buckets == total  # every certificate is in exactly one bucket
    assert total >= 20
    # Vault Enterprise as Vault B (make test-enterprise): a line for its licence; none for Vault A
    lines = page.locator(".licence-line")
    if "+ent" in str(httpx.get(f"{VAULT_B}/v1/sys/seal-status", timeout=5).json().get("version")):
        expect(lines).to_have_count(1)
        expect(lines).to_contain_text("Vault Enterprise licence")
    else:
        expect(lines).to_have_count(0)

    # keystores opened with their sibling password key
    expect(table).to_contain_text("opened with “keystore.password”")
    expect(page.locator("details.locked summary")).to_contain_text("not fully checked")

    expired_tile.click()
    rows = table.locator("tbody tr")
    expect(rows.filter(has_text="old.example.com").first).to_be_visible()
    for status in rows.locator("td:first-child .badge").all_inner_texts():
        assert status in ("Expired", "Not yet valid")

    page.locator(".tile", has_text="All certificates").click()
    page.get_by_label("Hide CA certificates").check()
    expect(table).not_to_contain_text("Example Root CA")
    page.get_by_placeholder("Filter by name, path or key…").fill("jks-app")
    expect(rows).to_have_count(3)  # the JKS in both Vaults, plus Vault A's JCEKS built from the same key
    rows.first.get_by_role("button", name="Inspect").click()
    insp = page.locator("dialog.inspector")
    expect(insp.locator(".node-label").first).to_contain_text(re.compile("Java keystore"))
    assert page.locator("body").inner_text().count("changeit") == 0  # no values on the page


def test_issue_a_development_certificate(page, sandbox, vault_a):
    from conftest import choose_mount, sign_in_userpass
    sign_in_userpass(page, "left", "alice", vault="Vault A")
    choose_mount(page, "left", "app-config", sandbox)
    page.get_by_role("tab", name="Certificate expiry").click()
    page.locator(".pki-issue summary").click()
    page.get_by_label("Common name").fill("api.dev.internal")
    page.get_by_label("Other names").fill("www.dev.internal")
    page.get_by_text("Also store it in").click()
    page.get_by_role("button", name="Issue certificate").click()
    issued = page.get_by_role("region", name="Issued certificate")
    expect(issued).to_contain_text("api.dev.internal")
    expect(issued).to_contain_text("Lockstep Dev Root CA")
    expect(issued).to_contain_text(f"stored in app-config/{sandbox}/certs/api.dev.internal")
    stored = vault_a.get("app-config", f"{sandbox}/certs/api.dev.internal")
    assert stored["certificate"].startswith("-----BEGIN CERTIFICATE")


def test_scan_includes_pki_issued_certificates(page, sandbox):
    from conftest import choose_mount, sign_in_userpass
    sign_in_userpass(page, "left", "alice", vault="Vault A")
    choose_mount(page, "left", "app-config", sandbox)
    page.get_by_role("tab", name="Certificate expiry").click()
    page.get_by_text("Include PKI-issued certificates").click()
    page.get_by_role("button", name="Scan for certificates").click()
    table = page.locator(".expiry-table")
    expect(table).to_contain_text("Lockstep Dev Root CA")
    expect(table).to_contain_text("issuer/dev-root")

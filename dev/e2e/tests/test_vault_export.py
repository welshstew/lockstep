"""Vault exports through the UI: many mounts exported in one encrypted file, then imported into
the other Vault mount by mount, one renamed and both created."""

import json
import re
import uuid
from pathlib import Path

from playwright.sync_api import expect

from conftest import choose_mount, sign_in_userpass


def test_vault_export_and_import_with_new_mounts(page, vault_a, vault_b, tmp_path):
    tag = f"e2e-vx-{uuid.uuid4().hex[:6]}"
    one, two, renamed = f"{tag}-one", f"{tag}-two", f"{tag}-renamed"
    for m in (one, two):
        vault_a.c.post(f"sys/mounts/{m}", json={"type": "kv", "options": {"version": "2"}}).raise_for_status()
    vault_a.c.post(f"{two}/config", json={"max_versions": 4}).raise_for_status()
    vault_a.put(one, "app", {"k": "from-one"})
    vault_a.put(two, "db/creds", {"user": "app", "password": "vx-marker"})
    try:
        sign_in_userpass(page, "left", "alice", vault="Vault A")
        sign_in_userpass(page, "right", "alice", vault="Vault B")
        choose_mount(page, "left", "app-config")
        choose_mount(page, "right", "app-config")

        # ---- export both mounts in one encrypted file
        page.get_by_role("tab", name="Export & import").click()
        exp = page.locator("section[aria-label=Export]")
        exp.get_by_role("radio", name=re.compile("Many mounts")).check()
        exp.get_by_label("Mounts to export").fill(f"{tag}-*")
        with page.expect_download() as dl:
            exp.get_by_role("button", name="Export and download").click()
        path = tmp_path / dl.value.suggested_filename
        dl.value.save_as(path)
        assert path.name.startswith("lockstep-vault-export-") and path.name.endswith(".encrypted.json")
        assert "vx-marker" not in path.read_text() and tag not in path.read_text()  # names are encrypted too
        expect(exp).to_contain_text("2 mounts, 2 secrets")
        exp.get_by_role("button", name="Show export key").click()
        key = exp.get_by_label("Export key", exact=True).inner_text()

        # ---- open it on Import, rename one mount, create both
        imp = page.locator("section[aria-label=Import]")
        imp.get_by_label("Export file").set_input_files(str(path))
        imp.get_by_label("Export key", exact=True).fill(key)
        imp.get_by_role("button", name="Open").click()
        expect(imp.locator(".file-chip")).to_contain_text("Vault export · 2 mounts · 2 secrets")
        imp.get_by_label("Import into").select_option("right")
        # A file from a Vault without namespaces can still go into one: the column is always there
        expect(imp.get_by_label(f"Target namespace for {one}")).to_have_value("")
        imp.get_by_label(f"Target mount for {two}").fill(renamed)
        imp.get_by_label(re.compile("Create missing mounts")).check()
        imp.get_by_role("button", name="Preview import").click()
        prev = imp.locator(".import-preview")
        expect(prev.locator(".section-head", has_text=one)).to_contain_text("New mount (KV v2)")
        expect(prev.locator(".section-head", has_text=renamed)).to_contain_text("New mount (KV v2)")
        expect(prev).not_to_contain_text("vx-marker")
        prev.locator("label.confirm input").check()
        prev.get_by_role("button", name="Import").click()
        expect(imp.locator(".import-preview[role=status]")).to_contain_text("2 mounts created, 2 secrets written")
        with page.expect_download() as dl:
            imp.get_by_role("button", name="Make an undo plan").click()
        plan = json.loads(Path(dl.value.path()).read_text())
        assert {(e["vault"]["mount"], e["path"], e["action"]) for e in plan["entries"]} == {
            (one, "app", "delete"), (renamed, "db/creds", "delete")}
        expect(imp.get_by_text("created mounts stay")).to_be_visible()
        assert vault_b.get(one, "app") == {"k": "from-one"}
        assert vault_b.get(renamed, "db/creds") == {"user": "app", "password": "vx-marker"}
        assert vault_b.c.get(f"{renamed}/config").json()["data"]["max_versions"] == 4
    finally:
        for v in (vault_a, vault_b):
            for m in (one, two, renamed):
                v.c.delete(f"sys/mounts/{m}")

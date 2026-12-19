"""The Browse tab: the tree, a secret's values and versions, and editing with check-and-set."""

import re

from playwright.sync_api import expect

from conftest import BASE, choose_mount, sign_in_userpass


def open_browse(page, prefix, user="alice"):
    sign_in_userpass(page, "left", user, vault="Vault A")
    choose_mount(page, "left", "app-config", prefix)
    page.get_by_role("tab", name="Browse", exact=True).click()


def tree(page):
    return page.get_by_role("navigation", name="Secrets")


def test_browse_is_the_default_tab(browser):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    page.goto(BASE)
    expect(page.get_by_role("tab", name="Browse", exact=True)).to_have_attribute("aria-selected", "true")
    expect(page.get_by_role("tab").first).to_have_text("Browse")
    ctx.close()


def test_tree_show_copyable_value_versions_and_diff(page, sandbox, vault_a):
    vault_a.put("app-config", f"{sandbox}/svc/db", {"user": "u", "pw": "one"})
    vault_a.put("app-config", f"{sandbox}/svc/db", {"user": "u", "pw": "two", "port": "5432"})
    vault_a.put("app-config", f"{sandbox}/top", {"k": "v"})
    open_browse(page, sandbox)
    t = tree(page)
    expect(t.get_by_role("button", name="svc/")).to_be_visible()
    t.get_by_role("button", name="svc/").click()
    t.get_by_role("button", name="db", exact=True).click()
    panel = page.locator(".secret-panel")
    expect(panel.locator(".crumbs")).to_contain_text("svc/db")
    pw = panel.locator("tr", has=page.locator("td.key", has_text=re.compile("^pw$")))
    expect(pw.locator("td.bval")).to_contain_text("••••")
    pw.get_by_role("button", name="Show").click()
    expect(pw.locator("td.bval")).to_contain_text("two")
    expect(pw.get_by_role("button", name="Copy")).to_be_visible()
    # The address is a link to this secret
    assert re.search(rf"#/browse/app-config/{sandbox}/svc/db$", page.url)

    panel.get_by_role("button", name=re.compile(r"^v1 ")).click()
    expect(panel.locator(".panel-head")).to_contain_text("viewing v1 of 2")
    panel.get_by_role("button", name="Compare with v2").click()
    diff = panel.locator(".version-diff")
    expect(diff.locator("tr.added")).to_contain_text("port")
    expect(diff.locator("tr.changed")).to_contain_text("pw")

    # The link opens the same secret after a reload
    page.reload()
    expect(page.locator(".secret-panel .crumbs")).to_contain_text("svc/db")


def test_edit_inline_save_and_conflict(page, sandbox, vault_a):
    vault_a.put("app-config", f"{sandbox}/cfg", {"user": "u", "old": "x"})
    open_browse(page, sandbox)
    tree(page).get_by_role("button", name="cfg", exact=True).click()
    panel = page.locator(".secret-panel")
    user = panel.locator("tr", has=page.locator("td.key", has_text=re.compile("^user$")))
    user.get_by_role("button", name="Edit").click()
    box = panel.get_by_label("New value for user")
    expect(box).to_have_value("u")  # starts from the current value
    box.fill("u2")
    user.get_by_role("button", name="Set value").click()
    panel.locator("tr", has=page.locator("td.key", has_text=re.compile("^old$"))).get_by_role("button", name="Delete").click()
    panel.get_by_label("New key name").fill("added")
    panel.get_by_role("button", name="＋ Add key").click()
    panel.get_by_label("New value for added").fill("new!")
    panel.locator("tr", has=page.locator("td.key", has_text=re.compile("^added"))).get_by_role("button", name="Set value").click()
    confirm = panel.get_by_role("region", name="Unsaved changes")
    expect(confirm).to_contain_text("3 unsaved changes")
    expect(confirm).to_contain_text("becomes v2")
    confirm.get_by_role("button", name="Save").click()
    expect(panel.locator(".notice", has_text="Saved as v2")).to_be_visible()
    assert vault_a.get("app-config", f"{sandbox}/cfg") == {"user": "u2", "added": "new!"}

    # Someone else writes meanwhile: the next save is a conflict, and nothing is written.
    # (Wait for the panel to have reloaded v2 first, or it might load their v3 instead.)
    expect(panel.locator(".panel-head")).to_contain_text("v2 ·")
    vault_a.put("app-config", f"{sandbox}/cfg", {"user": "theirs"})
    panel.locator("tr", has=page.locator("td.key", has_text=re.compile("^user$"))).get_by_role("button", name="Edit").click()
    panel.get_by_label("New value for user").fill("mine")
    panel.get_by_role("button", name="Set value").click()
    panel.get_by_role("region", name="Unsaved changes").get_by_role("button", name="Save").click()
    expect(panel.locator(".notice.error")).to_contain_text("Changed since you loaded it")
    assert vault_a.get("app-config", f"{sandbox}/cfg") == {"user": "theirs"}


def test_new_secret_rollback_delete_and_undelete(page, sandbox, vault_a):
    vault_a.put("app-config", f"{sandbox}/keep", {"k": "v"})
    open_browse(page, sandbox)
    t = tree(page)
    t.get_by_role("button", name=re.compile("New secret")).click()
    t.get_by_label("New secret name").fill("fresh")
    t.get_by_role("button", name="Create").click()
    panel = page.locator(".secret-panel")
    panel.get_by_label("New key name").fill("a")
    panel.get_by_role("button", name="＋ Add key").click()
    panel.get_by_label("New value for a").fill("1")
    panel.get_by_role("button", name="Set value").click()
    panel.get_by_role("region", name="Unsaved changes").get_by_role("button", name="Save").click()
    expect(panel.locator(".notice", has_text="Saved as v1")).to_be_visible()
    expect(t.get_by_role("button", name="fresh", exact=True)).to_be_visible()
    vault_a.put("app-config", f"{sandbox}/fresh", {"a": "2"})
    page.reload()
    panel = page.locator(".secret-panel")
    panel.get_by_role("button", name=re.compile(r"^v1 ")).click()
    panel.get_by_role("button", name="Roll back to v1").click()
    panel.get_by_role("alertdialog").get_by_role("button", name="Confirm").click()
    expect(panel.locator(".notice", has_text="Saved as v3")).to_be_visible()
    assert vault_a.get("app-config", f"{sandbox}/fresh") == {"a": "1"}
    expect(panel.locator(".notice", has_text="Saved as v3").get_by_role("button", name="Make an undo plan")).to_be_visible()

    panel.get_by_role("button", name="Delete latest").click()
    panel.get_by_role("alertdialog").get_by_role("button", name="Confirm").click()
    expect(panel.locator(".notice.warn", has_text="latest version (v3) is deleted")).to_be_visible()
    panel.get_by_role("button", name="Undelete v3").click()
    panel.get_by_role("alertdialog").get_by_role("button", name="Confirm").click()
    expect(panel.locator(".notice.warn", has_text="is deleted")).to_have_count(0)
    assert vault_a.get("app-config", f"{sandbox}/fresh") == {"a": "1"}


def test_edit_waits_for_the_current_value(page, sandbox, vault_a):
    """Edit opens before the values arrive; until they do the editor is read-only, so typing can't be mixed
    into the value when it lands (seen as '22b' for '2b')."""
    vault_a.put("app-config", f"{sandbox}/slow", {"k": "2"})
    held = []
    page.route("**/api/browse/values**", lambda r: held.append(r))
    open_browse(page, sandbox)
    tree(page).get_by_role("button", name="slow", exact=True).click()
    panel = page.locator(".secret-panel")
    panel.get_by_role("button", name="Edit").click()
    box = panel.get_by_label("New value for k")
    expect(box).not_to_be_editable()
    expect(box).to_have_attribute("placeholder", "Loading the current value…")
    for _ in range(100):  # the held request reaches the route handler while Playwright waits
        if held:
            break
        page.wait_for_timeout(50)
    assert held, "the values request never came"
    for r in held:
        r.continue_()
    page.unroute("**/api/browse/values**")
    expect(box).to_have_value("2")
    expect(box).to_be_editable()
    box.fill("2b")
    expect(box).to_have_value("2b")


def test_an_editor_is_never_empty_and_editable_while_its_value_lands(page, sandbox, vault_a):
    """Typing into that moment mixed the loaded value into what was typed ("2" + "2b" = "22b")."""
    vault_a.put("app-config", f"{sandbox}/one", {"k": "1"})
    open_browse(page, sandbox)
    tree(page).get_by_role("button", name="one", exact=True).click()
    panel = page.locator(".secret-panel")
    expect(panel.get_by_role("button", name="Edit")).to_be_visible()
    page.evaluate("""() => {
        window.__emptyEditable = 0;
        new MutationObserver(() => {
            for (const t of document.querySelectorAll(".value-editor textarea")) if (!t.readOnly && t.value === "") window.__emptyEditable++;
        }).observe(document.body, { subtree: true, childList: true, attributes: true, characterData: true });
    }""")
    panel.get_by_role("button", name="Edit").click()  # before the values are read: they load now
    expect(panel.get_by_label("New value for k")).to_have_value("1")
    assert page.evaluate("window.__emptyEditable") == 0


def test_stage_changes_and_review(page, sandbox, vault_a, tmp_path):
    vault_a.put("app-config", f"{sandbox}/one", {"k": "1"})
    vault_a.put("app-config", f"{sandbox}/two", {"k": "2"})
    open_browse(page, sandbox)
    page.get_by_label("Stage changes").check()
    for name, val in (("one", "1b"), ("two", "2b")):
        tree(page).get_by_role("button", name=name, exact=True).click()
        panel = page.locator(".secret-panel")
        panel.get_by_role("button", name="Edit").click()
        panel.get_by_label("New value for k").fill(val)
        panel.get_by_role("button", name="Set value").click()
        panel.get_by_role("region", name="Unsaved changes").get_by_role("button", name="Stage").click()
    expect(page.get_by_role("region", name="Staged edits")).to_contain_text("2 changes staged in 2 secrets")
    page.get_by_role("button", name="Review & apply…").click()
    dialog = page.locator("dialog.review")
    dialog.get_by_role("button", name="Apply 2 changes").click()
    expect(dialog.locator(".badge", has_text="applied")).to_have_count(2)
    assert vault_a.get("app-config", f"{sandbox}/one") == {"k": "1b"}
    assert vault_a.get("app-config", f"{sandbox}/two") == {"k": "2b"}

    # Undo the whole review with an undo plan, applied in Sync plans
    with page.expect_download() as dl:
        dialog.get_by_role("button", name="Make an undo plan").click()
    undo = tmp_path / dl.value.suggested_filename
    dl.value.save_as(undo)
    expect(dialog.get_by_role("button", name=re.compile("Undo plan saved as"))).to_be_disabled()
    dialog.locator(".review-foot").get_by_role("button", name="Close").click()
    page.get_by_role("tab", name="Sync plans").click()
    page.get_by_label("Plan file").set_input_files(undo)
    page.get_by_role("button", name="Check undo plan").click()
    expect(page.locator(".plan-table .badge", has_text="Can be undone")).to_have_count(2)
    page.get_by_label(re.compile("Put back 2 secrets")).check()
    page.get_by_role("button", name="Apply undo plan").click()
    expect(page.locator(".notice", has_text="Undone: 2 of 2")).to_be_visible()
    assert vault_a.get("app-config", f"{sandbox}/one") == {"k": "1"}
    assert vault_a.get("app-config", f"{sandbox}/two") == {"k": "2"}


def test_find_and_no_access(page, sandbox, vault_a):
    vault_a.put("app-config", f"{sandbox}/deep/er/needle", {"k": "v"})
    open_browse(page, sandbox)
    page.get_by_label("Find secrets").fill("needle")
    page.get_by_label("Find secrets").press("Enter")
    expect(tree(page)).to_contain_text("1 match")
    tree(page).get_by_role("button", name=f"{sandbox}/deep/er/needle").click()
    expect(page.locator(".secret-panel .crumbs")).to_contain_text("needle")


def test_carol_cannot_open_restricted(page):
    open_browse(page, "", user="carol")
    t = tree(page)
    t.get_by_role("button", name="restricted/").click()
    expect(t).to_contain_text("can’t list this folder")


def test_edit_metadata_and_see_who_wrote_it(page, sandbox, vault_a):
    vault_a.put("app-config", f"{sandbox}/meta", {"k": "v"})
    open_browse(page, sandbox)
    tree(page).get_by_role("button", name="meta", exact=True).click()
    panel = page.locator(".secret-panel")
    panel.locator("details.metadata summary").click()
    panel.get_by_role("button", name="Edit metadata").click()
    panel.get_by_label("Max versions").fill("7")
    panel.get_by_role("button", name="＋ Add label").click()
    panel.get_by_label("Custom metadata 1 key").fill("owner")
    panel.get_by_label("Custom metadata 1 value").fill("payments")
    panel.get_by_role("button", name="Save metadata").click()
    expect(panel.locator(".notice", has_text="Metadata saved")).to_be_visible()
    meta = vault_a.c.get(f"app-config/metadata/{sandbox}/meta").json()["data"]
    assert meta["max_versions"] == 7 and meta["custom_metadata"] == {"owner": "payments"}

    # Edit a value as alice: the version says who wrote it
    panel.get_by_role("button", name="Edit").click()
    panel.get_by_role("button", name="Generate").click()
    assert len(panel.get_by_label("New value for k").input_value()) == 32
    panel.get_by_role("button", name="Set value").click()
    panel.get_by_role("region", name="Unsaved changes").get_by_role("button", name="Save").click()
    expect(panel.locator(".panel-head")).to_contain_text("by userpass-alice")


def test_share_once_and_open_it(page, sandbox, vault_a):
    vault_a.put("app-config", f"{sandbox}/creds", {"user": "svc", "pw": "s3cret"})
    open_browse(page, sandbox)
    tree(page).get_by_role("button", name="creds", exact=True).click()
    panel = page.locator(".secret-panel")
    panel.get_by_role("button", name="Share once…").click()
    share = page.get_by_role("region", name="Share once")
    share.get_by_label("user").uncheck()
    share.get_by_role("button", name="Create one-time token").click()
    expect(share.get_by_label("Wrapping token", exact=True)).to_have_text("••••••••••••")  # masked until shown
    share.get_by_role("button", name="Show wrapping token").click()
    token = share.get_by_label("Wrapping token", exact=True).inner_text()
    assert len(token) > 20

    page.get_by_role("button", name="Open a shared token…").click()
    dialog = page.get_by_role("dialog", name="Open a shared token")
    dialog.get_by_label("Shared token").fill(token)
    dialog.get_by_role("button", name="Check").click()
    expect(dialog.locator(".notice.info")).to_contain_text("expires")
    dialog.get_by_role("button", name="Open (works once)").click()
    expect(dialog.locator(".plan-keys")).to_contain_text("s3cret")
    expect(dialog.locator(".plan-keys")).not_to_contain_text("svc")


def test_snippets_and_theme(page, sandbox, vault_a):
    vault_a.put("app-config", f"{sandbox}/snip", {"user": "u"})
    open_browse(page, sandbox)
    tree(page).get_by_role("button", name="snip", exact=True).click()
    page.locator(".secret-panel").get_by_role("button", name="Snippets").click()
    snippets = page.locator(".snippets")
    expect(snippets).to_contain_text(f"vault kv get -mount=app-config {sandbox}/snip")
    expect(snippets).to_contain_text("user=<user>")
    expect(snippets).to_contain_text('resource "vault_kv_secret_v2"')
    # values only through write-only data_json_wo and ephemeral variables, never into state
    expect(snippets).to_contain_text('"user" = var.user')
    expect(snippets).to_contain_text("data_json_wo_version = 1")
    expect(snippets).to_contain_text("ephemeral = true")
    expect(snippets).to_contain_text('ephemeral "vault_kv_secret_v2"')
    expect(snippets).not_to_contain_text("data_json = ")
    expect(snippets).not_to_contain_text("=u ")
    page.get_by_label("Theme").select_option("dark")
    assert page.evaluate("document.documentElement.dataset.theme") == "dark"
    page.reload()
    assert page.evaluate("document.documentElement.dataset.theme") == "dark"


def test_yaml_view_masks_values(page, sandbox, vault_a):
    vault_a.put("app-config", f"{sandbox}/yaml", {"user": "svc", "pw": "s3cret", "port": 5432})
    open_browse(page, sandbox)
    tree(page).get_by_role("button", name="yaml", exact=True).click()
    panel = page.locator(".secret-panel")
    panel.get_by_role("button", name="YAML").click()
    yaml = panel.get_by_label("Secret as YAML")
    expect(yaml).to_contain_text('pw: "••••••••"')
    expect(yaml).not_to_contain_text("s3cret")
    page.get_by_text("Show values", exact=True).click()
    expect(yaml).to_contain_text("pw: s3cret")
    expect(yaml).to_contain_text("port: 5432")


def test_start_a_policy_for_this_folder(page, sandbox, vault_a):
    vault_a.put("app-config", f"{sandbox}/svc", {"user": "u"})
    open_browse(page, sandbox)
    tree(page).get_by_role("button", name="svc", exact=True).click()
    page.locator(".secret-panel").get_by_role("button", name="Policy for this folder…").click()
    expect(page.get_by_role("tab", name="Policies", exact=True)).to_have_attribute("aria-selected", "true")
    expect(page.get_by_label("Policy name")).to_have_value(re.compile(r"^app-config-.*-read$"))
    expect(page.get_by_label("Rule 1 where")).to_have_value(f"{sandbox}/**")
    expect(page.get_by_label("Generated HCL")).to_contain_text(f'path "app-config/data/{sandbox}/*"')


def test_compare_this_folder_shows_the_prefix_and_clears_it(page, sandbox, vault_a):
    vault_a.put("app-config", f"{sandbox}/svc", {"user": "u"})
    open_browse(page, sandbox)
    tree(page).get_by_role("button", name="svc", exact=True).click()
    page.locator(".secret-panel").get_by_role("button", name="Compare this folder…").click()
    sign_in_userpass(page, "right", "alice", vault="Vault B")
    choose_mount(page, "right", "app-config")
    chip = page.locator(".scope-chip.left")
    expect(chip).to_contain_text(f"Left: only under app-config/{sandbox}/")
    page.get_by_role("button", name=re.compile(r"^\s*Compare$")).click()
    expect(page.locator(".cols-head")).to_be_visible()
    chip.get_by_role("button", name="Compare the whole mount on the left side").click()
    expect(page.locator(".scope-chip")).to_have_count(0)
    expect(page.locator(".cols-head")).to_be_visible()  # compared again, over the whole mount
    expect(page.locator(".secret-path", has_text="payments/db")).to_have_count(1)


def test_clear_the_prefix_on_a_collapsed_side(page, sandbox):
    sign_in_userpass(page, "left", "alice", vault="Vault A")
    choose_mount(page, "left", "app-config", "payments")
    card = page.locator("section.side-card.left")
    page.get_by_role("button", name="Collapse the left side").click()
    expect(card.locator(".side-summary")).to_contain_text("app-config/payments")
    card.get_by_role("button", name="Clear the path prefix on the left side").click()
    expect(card.locator(".side-summary .where")).to_have_text("app-config")
    expect(card.get_by_role("button", name="Clear the path prefix on the left side")).to_have_count(0)


def test_key_actions_sit_on_one_line(page, sandbox, vault_a):
    vault_a.put("app-config", f"{sandbox}/one", {"user": "u"})
    open_browse(page, sandbox)
    tree(page).get_by_role("button", name="one", exact=True).click()
    tools = page.locator(".browse-keys td.tools").first
    show, inspect = tools.get_by_role("button", name="Show"), tools.get_by_role("button", name="Inspect")
    assert abs(show.bounding_box()["y"] - inspect.bounding_box()["y"]) < 4  # side by side, not stacked


def test_browse_picks_one_connection_from_the_list(page, sandbox, vault_a, vault_b):
    """Browse shows every connection in one list; the chosen one is browsed, and another is one click away."""
    vault_a.put("app-config", f"{sandbox}/svc/db", {"user": "a"})
    vault_b.put("app-config", f"{sandbox}/only-b", {"user": "b"})
    sign_in_userpass(page, "left", "alice", vault="Vault A")
    choose_mount(page, "left", "app-config", sandbox)
    sign_in_userpass(page, "right", "alice", vault="Vault B")
    choose_mount(page, "right", "app-config", sandbox)
    page.get_by_role("tab", name="Browse", exact=True).click()

    expect(page.locator("section.side-card")).to_have_count(0)  # no left/right cards on Browse
    pick = page.get_by_role("radiogroup", name="Connection to browse")
    expect(pick.get_by_role("radio")).to_have_count(2)
    expect(pick.get_by_role("radio", name=re.compile("^Browse Vault A "))).to_have_attribute("aria-checked", "true")
    expect(tree(page).get_by_role("button", name="svc/")).to_be_visible()

    # Vault B is on the right side already: it starts on that side's mount and prefix
    pick.get_by_role("radio", name=re.compile("^Browse Vault B ")).click()
    expect(page.locator(".browse .scope")).to_contain_text("Vault B")
    expect(tree(page).get_by_role("button", name="only-b", exact=True)).to_be_visible()

    # Sign in to another without leaving Browse: the new connection is chosen, then a mount
    pane = page.get_by_label("Connections", exact=True)
    pane.get_by_role("group", name="Sign in to another").get_by_role("button", name="Vault A", exact=True).click()
    pane.get_by_role("button", name="Username", exact=True).click()
    pane.get_by_label("Username").fill("bob")
    pane.get_by_label("Password").fill("password")
    pane.get_by_role("button", name="Connect", exact=True).click()
    expect(pick.get_by_role("radio")).to_have_count(3)
    expect(pick.get_by_role("radio", name=re.compile("userpass-bob"))).to_have_attribute("aria-checked", "true")
    sel = pane.locator("label.field", has_text="secret engine").locator("select")
    expect(sel.locator("option[value='app-config']")).to_have_count(1)
    sel.select_option(value="app-config")
    pane.get_by_placeholder("e.g. payments/").fill(sandbox)
    expect(tree(page).get_by_role("button", name="svc/")).to_be_visible()

    # The jump buttons put the browsed folder on the left side
    tree(page).get_by_role("button", name="svc/").click()
    tree(page).get_by_role("button", name="db", exact=True).click()
    page.locator(".secret-panel").get_by_role("button", name="Compare this folder…").click()
    expect(page.locator(".scope-chip.left")).to_contain_text(f"app-config/{sandbox}/svc/")
    expect(page.locator("section.side-card.left")).to_be_visible()


def test_an_older_browse_link_with_a_side_still_opens(page, sandbox, vault_a):
    vault_a.put("app-config", f"{sandbox}/svc/db", {"user": "u"})
    open_browse(page, sandbox)
    page.goto(f"{BASE}#/browse/left/app-config/{sandbox}/svc/db")
    page.reload()
    expect(page.locator(".secret-panel .crumbs")).to_contain_text("svc/db")

"""Policies -> Review an OpenTofu plan. Secrets in the plan must never leave the browser."""

import json

from playwright.sync_api import expect

from conftest import sign_in_userpass

MARKER = "plan-secret-that-must-not-leave"
READ = 'path "app-config/data/payments/*" { capabilities = ["read"] }'
WRITE = 'path "app-config/data/payments/*" { capabilities = ["read", "update"] }'


def rc(type_, name, before, after, actions=("update",), **change):
    return {"address": f"{type_}.{name}", "mode": "managed", "type": type_,
            "provider_name": "registry.opentofu.org/hashicorp/vault",
            "change": {"actions": list(actions), "before": before, "after": after, "after_unknown": {}, **change}}


PLAN = {
    "format_version": "1.2", "terraform_version": "1.13.10",
    "variables": {"db_password": {"value": MARKER}},
    "planned_values": {"root_module": {"resources": [{"values": {"data_json": MARKER}}]}},
    "prior_state": {"values": {"root_module": {"resources": [{"values": {"data_json": MARKER}}]}}},
    "configuration": {"provider_config": {"vault": {"name": "vault", "expressions": {"token": {"constant_value": MARKER}}},
                                          "aws": {"name": "aws", "expressions": {"secret_key": {"constant_value": MARKER}}}}},
    "resource_changes": [
        rc("vault_kv_secret_v2", "db", None, {"data_json": MARKER}, ("create",)),
        rc("vault_policy", "app", {"name": "app", "policy": READ, "id": MARKER}, {"name": "app", "policy": WRITE, "id": MARKER},
           before_sensitive={"x": MARKER}),
        rc("vault_policy", "same", {"name": "same", "policy": READ}, {"name": "same", "policy": READ + "\n"}),
        rc("vault_jwt_auth_backend", "jwt", {"path": "jwt"}, {"path": "jwt", "oidc_client_secret": MARKER,
                                                             "jwks_url": "https://elsewhere.example/jwks"}),
    ],
}


def choose(page, doc, name="plan.json"):
    page.get_by_label("Choose an OpenTofu plan").set_input_files(
        {"name": name, "mimeType": "application/json", "buffer": (doc if isinstance(doc, str) else json.dumps(doc)).encode()})


def open_review(page):
    page.get_by_role("tab", name="Policies", exact=True).click()
    page.get_by_role("tab", name="Review an OpenTofu plan").click()


def row(page, text):
    return page.locator(".policy-pair").filter(has=page.locator(".pair-head", has_text=text))


def test_review_a_plan_secret_by_secret_and_its_secrets_stay_here(page, sandbox):
    sign_in_userpass(page, "left", "alice", vault="Vault A")
    sent = []
    page.on("request", lambda r: sent.append(r.post_data or ""))
    open_review(page)
    choose(page, PLAN)

    expect(page.locator(".plan-review-summary")).to_contain_text("2 changes in access")
    expect(page.locator(".plan-review-summary")).to_contain_text("1 other change not sent")
    app = row(page, "vault_policy.app")
    expect(app.locator(".badge")).to_have_text("Widens")
    expect(app.locator(".rule-diff")).to_contain_text("app-config/data/payments/*")
    expect(app.locator(".review-effects")).to_contain_text("Write gained on")
    expect(row(page, "vault_policy.same").locator(".badge")).to_have_text("Formatting")
    expect(row(page, "vault_jwt_auth_backend.jwt")).to_contain_text("now trusts https://elsewhere.example/jwks")

    app.get_by_role("button", name="Show each secret on app-config").click()
    db = app.locator(".access-compare tbody tr").filter(has_text="payments/db")
    expect(db.locator(".pcell.differs")).to_have_count(1)
    expect(app.locator(".access-compare .legend")).to_contain_text("before / after")

    assert any("vault_policy.app" in s for s in sent)  # the review request was seen
    assert not any(MARKER in s for s in sent)
    assert MARKER not in page.content()


def test_review_without_a_vault_and_files_that_arent_plans(page, sandbox):
    open_review(page)
    # the button beside the mode tabs isn't covered by the connection panels above
    assert page.locator(".open-plan").bounding_box()["y"] >= page.locator(".policy-mode").bounding_box()["y"]
    expect(page.get_by_text("Sign in to the plan’s Vault")).to_be_visible()
    choose(page, PLAN)
    expect(row(page, "vault_policy.app").locator(".badge")).to_have_text("Widens")
    expect(page.get_by_role("button", name="Show each secret")).to_have_count(0)

    choose(page, {"format_version": "1.0", "values": {}})
    expect(page.get_by_role("alert")).to_contain_text("state, not a plan")
    choose(page, "not json")
    expect(page.get_by_role("alert")).to_contain_text("isn’t JSON")
    expect(page.locator(".plan-review-summary")).to_have_count(0)

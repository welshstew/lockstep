# Who gets which policy: userpass users, the OIDC and JWT roles, and LDAP group mappings. The
# auth methods themselves (mounts and their config: Dex, the LDAP server) are seed.py's.
locals {
  users = {
    alice  = { token_policies = ["lockstep-admin"] }
    bob    = { token_policies = ["lockstep-readonly"] }
    carol  = { token_policies = ["lockstep-limited"] }
    svc-ci = { token_policies = [var.svc_ci_policy], token_ttl = 15 * 60 }
  }
  namespace_users = {
    for pair in setproduct(var.namespaces, ["alice", "bob"]) :
    "${pair[0]}:${pair[1]}" => {
      namespace      = pair[0]
      name           = pair[1]
      token_policies = [pair[1] == "alice" ? "ns-admin" : "ns-readonly"]
    }
  }
}

# The password is write-only: sent to Vault, never kept in state (hashicorp/vault 5.10+).
resource "vault_userpass_auth_backend_user" "user" {
  for_each            = local.users
  mount               = "userpass"
  username            = each.key
  password_wo         = var.dev_password
  password_wo_version = 1
  token_policies      = each.value.token_policies
  token_ttl           = lookup(each.value, "token_ttl", null)
}

resource "vault_userpass_auth_backend_user" "namespace_user" {
  for_each            = local.namespace_users
  namespace           = each.value.namespace
  mount               = "userpass"
  username            = each.value.name
  password_wo         = var.dev_password
  password_wo_version = 1
  token_policies      = each.value.token_policies
}

# Sign-in with Dex: everyone read-only, apart from alice@example.com, whose identity entity
# (seed.py) adds lockstep-admin.
resource "vault_jwt_auth_backend_role" "oidc" {
  backend     = "oidc"
  role_name   = "default"
  role_type   = "oidc"
  user_claim  = "email"
  oidc_scopes = ["openid", "email", "profile"]
  allowed_redirect_uris = [
    "${trimsuffix(var.tool_public_url, "/")}/api/auth/oidc/callback",
    "http://localhost:8200/ui/vault/auth/oidc/oidc/callback",
    "http://localhost:8201/ui/vault/auth/oidc/oidc/callback",
    "http://localhost:8250/oidc/callback",
  ]
  token_policies = ["lockstep-readonly"]
  token_ttl      = 8 * 3600
}

# JWT: log in with an ID token from Dex (tests get one with the password grant)
resource "vault_jwt_auth_backend_role" "jwt" {
  backend         = "jwt"
  role_name       = "default"
  role_type       = "jwt"
  user_claim      = "email"
  bound_audiences = [var.oidc_client_id]
  token_policies  = ["lockstep-readonly"]
  token_ttl       = 3600
}

resource "vault_ldap_auth_backend_group" "this" {
  for_each  = var.ldap ? var.ldap_groups : {}
  backend   = "ldap"
  groupname = each.key
  policies  = each.value
}

resource "vault_ldap_auth_backend_user" "this" {
  for_each = var.ldap ? var.ldap_users : {}
  backend  = "ldap"
  username = each.key
  groups   = each.value
}

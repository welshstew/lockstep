# Who gets which policy: userpass users, the OIDC and JWT roles, and LDAP group mappings. The
# auth methods themselves (mounts and their config: Dex, the LDAP server) are seed.py's.
locals {
  users = {
    alice  = { token_policies = ["lockstep-admin"] }
    bob    = { token_policies = ["lockstep-readonly"] }
    carol  = { token_policies = ["lockstep-limited"] }
    svc-ci = { token_policies = [var.svc_ci_policy], token_ttl = "15m" }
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

# There's no userpass user resource: write the endpoint. Reads would show the password as absent,
# so skip them; seeding starts from empty state every run anyway (see seed.py).
resource "vault_generic_endpoint" "user" {
  for_each     = local.users
  path         = "auth/userpass/users/${each.key}"
  disable_read = true
  data_json    = jsonencode(merge({ password = var.dev_password }, each.value))
}

resource "vault_generic_endpoint" "namespace_user" {
  for_each     = local.namespace_users
  namespace    = each.value.namespace
  path         = "auth/userpass/users/${each.value.name}"
  disable_read = true
  data_json = jsonencode({
    password       = var.dev_password
    token_policies = each.value.token_policies
  })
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

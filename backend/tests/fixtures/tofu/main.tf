# Test fixture for lockstep.tofu and `lockstep policy review` (make-fixtures.sh applies it with
# changed=false, saves `tofu show -json` as state.json, then plans changed=true into plan.json).
terraform {
  required_providers {
    vault = {
      source  = "hashicorp/vault"
      version = "~> 5.0"
    }
  }
}

provider "vault" {}

variable "changed" {
  type    = bool
  default = false
}

locals {
  read        = "path \"app-config/data/widen/*\" {\n  capabilities = [\"read\"]\n}\n"
  read_update = "path \"app-config/data/widen/*\" {\n  capabilities = [\"read\", \"update\"]\n}\n"
}

resource "vault_policy" "widen" {
  name   = "fixture-widen"
  policy = var.changed ? local.read_update : local.read
}

resource "vault_policy" "narrow" {
  name   = "fixture-narrow"
  policy = var.changed ? "path \"app-config/data/narrow/*\" { capabilities = [\"read\"] }" : "path \"app-config/data/narrow/*\" { capabilities = [\"read\", \"update\"] }"
}

# The same rules, written differently: a formatting-only change
resource "vault_policy" "reformat" {
  name = "fixture-reformat"
  policy = var.changed ? "# reviewed\npath \"app-config/data/b/*\" {\n  capabilities = [\"list\", \"read\"]\n}\npath \"app-config/data/a/*\" {\n  capabilities = [\"read\"]\n}\n" : "path \"app-config/data/a/*\" { capabilities = [\"read\"] }\npath \"app-config/data/b/*\" { capabilities = [\"read\", \"list\"] }\n"
}

resource "vault_policy" "deny" {
  name   = "fixture-deny"
  policy = var.changed ? "path \"app-config/data/deny/*\" { capabilities = [\"deny\"] }" : "path \"app-config/data/deny/*\" { capabilities = [\"read\"] }"
}

resource "vault_policy" "gone" {
  count  = var.changed ? 0 : 1
  name   = "fixture-gone"
  policy = "path \"app-config/data/gone/*\" { capabilities = [\"read\"] }"
}

resource "vault_policy" "fresh" {
  count  = var.changed ? 1 : 0
  name   = "fixture-fresh"
  policy = "path \"app-config/data/fresh/*\" { capabilities = [\"read\", \"create\"] }"
}

module "team" {
  source = "./team"
}

resource "vault_jwt_auth_backend_role" "deploy" {
  backend         = "jwt"
  role_name       = "fixture-deploy"
  role_type       = "jwt"
  user_claim      = "sub"
  bound_audiences = ["vault"]
  bound_claims    = var.changed ? {} : { repository = "acme/payments" }
  token_policies  = ["fixture-widen", "fixture-gone"]
}

resource "vault_kubernetes_auth_backend_role" "app" {
  backend                          = "kubernetes"
  role_name                        = "fixture-app"
  bound_service_account_names      = var.changed ? ["*"] : ["app"]
  bound_service_account_namespaces = ["fixture"]
  audience                         = "vault"
  token_policies                   = ["fixture-narrow"]
}

# Not something Lockstep reads: its value must never reach Lockstep's output
resource "vault_kv_secret_v2" "other" {
  mount     = "app-config"
  name      = "fixture-other"
  data_json = jsonencode({ password = var.changed ? "MARKER-SECRET-after" : "MARKER-SECRET-before" })
}

# Other things that hand out policies, and auth methods (phase 2 of the review)
variable "alice_password" {
  type      = string
  default   = "fixture-only"
  sensitive = true
}

resource "vault_auth_backend" "userpass" {
  type = "userpass"
  path = "fixture-userpass"
}

resource "vault_userpass_auth_backend_user" "alice" {
  mount               = vault_auth_backend.userpass.path
  username            = "fixture-alice"
  password_wo         = var.alice_password
  password_wo_version = 1
  token_policies      = var.changed ? ["fixture-narrow", "fixture-widen"] : ["fixture-narrow"]
}

resource "vault_identity_group" "ops" {
  name     = "fixture-ops"
  type     = "internal"
  policies = var.changed ? ["fixture-narrow", "fixture-widen"] : ["fixture-widen"]
}

resource "vault_token_auth_backend_role" "ci" {
  role_name        = "fixture-ci"
  allowed_policies = var.changed ? ["fixture-fresh", "fixture-widen"] : ["fixture-widen"]
  orphan           = false
}

resource "vault_auth_backend" "gone" {
  count = var.changed ? 0 : 1
  type  = "approle"
  path  = "fixture-gone-auth"
}

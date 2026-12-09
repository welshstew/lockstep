terraform {
  required_providers {
    vault = {
      source = "hashicorp/vault"
    }
  }
}

resource "vault_policy" "app" {
  name   = "fixture-team-app"
  policy = "path \"app-config/data/team/*\" { capabilities = [\"read\"] }"
}

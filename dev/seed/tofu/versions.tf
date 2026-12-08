# Shared by both root modules (access/ and k8s/ link to this file). The seed image runs OpenTofu
# offline: the provider is baked in from a mirror (dev/seed/Dockerfile, tofurc).
terraform {
  required_version = ">= 1.9"
  required_providers {
    vault = {
      source  = "hashicorp/vault"
      version = "5.13.0"
    }
  }
}

# VAULT_ADDR and VAULT_TOKEN come from the environment: dev/seed/seed.py sets them per server.
# The same provider manages OpenBao.
provider "vault" {
  skip_child_token = true
}

# Kubernetes auth roles on both dev Vaults (the k8s compose profile). seed_k8s.py enables the
# method and points it at k3s first.
locals {
  roles = {
    lockstep-reader = { sa = "lockstep", namespace = "lockstep", policy = "lockstep-readonly" }
    lockstep-admin  = { sa = "lockstep", namespace = "lockstep", policy = "lockstep-admin" }
    # the tool's own service account must NOT get in with this one
    other-app = { sa = "other-app", namespace = "lockstep", policy = "lockstep-readonly" }
    # the Helm chart installed in k3s (make helm-test): its own namespace
    lockstep-helm = { sa = "lockstep", namespace = "lockstep-helm", policy = "lockstep-readonly" }
    # the chart's drift-check CronJob, as its own service account
    lockstep-helm-drift = { sa = "lockstep-drift-check", namespace = "lockstep-helm", policy = "lockstep-readonly" }
    # and its config-drift CronJob
    lockstep-helm-config = { sa = "lockstep-config-drift", namespace = "lockstep-helm", policy = vault_policy.config_drift.name }
  }
}

# What a configuration drift check needs (docs/drift-monitoring.md): names and settings, no secrets
resource "vault_policy" "config_drift" {
  name   = "lockstep-config-drift"
  policy = file("${path.module}/config-drift.hcl")
}

resource "vault_kubernetes_auth_backend_role" "this" {
  for_each                         = local.roles
  backend                          = "kubernetes"
  role_name                        = each.key
  bound_service_account_names      = [each.value.sa]
  bound_service_account_namespaces = [each.value.namespace]
  token_policies                   = [each.value.policy]
  token_ttl                        = 3600
}

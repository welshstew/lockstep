# Vault A: the dev/test side. Differences from b.tfvars are deliberate drift for the compare.
side          = "a"
svc_ci_policy = "ci-drift-check"
ldap_groups = {
  payments-devs = ["payments-dev"]
  platform      = ["lockstep-readonly"]
  auditors      = ["lockstep-readonly"]
  sandbox-users = ["lockstep-limited"]
}
ldap_users = {
  dana = ["payments-devs", "platform"]
}

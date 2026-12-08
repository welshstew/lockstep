# Vault B: the prod/dev side. Differences from a.tfvars are deliberate drift for the compare.
side          = "b"
svc_ci_policy = "lockstep-readonly"
ldap_groups = {
  payments-devs = ["payments-prod"]
  platform      = ["lockstep-readonly"]
  auditors      = ["lockstep-readonly"]
}
ldap_users = {
  dana = ["payments-devs"]
}

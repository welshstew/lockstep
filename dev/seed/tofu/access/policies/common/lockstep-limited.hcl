# No sys/mounts (exercises the mount-discovery fallback and manual entry), plus:
#  - restricted/    fully hidden. Vault checks LIST on a folder against the path WITHOUT its
#                   trailing slash, so the folder path itself has to be denied too.
#  - payments/api   listable but not readable (no access at the secret level).
path "app-config/data/*" { capabilities = ["read", "create", "update", "patch"] }
path "app-config/metadata/*" { capabilities = ["read", "list"] }
path "app-config/metadata" { capabilities = ["list"] }
path "app-config/data/restricted/*" { capabilities = ["deny"] }
path "app-config/metadata/restricted" { capabilities = ["deny"] }
path "app-config/metadata/restricted/*" { capabilities = ["deny"] }
path "app-config/data/payments/api" { capabilities = ["deny"] }

# Same as Vault A, written differently
path "app-config/data/*" { capabilities = ["read"] }
path "app-config/metadata/*" { capabilities = ["list", "read"] }

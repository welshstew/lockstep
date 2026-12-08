# Developers on payments: full access in dev, read in test
path "app-config/metadata/*" { capabilities = ["list"] }
path "app-config/data/payments/*" { capabilities = ["create", "read", "update", "delete"] }

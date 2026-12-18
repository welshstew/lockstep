path "app-config/*" { capabilities = ["read", "list"] }
path "secret-engine/*" { capabilities = ["read", "list"] }
path "sys/mounts" { capabilities = ["read"] }

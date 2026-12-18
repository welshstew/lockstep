path "app-config/*" { capabilities = ["create", "read", "update", "patch", "delete", "list"] }
path "secret-engine/*" { capabilities = ["create", "read", "update", "patch", "delete", "list"] }
path "sys/mounts" { capabilities = ["read"] }
path "sys/policies/acl/*" { capabilities = ["read", "list"] }
path "sys/namespaces/*" { capabilities = ["read", "list"] }

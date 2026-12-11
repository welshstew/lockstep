path "sys/mounts"              { capabilities = ["read"] }
path "sys/auth"                { capabilities = ["read"] }
path "sys/auth/+/tune"         { capabilities = ["read", "sudo"] }
path "auth/+/config"           { capabilities = ["read"] }
path "auth/+/role"             { capabilities = ["list"] }
path "auth/+/role/*"           { capabilities = ["read"] }
path "sys/policies/acl"        { capabilities = ["list"] }
path "sys/policies/acl/*"      { capabilities = ["read"] }
path "sys/policies/password"   { capabilities = ["list"] }
path "sys/policies/password/*" { capabilities = ["read"] }
path "sys/quotas/+"            { capabilities = ["list"] }
path "sys/quotas/+/*"          { capabilities = ["read"] }
path "sys/audit"               { capabilities = ["read", "sudo"] }
path "identity/group/name"     { capabilities = ["list"] }
path "identity/group/name/*"   { capabilities = ["read"] }

# Each PKI, database and Transit engine, by its mount path
path "pki-dev/roles"           { capabilities = ["list"] }
path "pki-dev/roles/*"         { capabilities = ["read"] }
path "database/config"         { capabilities = ["list"] }
path "database/config/*"       { capabilities = ["read"] }
path "database/roles"          { capabilities = ["list"] }
path "database/roles/*"        { capabilities = ["read"] }
path "transit/keys"            { capabilities = ["list"] }
path "transit/keys/*"          { capabilities = ["read"] }

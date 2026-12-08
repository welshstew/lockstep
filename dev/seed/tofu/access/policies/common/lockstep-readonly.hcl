path "sys/mounts" { capabilities = ["read"] }
path "+/data/*" { capabilities = ["read"] }
path "+/metadata/*" { capabilities = ["read", "list"] }
path "+/metadata" { capabilities = ["list"] }

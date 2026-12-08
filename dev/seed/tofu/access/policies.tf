# ACL policies, one file each: policies/common on both sides, policies/<side> on one side only,
# policies/namespace in every namespace, and policies/<side>/ns/<namespace>/ in that namespace.
locals {
  policy_dir = "${path.module}/policies"

  policies = merge([
    for dir in ["common", var.side] : {
      for f in fileset("${local.policy_dir}/${dir}", "*.hcl") :
      trimsuffix(f, ".hcl") => file("${local.policy_dir}/${dir}/${f}")
    }
  ]...)

  namespace_policies = merge(
    {
      for pair in setproduct(var.namespaces, fileset("${local.policy_dir}/namespace", "*.hcl")) :
      "${pair[0]}:${trimsuffix(pair[1], ".hcl")}" => {
        namespace = pair[0]
        name      = trimsuffix(pair[1], ".hcl")
        policy    = file("${local.policy_dir}/namespace/${pair[1]}")
      }
    },
    {
      for f in fileset("${local.policy_dir}/${var.side}/ns", "**/*.hcl") :
      "${dirname(f)}:${trimsuffix(basename(f), ".hcl")}" => {
        namespace = dirname(f)
        name      = trimsuffix(basename(f), ".hcl")
        policy    = file("${local.policy_dir}/${var.side}/ns/${f}")
      } if contains(var.namespaces, dirname(f))
    },
  )
}

resource "vault_policy" "this" {
  for_each = local.policies
  name     = each.key
  policy   = each.value
}

resource "vault_policy" "namespace" {
  for_each  = local.namespace_policies
  namespace = each.value.namespace
  name      = each.value.name
  policy    = each.value.policy
}

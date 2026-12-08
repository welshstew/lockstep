variable "side" {
  description = "Which of the pair this is: a or b. Picks policies/<side> and <side>.tfvars."
  type        = string
  validation {
    condition     = contains(["a", "b"], var.side)
    error_message = "side is a or b."
  }
}

# Set by seed.py at run time (runtime.auto.tfvars.json)

variable "tool_public_url" {
  description = "Lockstep's public URL, for the OIDC role's redirect URI."
  type        = string
}

variable "oidc_client_id" {
  description = "The JWT role's bound audience: the Dex client's ID."
  type        = string
}

variable "ldap" {
  description = "Whether the server has the LDAP auth method (OpenBao doesn't ship it)."
  type        = bool
  default     = false
}

variable "namespaces" {
  description = "Namespaces seed.py created on this server (none without namespace support)."
  type        = list(string)
  default     = []
}

variable "dev_password" {
  description = "Every demo user's password (public on the demo's banner)."
  type        = string
  default     = "password"
}

# Per side (a.tfvars, b.tfvars): the deliberate differences between the pair

variable "svc_ci_policy" {
  description = "The svc-ci service user's policy."
  type        = string
}

variable "ldap_groups" {
  description = "LDAP group name => policies."
  type        = map(list(string))
}

variable "ldap_users" {
  description = "LDAP user name => groups."
  type        = map(list(string))
}

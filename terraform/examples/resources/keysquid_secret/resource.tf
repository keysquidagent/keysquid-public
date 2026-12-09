# Value kept (sensitive) in state; changes made outside Terraform are reverted on the next apply.
resource "keysquid_secret" "flag" {
  project = "backend"
  env     = "prod"
  key     = "FEATURE_FLAG"
  value   = "on"
  comment = "managed by terraform"
}

# Write-only (Terraform 1.11+): the value never enters plan or state. Bump the version to push a new value.
resource "keysquid_secret" "db_password" {
  project          = "backend"
  env              = "prod"
  path             = "/db"
  key              = "PASSWORD"
  value_wo         = random_password.db.result
  value_wo_version = 2
}

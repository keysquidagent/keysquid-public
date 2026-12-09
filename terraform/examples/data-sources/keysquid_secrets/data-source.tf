data "keysquid_secrets" "backend" {
  project   = "backend"
  env       = "prod"
  path      = "/"
  recursive = false
}

# Values are sensitive; they are stored in state, so protect your backend.
resource "kubernetes_secret_v1" "backend" {
  metadata { name = "backend" }
  data = data.keysquid_secrets.backend.secrets
}

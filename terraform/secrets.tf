# New certificates and passwords for every installation. They are kept in terraform.tfstate,
# which Git ignores. Never share that file.

resource "random_password" "user" {
  for_each         = toset(["admin", "kibanaserver", "wazuh-wui"])
  length           = 24
  min_lower        = 1
  min_upper        = 1
  min_numeric      = 1
  min_special      = 1
  override_special = ".*-"
}

locals {
  internal_users = yamlencode({
    _meta = { type = "internalusers", config_version = 2 }
    admin = {
      hash          = random_password.user["admin"].bcrypt_hash
      reserved      = true
      backend_roles = ["admin"]
      description   = "Dashboard login"
    }
    kibanaserver = {
      hash        = random_password.user["kibanaserver"].bcrypt_hash
      reserved    = true
      description = "Used by the dashboard itself"
    }
  })
}

resource "tls_private_key" "ca" {
  algorithm = "RSA"
}

resource "tls_self_signed_cert" "ca" {
  private_key_pem       = tls_private_key.ca.private_key_pem
  is_ca_certificate     = true
  validity_period_hours = 87600
  allowed_uses          = ["cert_signing", "crl_signing", "digital_signature"]
  subject {
    organization = "rf-siem"
    common_name  = "rf-siem root"
  }
}

resource "tls_private_key" "node" {
  for_each  = toset(["admin", "wazuh.indexer", "wazuh.manager", "wazuh.dashboard"])
  algorithm = "RSA"
}

resource "tls_cert_request" "node" {
  for_each        = tls_private_key.node
  private_key_pem = each.value.private_key_pem
  dns_names       = [each.key]
  subject {
    organization = "rf-siem"
    common_name  = each.key # config/indexer.yml checks these names
  }
}

resource "tls_locally_signed_cert" "node" {
  for_each              = tls_cert_request.node
  cert_request_pem      = each.value.cert_request_pem
  ca_private_key_pem    = tls_private_key.ca.private_key_pem
  ca_cert_pem           = tls_self_signed_cert.ca.cert_pem
  validity_period_hours = 87600
  allowed_uses          = ["digital_signature", "key_encipherment", "server_auth", "client_auth"]
}

# Wazuh in Docker with the rf-siem rules already inside: indexer, manager and dashboard.
# The board, the bridge and the Wazuh agent run on the PC itself, so Terraform does not manage them.

locals {
  home = jsondecode(file(var.config_file))

  # The same steps as scripts/install-wazuh.ps1: drop the comment at the top, fill in the home network.
  ssid_regex = replace(local.home.home_ssid, "/([^\\w ])/", "\\$1")
  ssid_xml   = replace(replace(replace(local.ssid_regex, "&", "&amp;"), "<", "&lt;"), ">", "&gt;")
  bssids     = lower(join("|", local.home.home_bssids))
  rules_file = replace(file("${path.module}/../wazuh/rf_siem_rules.xml"), "\r\n", "\n")
  rules = replace(replace(regex("(?s)<group.*", local.rules_file),
  "@HOME_SSID@", local.ssid_xml), "@HOME_BSSIDS@", local.bssids)

  manager_volumes = {
    api_configuration = "/var/ossec/api/configuration"
    etc               = "/var/ossec/etc"
    logs              = "/var/ossec/logs"
    queue             = "/var/ossec/queue"
    multigroups       = "/var/ossec/var/multigroups"
    integrations      = "/var/ossec/integrations"
    active_response   = "/var/ossec/active-response/bin"
    agentless         = "/var/ossec/agentless"
    wodles            = "/var/ossec/wodles"
    filebeat_etc      = "/etc/filebeat"
    filebeat_var      = "/var/lib/filebeat"
  }
}

resource "docker_network" "wazuh" {
  name = var.name
}

resource "docker_volume" "manager" {
  for_each = local.manager_volumes
  name     = "${var.name}-manager-${each.key}"
}

resource "docker_volume" "indexer" {
  name = "${var.name}-indexer"
}

resource "docker_image" "wazuh" {
  for_each     = toset(["indexer", "manager", "dashboard"])
  name         = "wazuh/wazuh-${each.key}:${var.wazuh_version}"
  keep_locally = true
}

# image uses the name and not the id, because the scripts look for wazuh/wazuh-manager in docker ps.
# The search database that keeps the alerts.
resource "docker_container" "indexer" {
  name     = "${var.name}-indexer"
  image    = docker_image.wazuh["indexer"].name
  hostname = "wazuh.indexer"
  restart  = "unless-stopped"
  env      = ["OPENSEARCH_JAVA_OPTS=-Xms${var.indexer_heap} -Xmx${var.indexer_heap}"]

  # 401 means it is up and asks for a password. Before that it answers 503.
  # Without this wait the dashboard starts too early and can get stuck.
  wait         = true
  wait_timeout = 600
  healthcheck {
    test     = ["CMD-SHELL", "curl -sk -o /dev/null -w '%%{http_code}' https://localhost:9200 | grep -q 401"]
    interval = "5s"
    timeout  = "5s"
    retries  = 60
  }

  networks_advanced {
    name    = docker_network.wazuh.id
    aliases = ["wazuh.indexer"]
  }

  ulimit {
    name = "memlock"
    soft = -1
    hard = -1
  }
  ulimit {
    name = "nofile"
    soft = 65536
    hard = 65536
  }

  volumes {
    volume_name    = docker_volume.indexer.name
    container_path = "/var/lib/wazuh-indexer"
  }

  dynamic "upload" {
    for_each = {
      "opensearch.yml"                         = file("${path.module}/config/indexer.yml")
      "opensearch-security/internal_users.yml" = local.internal_users
      "certs/root-ca.pem"                      = tls_self_signed_cert.ca.cert_pem
      "certs/wazuh.indexer.pem"                = tls_locally_signed_cert.node["wazuh.indexer"].cert_pem
      "certs/wazuh.indexer.key"                = tls_private_key.node["wazuh.indexer"].private_key_pem_pkcs8
      "certs/admin.pem"                        = tls_locally_signed_cert.node["admin"].cert_pem
      "certs/admin-key.pem"                    = tls_private_key.node["admin"].private_key_pem_pkcs8
    }
    content {
      file    = "/usr/share/wazuh-indexer/config/${upload.key}"
      content = upload.value
    }
  }
}

# Receives the events from the agent and turns them into alerts.
resource "docker_container" "manager" {
  name     = "${var.name}-manager"
  image    = docker_image.wazuh["manager"].name
  hostname = "wazuh.manager"
  restart  = "unless-stopped"

  env = [
    "INDEXER_URL=https://wazuh.indexer:9200",
    "INDEXER_USERNAME=admin",
    "INDEXER_PASSWORD=${random_password.user["admin"].result}",
    "FILEBEAT_SSL_VERIFICATION_MODE=full",
    "SSL_CERTIFICATE_AUTHORITIES=/etc/ssl/root-ca.pem",
    "SSL_CERTIFICATE=/etc/ssl/filebeat.pem",
    "SSL_KEY=/etc/ssl/filebeat.key",
    "API_USERNAME=wazuh-wui",
    "API_PASSWORD=${random_password.user["wazuh-wui"].result}",
  ]

  networks_advanced {
    name    = docker_network.wazuh.id
    aliases = ["wazuh.manager"]
  }

  ports {
    internal = 1514
    external = var.agent_port
    ip       = var.listen_address
  }
  ports {
    internal = 1515
    external = var.enrollment_port
    ip       = var.listen_address
  }

  ulimit {
    name = "memlock"
    soft = -1
    hard = -1
  }
  ulimit {
    name = "nofile"
    soft = 655360
    hard = 655360
  }

  dynamic "volumes" {
    for_each = local.manager_volumes
    content {
      volume_name    = docker_volume.manager[volumes.key].name
      container_path = volumes.value
    }
  }

  dynamic "upload" {
    for_each = {
      "/etc/ssl/root-ca.pem"  = tls_self_signed_cert.ca.cert_pem
      "/etc/ssl/filebeat.pem" = tls_locally_signed_cert.node["wazuh.manager"].cert_pem
      "/etc/ssl/filebeat.key" = tls_private_key.node["wazuh.manager"].private_key_pem_pkcs8
      # The container copies this folder over /var/ossec each time it starts.
      "/wazuh-config-mount/etc/rules/rf_siem_rules.xml" = local.rules
    }
    content {
      file    = upload.key
      content = upload.value
    }
  }

  depends_on = [docker_container.indexer]
}

# The web page where you look at the alerts.
resource "docker_container" "dashboard" {
  name     = "${var.name}-dashboard"
  image    = docker_image.wazuh["dashboard"].name
  hostname = "wazuh.dashboard"
  restart  = "unless-stopped"

  env = [
    "INDEXER_USERNAME=admin",
    "INDEXER_PASSWORD=${random_password.user["admin"].result}",
    "DASHBOARD_USERNAME=kibanaserver",
    "DASHBOARD_PASSWORD=${random_password.user["kibanaserver"].result}",
    "WAZUH_API_URL=https://wazuh.manager",
    "API_USERNAME=wazuh-wui",
    "API_PASSWORD=${random_password.user["wazuh-wui"].result}",
  ]

  wait         = true
  wait_timeout = 600
  healthcheck {
    test     = ["CMD-SHELL", "curl -sk -o /dev/null -w '%%{http_code}' https://localhost:5601/app/login | grep -q 200"]
    interval = "5s"
    timeout  = "5s"
    retries  = 60
  }

  networks_advanced {
    name    = docker_network.wazuh.id
    aliases = ["wazuh.dashboard"]
  }

  ports {
    internal = 5601
    external = var.dashboard_port
    ip       = var.listen_address
  }

  dynamic "upload" {
    for_each = {
      "config/opensearch_dashboards.yml" = file("${path.module}/config/dashboard.yml")
      "certs/root-ca.pem"                = tls_self_signed_cert.ca.cert_pem
      "certs/wazuh-dashboard.pem"        = tls_locally_signed_cert.node["wazuh.dashboard"].cert_pem
      "certs/wazuh-dashboard-key.pem"    = tls_private_key.node["wazuh.dashboard"].private_key_pem_pkcs8
    }
    content {
      file    = "/usr/share/wazuh-dashboard/${upload.key}"
      content = upload.value
    }
  }

  depends_on = [docker_container.indexer, docker_container.manager]
}

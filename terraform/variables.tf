variable "docker_host" {
  description = "How to reach Docker. The default is Docker Desktop on Windows. On Linux use unix:///var/run/docker.sock"
  type        = string
  default     = "npipe:////./pipe/docker_engine"
}

variable "config_file" {
  description = "Your home network details, written by scripts/setup.ps1. Copy host/config.example.json to try it without a home."
  type        = string
  default     = "../host/config.json"
}

variable "name" {
  description = "Prefix for the containers, the volumes and the network."
  type        = string
  default     = "rf-siem"
}

variable "wazuh_version" {
  description = "Keep it equal to the version of the Wazuh agent on the PC, or newer."
  type        = string
  default     = "4.14.10"
}

variable "listen_address" {
  description = "127.0.0.1 means that only this PC can reach Wazuh."
  type        = string
  default     = "127.0.0.1"
}

variable "dashboard_port" {
  type    = number
  default = 443
}

variable "agent_port" {
  description = "The agent sends its events here."
  type        = number
  default     = 1514
}

variable "enrollment_port" {
  description = "A new agent asks for its key here."
  type        = number
  default     = 1515
}

variable "indexer_heap" {
  description = "Memory for the search database."
  type        = string
  default     = "1g"
}

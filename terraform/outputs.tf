output "dashboard" {
  description = "Log in as admin. Show the password with: terraform output -raw dashboard_password"
  value       = "https://${var.listen_address}:${var.dashboard_port}"
}

output "dashboard_password" {
  value     = random_password.user["admin"].result
  sensitive = true
}

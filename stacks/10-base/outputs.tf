output "managed_route_hostnames" {
  description = "Tunnel ingress hostnames currently managed by stacks/10-base."
  value       = { for k, r in local.managed_routes : k => r.hostname }
}

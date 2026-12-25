locals {
  facts           = yamldecode(file("${path.module}/../../../facts.yaml"))
  internal_domain = "in.${local.facts.domain}"

  # Persistent Docker Swarm worker hosts derived from facts.yaml.
  remote_worker_servers = {
    for name, m in local.facts.machines : name => {
      ip_address  = "${name}.${local.internal_domain}"
      port        = 22
      username    = "zitian"
      description = "Infra3 ${m.tier} host"
      server_type = "deploy"
    } if try(m.docker, false) && try(m.keep, false) && m.tier != "deploy_ctrl" && !try(m.external, false)
  }
}

module "worker_nodes" {
  source = "../../../modules/stack"

  manage_deploy_ssh_key = true
  remote_servers        = local.remote_worker_servers
}

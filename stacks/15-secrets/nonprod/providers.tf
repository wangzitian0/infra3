provider "vault" {
  address          = var.openbao_addr
  skip_child_token = true

  dynamic "auth_login" {
    for_each = var.vault_role_id != "" ? [1] : []
    content {
      path = "auth/approle/login"
      parameters = {
        role_id   = var.vault_role_id
        secret_id = var.vault_secret_id
      }
    }
  }

  dynamic "headers" {
    for_each = var.cf_access_client_id != "" ? [1] : []
    content {
      name  = "CF-Access-Client-Id"
      value = var.cf_access_client_id
    }
  }

  dynamic "headers" {
    for_each = var.cf_access_client_secret != "" ? [1] : []
    content {
      name  = "CF-Access-Client-Secret"
      value = var.cf_access_client_secret
    }
  }
}

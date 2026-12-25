provider "vault" {
  address          = var.openbao_addr
  token            = var.openbao_token != "" ? var.openbao_token : null
  skip_child_token = true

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

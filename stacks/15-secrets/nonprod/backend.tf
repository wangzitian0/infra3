terraform {
  backend "s3" {
    bucket                      = "infra3-state-nonprod"
    key                         = "stacks/15-secrets/nonprod/terraform.tfstate"
    region                      = "auto"
    use_lockfile                = true
    use_path_style              = true
    skip_s3_checksum            = true
    skip_credentials_validation = true
    skip_metadata_api_check     = true
    skip_region_validation      = true
    skip_requesting_account_id  = true
  }
}

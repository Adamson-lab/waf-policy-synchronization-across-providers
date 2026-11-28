terraform {
  required_version = ">= 1.6.0"
}

module "aws_waf" {
  source     = "../../modules/aws-waf-sync"
  aws_region = "us-east-1"
}

module "azure_waf" {
  source         = "../../modules/azure-waf-sync"
  azure_location = "westeurope"
}

module "gcp_armor" {
  source     = "../../modules/gcp-armor-sync"
  gcp_region = "us-central1"
}

module "audit_lake" {
  source = "../../modules/sync-audit-lake"
}

output "multi_cloud_waf_sync_summary" {
  value = "${module.aws_waf.aws_waf_sync_binding} | ${module.azure_waf.azure_waf_sync_binding} | ${module.gcp_armor.gcp_armor_sync_binding} | ${module.audit_lake.sync_audit_lake_binding}"
}

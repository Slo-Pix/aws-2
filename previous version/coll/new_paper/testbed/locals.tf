locals {
  name_prefix = var.project

  # The dangling-DNS demo only runs when you supply a zone you control.
  enable_dns = var.hosted_zone_id != "" && var.domain_name != ""
}

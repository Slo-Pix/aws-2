provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = var.project
      Purpose   = "subdomain-takeover-research-testbed"
      Owner     = var.owner
      ManagedBy = "terraform"
    }
  }
}

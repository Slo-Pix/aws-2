# E6 OWNER-account deployment: the deployed responder (framework module) plus the
# EB application, no-ingress configuration template and security group it reclaims
# into. Cloned from the E4 owner deployment, re-namespaced to team-e6 and isolated
# from E4 (separate Terraform state + resource names + CloudTrail trail). It uses
# the E6 state-machine variant (statemachine-e6.asl.json), which stops the EB path
# at "accepted" so Step Functions state transitions stay inside the free-tier
# allowance; the E6 runner measures verified-Ready externally. E6 uses ONE account
# (no attacker stack). Authorized only in the owner account 111111111111.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["111111111111"]
}

data "aws_caller_identity" "current" {}

data "aws_vpc" "default" {
  default = true
}

data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
}

variable "eb_runtime_policy_arn" {
  type        = string
  default     = ""
  description = "Reviewed runtime policy override; empty creates the checked-in E6 policy."
}

resource "aws_iam_policy" "eb_runtime" {
  count       = var.eb_runtime_policy_arn == "" ? 1 : 0
  name        = "team-e6-eb-runtime"
  description = "Isolated E6 EB runtime provisioning, including stack/ASG dependencies"
  policy      = file("${path.module}/../runtime-permissions.json")
}

resource "aws_security_group" "placeholder" {
  name        = "team-e6-no-ingress"
  description = "Isolated E6 placeholder: no inbound access"
  vpc_id      = data.aws_vpc.default.id
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Project = "E6-latency-breakdown", CleanupRequired = "true" }
  lifecycle {
    precondition {
      condition     = data.aws_caller_identity.current.account_id == "111111111111"
      error_message = "E6 owner deployment is authorized only in account 111111111111."
    }
  }
}

resource "aws_elastic_beanstalk_application" "placeholder" {
  name = "team-e6-app"
  tags = { Project = "E6-latency-breakdown", CleanupRequired = "true" }
}

locals {
  options = [
    { namespace = "aws:elasticbeanstalk:environment", name = "EnvironmentType", value = "SingleInstance" },
    { namespace = "aws:elasticbeanstalk:healthreporting:system", name = "SystemType", value = "basic" },
    { namespace = "aws:autoscaling:launchconfiguration", name = "IamInstanceProfile", value = "aws-elasticbeanstalk-ec2-role" },
    { namespace = "aws:autoscaling:launchconfiguration", name = "SecurityGroups", value = aws_security_group.placeholder.id },
    { namespace = "aws:autoscaling:launchconfiguration", name = "DisableDefaultEC2SecurityGroup", value = "true" },
    { namespace = "aws:autoscaling:launchconfiguration", name = "DisableIMDSv1", value = "true" },
    { namespace = "aws:autoscaling:launchconfiguration", name = "RootVolumeType", value = "gp3" },
    { namespace = "aws:autoscaling:launchconfiguration", name = "RootVolumeSize", value = "8" },
    { namespace = "aws:ec2:instances", name = "InstanceTypes", value = "t3.micro" },
    { namespace = "aws:ec2:vpc", name = "VPCId", value = data.aws_vpc.default.id },
    { namespace = "aws:ec2:vpc", name = "Subnets", value = data.aws_subnets.default.ids[0] },
    { namespace = "aws:ec2:vpc", name = "AssociatePublicIpAddress", value = "true" },
  ]
}

resource "aws_elastic_beanstalk_configuration_template" "placeholder" {
  name                = "team-e6-no-ingress"
  application         = aws_elastic_beanstalk_application.placeholder.name
  solution_stack_name = var.solution_stack_name
  dynamic "setting" {
    for_each = local.options
    content {
      namespace = setting.value.namespace
      name      = setting.value.name
      value     = setting.value.value
    }
  }
}

variable "solution_stack_name" {
  type        = string
  default     = "64bit Amazon Linux 2023 v4.14.0 running Python 3.12"
  description = "Recheck availability in this account; the E1/E2 stack may have moved."
}

module "controller" {
  source                       = "../../../../Subdomain-Takeover-in-AWS/framework"
  region                       = "us-east-1"
  name_prefix                  = "team-e6"
  statemachine_definition_file = "statemachine-e6.asl.json"
  enable_s3_events             = true
  enable_legacy_reclaim        = true
  enable_eb                    = true
  eb_events_enabled            = true
  workflow_timeout_seconds     = 1800
  eb_application               = aws_elastic_beanstalk_application.placeholder.name
  eb_template                  = aws_elastic_beanstalk_configuration_template.placeholder.name
  eb_security_group_id         = aws_security_group.placeholder.id
  eb_cname_prefix              = "team-e6-eb-"
  eb_runtime_policy_arn        = var.eb_runtime_policy_arn == "" ? aws_iam_policy.eb_runtime[0].arn : var.eb_runtime_policy_arn
}

output "campaign" {
  value = {
    owner_account     = "111111111111"
    region            = "us-east-1"
    application       = aws_elastic_beanstalk_application.placeholder.name
    template          = aws_elastic_beanstalk_configuration_template.placeholder.name
    security_group    = aws_security_group.placeholder.id
    name_prefix       = "team-e6"
    state_machine_arn = module.controller.state_machine_arn
    history_table     = module.controller.history_table
    function_name     = module.controller.reclaim_function
    eb_rule_name      = module.controller.eb_rule_name
    s3_rule_name      = module.controller.rule_name
    trail_name        = module.controller.trail_name
  }
}

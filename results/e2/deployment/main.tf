terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["065247282231"]
}

variable "eb_runtime_policy_arn" {
  type        = string
  default     = ""
  description = "Optional reviewed policy override; empty creates the checked-in E2-specific runtime policy."
}

resource "aws_iam_policy" "eb_runtime" {
  count       = var.eb_runtime_policy_arn == "" ? 1 : 0
  name        = "coll-e2-eb-runtime"
  description = "Temporary isolated E2 EB runtime provisioning, including stack/ASG dependencies"
  policy      = file("${path.module}/../runtime-permissions.json")
}

data "aws_caller_identity" "current" {}

resource "aws_security_group" "placeholder" {
  name        = "coll-e2-no-ingress"
  description = "Isolated E2 placeholder: no inbound access"
  vpc_id      = "vpc-08f4794ea95bf2e12"
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Project = "E2-deployed-reclaim", CleanupRequired = "true" }
  lifecycle {
    precondition {
      condition     = data.aws_caller_identity.current.account_id == "065247282231"
      error_message = "E2 is authorized only in account 065247282231."
    }
  }
}

resource "aws_elastic_beanstalk_application" "placeholder" {
  name = "coll-e2-eb-20261027"
  tags = { Project = "E2-deployed-reclaim", CleanupRequired = "true" }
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
    { namespace = "aws:ec2:vpc", name = "VPCId", value = "vpc-08f4794ea95bf2e12" },
    { namespace = "aws:ec2:vpc", name = "Subnets", value = "subnet-0121ec86846c6cb8d" },
    { namespace = "aws:ec2:vpc", name = "AssociatePublicIpAddress", value = "true" },
  ]
}

resource "aws_elastic_beanstalk_configuration_template" "placeholder" {
  name                = "e2-no-ingress"
  application         = aws_elastic_beanstalk_application.placeholder.name
  solution_stack_name = "64bit Amazon Linux 2023 v4.13.11 running Python 3.12"
  dynamic "setting" {
    for_each = local.options
    content {
      namespace = setting.value.namespace
      name      = setting.value.name
      value     = setting.value.value
    }
  }
}

module "controller" {
  source                   = "../../../Subdomain-Takeover-in-AWS/framework"
  region                   = "us-east-1"
  name_prefix              = "coll-e2"
  enable_s3_events         = false
  enable_legacy_reclaim    = false
  enable_eb                = true
  eb_events_enabled        = false
  workflow_timeout_seconds = 1800
  eb_application           = aws_elastic_beanstalk_application.placeholder.name
  eb_template              = aws_elastic_beanstalk_configuration_template.placeholder.name
  eb_security_group_id     = aws_security_group.placeholder.id
  eb_cname_prefix          = "coll-e2-"
  eb_runtime_policy_arn    = var.eb_runtime_policy_arn == "" ? aws_iam_policy.eb_runtime[0].arn : var.eb_runtime_policy_arn
}

resource "aws_iam_role_policy" "campaign_operator" {
  name = "E2CampaignControl"
  role = "coll-attacker"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["lambda:GetFunction", "lambda:GetFunctionConfiguration"]
        Resource = "arn:aws:lambda:us-east-1:065247282231:function:coll-e2-reclaim"
      },
      {
        Effect   = "Allow"
        Action   = ["states:ListExecutions"]
        Resource = module.controller.state_machine_arn
      },
      {
        Effect   = "Allow"
        Action   = ["states:DescribeExecution", "states:GetExecutionHistory", "states:StopExecution"]
        Resource = "arn:aws:states:us-east-1:065247282231:execution:coll-e2-reclaim:*"
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:DeleteItem", "dynamodb:Query"]
        Resource = "arn:aws:dynamodb:us-east-1:065247282231:table/coll-e2-d-history"
      },
      {
        Effect   = "Allow"
        Action   = ["events:DescribeRule", "events:EnableRule", "events:DisableRule"]
        Resource = "arn:aws:events:us-east-1:065247282231:rule/coll-e2-on-eb-delete"
      },
      {
        Effect   = "Allow"
        Action   = ["cloudtrail:GetTrailStatus"]
        Resource = "arn:aws:cloudtrail:us-east-1:065247282231:trail/coll-e2-trail"
      },
      {
        Effect   = "Allow"
        Action   = ["logs:FilterLogEvents", "logs:DescribeLogStreams", "logs:GetLogEvents"]
        Resource = "arn:aws:logs:us-east-1:065247282231:log-group:/aws/lambda/coll-e2-reclaim:*"
      }
    ]
  })
}

output "campaign" {
  value = {
    account           = "065247282231"
    region            = "us-east-1"
    application       = aws_elastic_beanstalk_application.placeholder.name
    template          = aws_elastic_beanstalk_configuration_template.placeholder.name
    security_group    = aws_security_group.placeholder.id
    state_machine_arn = module.controller.state_machine_arn
    history_table     = module.controller.history_table
    function_name     = module.controller.reclaim_function
    rule_name         = module.controller.eb_rule_name
    trail_name        = "coll-e2-trail"
  }
}

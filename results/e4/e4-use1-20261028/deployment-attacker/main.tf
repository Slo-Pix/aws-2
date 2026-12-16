# E4 SECOND-account (attacker) scaffolding: just the EB application, no-ingress
# configuration template and security group the authorized racer needs to attempt
# CreateEnvironment on a released CNAME. NO responder/controller is deployed here;
# the second account only races. Authorized only in account 222222222222.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["222222222222"]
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

variable "solution_stack_name" {
  type    = string
  default = "64bit Amazon Linux 2023 v4.14.0 running Python 3.12"
}

resource "aws_security_group" "placeholder" {
  name        = "team-e4-atk-no-ingress"
  description = "Isolated E4 attacker-side placeholder: no inbound access"
  vpc_id      = data.aws_vpc.default.id
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Project = "E4-live-policy-race", CleanupRequired = "true" }
  lifecycle {
    precondition {
      condition     = data.aws_caller_identity.current.account_id == "222222222222"
      error_message = "E4 attacker scaffolding is authorized only in account 222222222222."
    }
  }
}

resource "aws_elastic_beanstalk_application" "placeholder" {
  name = "team-e4-atk-app"
  tags = { Project = "E4-live-policy-race", CleanupRequired = "true" }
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
  name                = "team-e4-atk-no-ingress"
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

output "attacker" {
  value = {
    attacker_account = "222222222222"
    eb_application   = aws_elastic_beanstalk_application.placeholder.name
    eb_template      = aws_elastic_beanstalk_configuration_template.placeholder.name
    security_group   = aws_security_group.placeholder.id
  }
}

# Elastic Beanstalk environment: the target of a dangling CNAME. Off by default
# (slower + more costly). Requires the account's default EB instance profile
# "aws-elasticbeanstalk-ec2-role" to exist (created on first EB use).
data "aws_elastic_beanstalk_solution_stack" "python" {
  count       = var.enable_beanstalk ? 1 : 0
  most_recent = true
  name_regex  = "64bit Amazon Linux .* running Python .*"
}

resource "aws_elastic_beanstalk_application" "app" {
  count       = var.enable_beanstalk ? 1 : 0
  name        = "${local.name_prefix}-eb-app"
  description = "Subdomain-takeover research testbed application."
}

resource "aws_elastic_beanstalk_environment" "env" {
  count               = var.enable_beanstalk ? 1 : 0
  name                = "${local.name_prefix}-ebscname"
  application         = aws_elastic_beanstalk_application.app[0].name
  solution_stack_name = data.aws_elastic_beanstalk_solution_stack.python[0].name

  setting {
    namespace = "aws:elasticbeanstalk:environment"
    name      = "EnvironmentType"
    value     = "SingleInstance"
  }

  setting {
    namespace = "aws:autoscaling:launchconfiguration"
    name      = "IamInstanceProfile"
    value     = "aws-elasticbeanstalk-ec2-role"
  }

  setting {
    namespace = "aws:autoscaling:launchconfiguration"
    name      = "InstanceType"
    value     = var.instance_type
  }
}

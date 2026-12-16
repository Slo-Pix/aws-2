# E7 post-takeover containment controller (defender account only).
# Isolated: own prefix, own Terraform state, no preventive/reclaim event rules.
# Only registered hostnames inside var.subtree can ever be evaluated or changed.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.4" }
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.owner_account]
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "owner_account" {
  type        = string
  description = "Defender account ID; the provider refuses any other account."
}

variable "name_prefix" {
  type    = string
  default = "team-e7"
}

variable "zone_id" {
  type        = string
  description = "Hosted zone for the dedicated E7 subtree."
}

variable "subtree" {
  type        = string
  description = "Authorized DNS subtree, e.g. e7-lab.example.dev (no trailing dot)."
}

variable "policy" {
  type        = string
  default     = "notify_only"
  description = "notify_only (default) | delete_record | repoint_record."
  validation {
    condition     = contains(["notify_only", "delete_record", "repoint_record"], var.policy)
    error_message = "Unknown policy."
  }
}

variable "sink_target" {
  type    = string
  default = ""
}

variable "sweep_rate" {
  type    = string
  default = "rate(1 minute)"
}

variable "sweep_enabled" {
  type        = bool
  default     = false
  description = "The harness enables the schedule only when a sweep trial is active."
}

variable "host_prefix" {
  type        = string
  default     = "e7-"
  description = "Only hostnames starting with this label prefix inside the subtree are in scope."
}

variable "lease_seconds" {
  type        = number
  default     = 300
  description = "Stale 'started' decisions become reclaimable after this many seconds."
}

locals {
  tags = { Project = "e7", ManagedBy = "terraform" }
}

resource "aws_dynamodb_table" "state" {
  name         = "${var.name_prefix}-state"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"
  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }
  tags = local.tags
}

resource "aws_sns_topic" "alerts" {
  name = "${var.name_prefix}-alerts"
  tags = local.tags
}

data "archive_file" "lambda" {
  type        = "zip"
  source_file = "${path.module}/../e7_containment.py"
  output_path = "${path.module}/build/e7_containment.zip"
}

resource "aws_iam_role" "lambda" {
  name = "${var.name_prefix}-containment"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = local.tags
}

resource "aws_iam_role_policy" "lambda" {
  name = "e7-containment"
  role = aws_iam_role.lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.lambda.arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query"]
        Resource = aws_dynamodb_table.state.arn
      },
      {
        Effect   = "Allow"
        Action   = ["route53:ListResourceRecordSets"]
        Resource = "arn:aws:route53:::hostedzone/${var.zone_id}"
      },
      {
        # Mutation is confined to CNAME DELETE/CREATE of names inside the subtree.
        Effect   = "Allow"
        Action   = ["route53:ChangeResourceRecordSets"]
        Resource = "arn:aws:route53:::hostedzone/${var.zone_id}"
        Condition = {
          "ForAllValues:StringEquals" = {
            "route53:ChangeResourceRecordSetsActions"     = ["DELETE", "CREATE"]
            "route53:ChangeResourceRecordSetsRecordTypes" = ["CNAME"]
          }
          "ForAllValues:StringLike" = {
            "route53:ChangeResourceRecordSetsNormalizedRecordNames" = ["${var.host_prefix}*.${var.subtree}"]
          }
        }
      },
      {
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:CreateBucket"]
        Resource = "arn:aws:s3:::${var.host_prefix}*.${var.subtree}"
      },
      {
        Effect   = "Allow"
        Action   = ["elasticbeanstalk:DescribeEnvironments", "ec2:DescribeInstances", "ec2:DescribeAddresses"]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = aws_sns_topic.alerts.arn
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${var.name_prefix}-containment"
  retention_in_days = 7
  tags              = local.tags
}

resource "aws_lambda_function" "containment" {
  function_name    = "${var.name_prefix}-containment"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "e7_containment.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 60
  depends_on       = [aws_cloudwatch_log_group.lambda]
  environment {
    variables = {
      E7_TABLE         = aws_dynamodb_table.state.name
      E7_ZONE_ID       = var.zone_id
      E7_SUBTREE       = var.subtree
      E7_OWNER_ACCOUNT = var.owner_account
      E7_REGION        = var.region
      E7_HOST_PREFIX   = var.host_prefix
      E7_LEASE_SECONDS = tostring(var.lease_seconds)
      E7_POLICY        = var.policy
      E7_SINK_TARGET   = var.sink_target
      E7_SNS_TOPIC_ARN = aws_sns_topic.alerts.arn
    }
  }
  tags = local.tags
}

# Event path: only the harness's custom evaluate event for one hostname.
resource "aws_cloudwatch_event_rule" "evaluate" {
  name = "${var.name_prefix}-evaluate"
  event_pattern = jsonencode({
    source        = ["e7.harness"]
    "detail-type" = ["e7.evaluate"]
  })
  tags = local.tags
}

resource "aws_cloudwatch_event_target" "evaluate" {
  rule = aws_cloudwatch_event_rule.evaluate.name
  arn  = aws_lambda_function.containment.arn
}

# Sweep path: periodic reconciliation of registered records.
resource "aws_cloudwatch_event_rule" "sweep" {
  name                = "${var.name_prefix}-sweep"
  schedule_expression = var.sweep_rate
  state               = var.sweep_enabled ? "ENABLED" : "DISABLED"
  tags                = local.tags
}

resource "aws_cloudwatch_event_target" "sweep" {
  rule = aws_cloudwatch_event_rule.sweep.name
  arn  = aws_lambda_function.containment.arn
}

resource "aws_lambda_permission" "evaluate" {
  statement_id  = "AllowEvaluateRule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.containment.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.evaluate.arn
}

resource "aws_lambda_permission" "sweep" {
  statement_id  = "AllowSweepRule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.containment.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sweep.arn
}

# Content prober: fetches markers from inside AWS (the operator network's web
# filter redirects plain HTTP to S3 website addresses). Logs-only permissions.
data "archive_file" "prober" {
  type        = "zip"
  source_file = "${path.module}/../e7_prober.py"
  output_path = "${path.module}/build/e7_prober.zip"
}

resource "aws_cloudwatch_log_group" "prober" {
  name              = "/aws/lambda/${var.name_prefix}-prober"
  retention_in_days = 3
  tags              = local.tags
}

resource "aws_iam_role" "prober" {
  name = "${var.name_prefix}-prober"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = local.tags
}

resource "aws_iam_role_policy" "prober" {
  name = "e7-prober-logs"
  role = aws_iam_role.prober.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.prober.arn}:*"
    }]
  })
}

resource "aws_lambda_function" "prober" {
  function_name    = "${var.name_prefix}-prober"
  role             = aws_iam_role.prober.arn
  runtime          = "python3.12"
  handler          = "e7_prober.handler"
  filename         = data.archive_file.prober.output_path
  source_code_hash = data.archive_file.prober.output_base64sha256
  timeout          = 15
  depends_on       = [aws_cloudwatch_log_group.prober]
  environment {
    variables = {
      E7_PROBE_SUFFIX = var.subtree
      E7_PROBE_PREFIX = var.host_prefix
    }
  }
  tags = local.tags
}

output "prober" {
  value = aws_lambda_function.prober.function_name
}

output "table" {
  value = aws_dynamodb_table.state.name
}

output "sweep_rule" {
  value = aws_cloudwatch_event_rule.sweep.name
}

output "lambda" {
  value = aws_lambda_function.containment.function_name
}

output "sns_topic" {
  value = aws_sns_topic.alerts.arn
}

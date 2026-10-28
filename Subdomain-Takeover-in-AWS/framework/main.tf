# DART controller: EventBridge -> Step Functions -> reclaim Lambda -> DynamoDB.
# DEFENSIVE: reclaims names for resources YOU deleted, in YOUR account.
# Deployment inputs are the variables below; see "Operator configuration" in the
# repository README.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.4" }
  }
}

provider "aws" {
  region = var.region
}

data "aws_caller_identity" "current" {}

variable "name_prefix" {
  type        = string
  default     = "coll-dart"
  description = "Unique deployment namespace; use coll-e2 for isolated E2 work."
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,24}$", var.name_prefix))
    error_message = "Use a lowercase deployment prefix of 3-25 characters."
  }
}

variable "workflow_timeout_seconds" {
  type        = number
  default     = 86400
  description = "Bound on one workflow; E2 uses 1800 seconds."
}

variable "statemachine_definition_file" {
  type        = string
  default     = "statemachine.asl.json"
  description = <<-EOT
    Which ASL definition in this module to deploy. Default is the production DART
    loop. E6 (latency breakdown) sets this to statemachine-e6.asl.json, a variant
    that stops the EB path once a reclaim is ACCEPTED (create accepted) instead of
    looping until Ready, so the measurement stays within the Step Functions
    free-tier state-transition allowance; E6's runner measures verified-Ready
    externally. S3 behaviour is identical in both files.
  EOT
}

variable "enable_s3_events" {
  type    = bool
  default = true
}

variable "enable_legacy_reclaim" {
  type        = bool
  default     = true
  description = "Retain the existing S3, DNS and EIP primitive grants; false for EB-only E2."
}

variable "enable_eb" {
  type        = bool
  default     = false
  description = "Opt in to EB reclaim and the registered-inventory event router."
}

variable "eb_events_enabled" {
  type        = bool
  default     = false
  description = "Enable only after registering approved originals; disable before cleanup."
}

variable "eb_application" {
  type    = string
  default = ""
}

variable "eb_template" {
  type    = string
  default = ""
}

variable "eb_security_group_id" {
  type    = string
  default = ""
}

variable "eb_cname_prefix" {
  type    = string
  default = ""
}

variable "eb_runtime_policy_arn" {
  type        = string
  default     = ""
  description = "Administrator-reviewed EB provisioning policy for this Lambda role, including downstream CF/ASG/EC2/PassRole. Not a policy on the operator's own role."
}

variable "region" {
  type        = string
  default     = "us-east-1"
  description = "Region for the controller and the resources it reclaims."
}

variable "hosted_zone_id" {
  type        = string
  default     = ""
  description = "Route 53 hosted zone the Lambda may modify. Leave empty to skip the DNS path."
}

# ---- DynamoDB: online D history -------------------------------------------
resource "aws_dynamodb_table" "d_history" {
  name         = "${var.name_prefix}-d-history"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "class_region"
  range_key    = "ts"
  attribute {
    name = "class_region"
    type = "S"
  }
  attribute {
    name = "ts"
    type = "S"
  }
}

# ---- Lambda ---------------------------------------------------------------
data "archive_file" "reclaim_zip" {
  type        = "zip"
  source_file = "${path.module}/reclaim_lambda.py"
  output_path = "${path.module}/build/reclaim_lambda.zip"
}

resource "aws_iam_role" "lambda" {
  name = "${var.name_prefix}-reclaim-lambda"
  assume_role_policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Effect    = "Allow",
      Principal = { Service = "lambda.amazonaws.com" },
      Action    = "sts:AssumeRole"
    }]
  })
}

# Least-privilege: ONLY the reclaim primitives + the history table + logs.
resource "aws_iam_role_policy" "lambda" {
  name = "dart-reclaim-policy"
  role = aws_iam_role.lambda.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = concat([
      {
        Effect   = "Allow",
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        Resource = "*"
      },
      {
        Effect   = "Allow",
        Action   = ["dynamodb:PutItem", "dynamodb:Query", "dynamodb:GetItem"],
        Resource = aws_dynamodb_table.d_history.arn
      }
      ], var.enable_legacy_reclaim ? [
      {
        Effect   = "Allow",
        Action   = ["s3:CreateBucket"],
        Resource = "arn:aws:s3:::${var.name_prefix}-*"
      },
      {
        Effect   = "Allow",
        Action   = ["ec2:AllocateAddress", "ec2:ReleaseAddress", "ec2:AssociateAddress", "ec2:DescribeAddresses"],
        Resource = "*"
      },
      {
        Effect   = "Allow",
        Action   = ["route53:ChangeResourceRecordSets"],
        Resource = var.hosted_zone_id == "" ? "*" : "arn:aws:route53:::hostedzone/${var.hosted_zone_id}"
      }
      ] : [], var.enable_eb ? [
      {
        Effect   = "Allow",
        Action   = ["states:StartExecution"],
        Resource = "arn:aws:states:${var.region}:${data.aws_caller_identity.current.account_id}:stateMachine:${var.name_prefix}-reclaim"
      }
    ] : [])
  })
}

resource "aws_cloudwatch_log_group" "eb_reclaim" {
  count             = var.enable_eb ? 1 : 0
  name              = "/aws/lambda/${var.name_prefix}-reclaim"
  retention_in_days = 7
}

resource "aws_lambda_function" "reclaim" {
  function_name    = "${var.name_prefix}-reclaim"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "reclaim_lambda.handler"
  filename         = data.archive_file.reclaim_zip.output_path
  source_code_hash = data.archive_file.reclaim_zip.output_base64sha256
  timeout          = var.enable_eb ? 90 : 30
  depends_on       = [aws_cloudwatch_log_group.eb_reclaim]
  environment {
    variables = merge({
      DART_EPSILON        = "0.05"
      DART_A_MIN_SECONDS  = "60"
      DART_HISTORY_TABLE  = aws_dynamodb_table.d_history.name
      DART_HOSTED_ZONE_ID = var.hosted_zone_id
      }, var.enable_eb ? {
      DART_EB_REGION             = var.region
      DART_ACCOUNT_ID            = data.aws_caller_identity.current.account_id
      DART_EB_APPLICATION        = var.eb_application
      DART_EB_TEMPLATE           = var.eb_template
      DART_EB_SECURITY_GROUP_ID  = var.eb_security_group_id
      DART_EB_CNAME_PREFIX       = var.eb_cname_prefix
      DART_EB_ENVIRONMENT_PREFIX = "${var.name_prefix}-eb-"
      DART_EB_HORIZON_SECONDS    = "1200"
      DART_STATE_MACHINE_ARN     = "arn:aws:states:${var.region}:${data.aws_caller_identity.current.account_id}:stateMachine:${var.name_prefix}-reclaim"
    } : {})
  }
  lifecycle {
    precondition {
      condition = !var.enable_eb || (
        var.eb_application != "" && var.eb_template != "" &&
        var.eb_security_group_id != "" && var.eb_cname_prefix != "" &&
        var.eb_runtime_policy_arn != ""
      )
      error_message = "EB requires an approved application, template, no-ingress group, CNAME prefix and administrator-reviewed provisioning policy ARN."
    }
  }
}

resource "aws_iam_role_policy_attachment" "eb_runtime" {
  count      = var.enable_eb ? 1 : 0
  role       = aws_iam_role.lambda.name
  policy_arn = var.eb_runtime_policy_arn
}

# ---- Step Functions -------------------------------------------------------
resource "aws_iam_role" "sfn" {
  name = "${var.name_prefix}-sfn"
  assume_role_policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Effect    = "Allow",
      Principal = { Service = "states.amazonaws.com" },
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "sfn" {
  name = "dart-sfn-policy"
  role = aws_iam_role.sfn.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Effect   = "Allow",
      Action   = ["lambda:InvokeFunction"],
      Resource = aws_lambda_function.reclaim.arn
    }]
  })
}

resource "aws_sfn_state_machine" "dart" {
  name     = "${var.name_prefix}-reclaim"
  role_arn = aws_iam_role.sfn.arn
  definition = templatefile("${path.module}/${var.statemachine_definition_file}", {
    reclaim_lambda_arn       = aws_lambda_function.reclaim.arn
    workflow_timeout_seconds = var.workflow_timeout_seconds
  })
}

# ---- EventBridge: start DART on a delete event ----------------------------
# Requires an active CloudTrail trail so "AWS API Call via CloudTrail" events
# reach EventBridge. The trail below provides one.
resource "aws_cloudwatch_event_rule" "on_delete" {
  name  = "${var.name_prefix}-on-delete"
  state = var.enable_s3_events ? "ENABLED" : "DISABLED"
  event_pattern = jsonencode({
    source        = ["aws.s3"],
    "detail-type" = ["AWS API Call via CloudTrail"],
    detail = {
      eventSource = ["s3.amazonaws.com"],
      eventName   = ["DeleteBucket"],
      requestParameters = {
        bucketName = [{ prefix = "${var.name_prefix}-" }]
      }
    }
  })
}

resource "aws_iam_role" "events" {
  name = "${var.name_prefix}-events"
  assume_role_policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Effect    = "Allow",
      Principal = { Service = "events.amazonaws.com" },
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_cloudwatch_event_rule" "on_eb_delete" {
  count = var.enable_eb ? 1 : 0
  name  = "${var.name_prefix}-on-eb-delete"
  state = var.eb_events_enabled ? "ENABLED" : "DISABLED"
  event_pattern = jsonencode({
    source        = ["aws.elasticbeanstalk"],
    account       = [data.aws_caller_identity.current.account_id],
    region        = [var.region],
    "detail-type" = ["AWS API Call via CloudTrail"],
    detail = {
      eventSource = ["elasticbeanstalk.amazonaws.com"],
      eventName   = ["TerminateEnvironment"],
      errorCode   = [{ exists = false }]
    }
  })
}

resource "aws_lambda_permission" "eb_events" {
  count          = var.enable_eb ? 1 : 0
  statement_id   = "AllowRegisteredEBDeletionEvents"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.reclaim.function_name
  principal      = "events.amazonaws.com"
  source_arn     = aws_cloudwatch_event_rule.on_eb_delete[0].arn
  source_account = data.aws_caller_identity.current.account_id
}

resource "aws_cloudwatch_event_target" "eb_to_router" {
  count      = var.enable_eb ? 1 : 0
  rule       = aws_cloudwatch_event_rule.on_eb_delete[0].name
  arn        = aws_lambda_function.reclaim.arn
  depends_on = [aws_lambda_permission.eb_events]
}

resource "aws_iam_role_policy" "events" {
  name = "dart-events-policy"
  role = aws_iam_role.events.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Effect   = "Allow",
      Action   = ["states:StartExecution"],
      Resource = aws_sfn_state_machine.dart.arn
    }]
  })
}

resource "aws_cloudwatch_event_target" "to_sfn" {
  rule     = aws_cloudwatch_event_rule.on_delete.name
  arn      = aws_sfn_state_machine.dart.arn
  role_arn = aws_iam_role.events.arn

  # Map the CloudTrail DeleteBucket event into DART's input: the deleted bucket
  # name is the reusable identifier, and $.time is the event time (~ t0).
  input_transformer {
    input_paths = {
      bucket = "$.detail.requestParameters.bucketName"
      region = "$.detail.awsRegion"
      time   = "$.time"
    }
    input_template = <<EOF
{
  "resource_class": "s3",
  "name": "<bucket>",
  "region": "<region>",
  "started_at": "<time>"
}
EOF
  }
}

# ---- CloudTrail: management-events trail so DeleteBucket reaches EventBridge ---
# The log bucket is named outside the coll-dart-* prefix so the campaign sweep
# (which deletes coll-dart-* buckets) never touches it.
resource "aws_s3_bucket" "trail_logs" {
  bucket        = var.name_prefix == "coll-dart" ? "coll-trail-logs-${data.aws_caller_identity.current.account_id}" : "coll-trail-logs-${data.aws_caller_identity.current.account_id}-${var.name_prefix}"
  force_destroy = true
}

resource "aws_s3_bucket_policy" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id
  policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck",
        Effect    = "Allow",
        Principal = { Service = "cloudtrail.amazonaws.com" },
        Action    = "s3:GetBucketAcl",
        Resource  = aws_s3_bucket.trail_logs.arn,
        Condition = { StringEquals = { "aws:SourceArn" = "arn:aws:cloudtrail:${var.region}:${data.aws_caller_identity.current.account_id}:trail/${var.name_prefix}-trail" } }
      },
      {
        Sid       = "AWSCloudTrailWrite",
        Effect    = "Allow",
        Principal = { Service = "cloudtrail.amazonaws.com" },
        Action    = "s3:PutObject",
        Resource  = "${aws_s3_bucket.trail_logs.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*",
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"  = "bucket-owner-full-control",
            "aws:SourceArn" = "arn:aws:cloudtrail:${var.region}:${data.aws_caller_identity.current.account_id}:trail/${var.name_prefix}-trail"
          }
        }
      }
    ]
  })
}

resource "aws_cloudtrail" "dart" {
  name                          = "${var.name_prefix}-trail"
  s3_bucket_name                = aws_s3_bucket.trail_logs.id
  include_global_service_events = false
  is_multi_region_trail         = false
  enable_logging                = true
  depends_on                    = [aws_s3_bucket_policy.trail_logs]

  event_selector {
    read_write_type           = "WriteOnly"
    include_management_events = true
  }
}

output "state_machine_arn" {
  value = aws_sfn_state_machine.dart.arn
}

output "reclaim_function" {
  value = aws_lambda_function.reclaim.function_name
}

output "eb_rule_name" {
  value = var.enable_eb ? aws_cloudwatch_event_rule.on_eb_delete[0].name : ""
}

output "trail_name" {
  value = aws_cloudtrail.dart.name
}

output "rule_name" {
  value = aws_cloudwatch_event_rule.on_delete.name
}

output "history_table" {
  value = aws_dynamodb_table.d_history.name
}

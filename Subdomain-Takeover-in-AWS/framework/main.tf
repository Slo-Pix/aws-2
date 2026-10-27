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
  name         = "coll-dart-d-history"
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
  name = "coll-dart-reclaim-lambda"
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
    Statement = [
      {
        Effect   = "Allow",
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        Resource = "*"
      },
      {
        Effect   = "Allow",
        Action   = ["dynamodb:PutItem", "dynamodb:Query"],
        Resource = aws_dynamodb_table.d_history.arn
      },
      {
        Effect   = "Allow",
        Action   = ["s3:CreateBucket"],
        Resource = "arn:aws:s3:::coll-dart-*"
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
      # No elasticbeanstalk actions: the Elastic Beanstalk reclaim path is
      # specified but not implemented (see reclaim_lambda.py::_reclaim_ebs).
    ]
  })
}

resource "aws_lambda_function" "reclaim" {
  function_name    = "coll-dart-reclaim"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "reclaim_lambda.handler"
  filename         = data.archive_file.reclaim_zip.output_path
  source_code_hash = data.archive_file.reclaim_zip.output_base64sha256
  timeout          = 30
  environment {
    variables = {
      DART_EPSILON        = "0.05"
      DART_A_MIN_SECONDS  = "60"
      DART_HISTORY_TABLE  = aws_dynamodb_table.d_history.name
      DART_HOSTED_ZONE_ID = var.hosted_zone_id
    }
  }
}

# ---- Step Functions -------------------------------------------------------
resource "aws_iam_role" "sfn" {
  name = "coll-dart-sfn"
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
  name     = "coll-dart-reclaim"
  role_arn = aws_iam_role.sfn.arn
  definition = templatefile("${path.module}/statemachine.asl.json", {
    reclaim_lambda_arn = aws_lambda_function.reclaim.arn
  })
}

# ---- EventBridge: start DART on a delete event ----------------------------
# Requires an active CloudTrail trail so "AWS API Call via CloudTrail" events
# reach EventBridge. The trail below provides one.
resource "aws_cloudwatch_event_rule" "on_delete" {
  name = "coll-dart-on-delete"
  event_pattern = jsonencode({
    source        = ["aws.s3"],
    "detail-type" = ["AWS API Call via CloudTrail"],
    detail = {
      eventSource = ["s3.amazonaws.com"],
      eventName   = ["DeleteBucket"],
      requestParameters = {
        bucketName = [{ prefix = "coll-dart-" }]
      }
    }
  })
}

resource "aws_iam_role" "events" {
  name = "coll-dart-events"
  assume_role_policy = jsonencode({
    Version = "2012-10-17",
    Statement = [{
      Effect    = "Allow",
      Principal = { Service = "events.amazonaws.com" },
      Action    = "sts:AssumeRole"
    }]
  })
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
  bucket        = "coll-trail-logs-${data.aws_caller_identity.current.account_id}"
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
        Condition = { StringEquals = { "aws:SourceArn" = "arn:aws:cloudtrail:${var.region}:${data.aws_caller_identity.current.account_id}:trail/coll-dart-trail" } }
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
            "aws:SourceArn" = "arn:aws:cloudtrail:${var.region}:${data.aws_caller_identity.current.account_id}:trail/coll-dart-trail"
          }
        }
      }
    ]
  })
}

resource "aws_cloudtrail" "dart" {
  name                          = "coll-dart-trail"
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

output "trail_name" {
  value = aws_cloudtrail.dart.name
}

output "rule_name" {
  value = aws_cloudwatch_event_rule.on_delete.name
}

output "history_table" {
  value = aws_dynamodb_table.d_history.name
}

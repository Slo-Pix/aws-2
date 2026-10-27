# DART AWS Controller

This directory contains the evaluated event-driven S3 responder.
It re-creates a bucket name after a deletion in the same AWS account, preventing
another account from claiming the name while a DNS reference remains.

## Architecture

1. CloudTrail records a `DeleteBucket` management event.
2. EventBridge matches deletions for the evaluated bucket-name prefix.
3. Step Functions obtains a DART retry schedule and performs durable waits.
4. Lambda makes one bounded `CreateBucket` attempt per invocation.
5. DynamoDB stores observed deletion-to-reclaim delays by resource class and
	region.

The Lambda never waits between attempts, so the workflow is not constrained by
Lambda's invocation-duration limit.

## Files

- `main.tf`: Terraform resources and resource-scoped IAM policies.
- `reclaim_lambda.py`: schedule planning and one-attempt S3 reclamation.
- `statemachine.asl.json`: durable wait and retry workflow.

## Deployment

The deployment requires Terraform 1.5 or newer and AWS credentials for a
researcher-controlled account. The EventBridge rule accepts bucket names with
the `coll-dart-` prefix, matching the evaluated campaign.

```sh
terraform init
terraform plan
terraform apply
```

Terraform creates the CloudTrail trail and log bucket required by the event
path. Applying the configuration creates billable AWS resources.

## Scope

The checked-in deployment implements the S3 path used for the live
detection-to-reclaim experiment. The measurement harness separately evaluates
Elastic Beanstalk release timing, Elastic IP allocation behavior, DNS matching,
and benign redeployment handling. Those experiments are not additional
production adapters in this directory.

The controller operates only on resources in the deploying account and does
not scan or modify third-party domains.

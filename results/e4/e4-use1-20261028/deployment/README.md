# E4 deployment (team-e4)

Two isolated Terraform stacks, one per authorized account, plus a generated
`deployment-config.json` the campaign runner reads. Separate state from E1/E2/E3.
No spend happens until the campaign canaries run; `terraform apply` here does
create standing infrastructure (Lambda, Step Functions, DynamoDB, CloudTrail,
EB application/template, security group), which is cheap but real.

Prerequisites (both accounts, from E3): the EB instance profile
`aws-elasticbeanstalk-ec2-role`, the EB service-linked role, and the attacker
profile able to create EB environments. Recheck the EB `solution_stack_name`
is still advertised in each account before applying (pass `-var` to override).

## 1. Attacker scaffolding (account 138067046804)

```bash
cd results/e4/e4-use1-20261028/deployment-attacker
AWS_PROFILE=e3-second terraform init
AWS_PROFILE=e3-second terraform apply
AWS_PROFILE=e3-second terraform output -json attacker > /tmp/e4-attacker.json
```

## 2. Owner responder + EB scaffolding (account 063693212554)

```bash
cd ../deployment
AWS_PROFILE=e3-owner terraform init
AWS_PROFILE=e3-owner terraform apply
AWS_PROFILE=e3-owner terraform output -json campaign > /tmp/e4-owner.json
```

## 3. Assemble deployment-config.json (campaign dir)

```bash
jq -n --slurpfile o /tmp/e4-owner.json --slurpfile a /tmp/e4-attacker.json '{
  region: $o[0].region,
  owner_account: $o[0].owner_account,
  attacker_account: $a[0].attacker_account,
  state_machine_arn: $o[0].state_machine_arn,
  history_table: $o[0].history_table,
  owner: { eb_application: $o[0].application, eb_template: $o[0].template,
           eb_security_group_id: $o[0].security_group },
  attacker: { eb_application: $a[0].eb_application, eb_template: $a[0].eb_template }
}' > ../deployment-config.json
```

`exposure_sim/e4_live.py` reads `deployment-config.json` for every episode.

## Operator permissions

The owner profile (`e3-owner`) must be able to: create/terminate/describe EB
environments in `team-e4-app`; create/delete/head S3 buckets named `team-e4-*`;
`dynamodb:PutItem`/`GetItem` on the `team-e4-d-history` table; and
`states:ListExecutions`/`DescribeExecution` on the `team-e4-reclaim` state
machine. The attacker profile (`e3-second`) must be able to create/terminate EB
environments in `team-e4-atk-app` and create/head S3 buckets named `team-e4-*`.
If a canary hits `AccessDenied`, attach a scoped policy for the missing action
(do not broaden to administrator). The reclaim Lambda's own runtime policy is
`runtime-permissions.json`, created by the owner stack.

## Teardown (after the campaign + cleanup inventory)

Disable events first, drain executions, then destroy — attacker stack last:

```bash
cd results/e4/e4-use1-20261028/deployment
AWS_PROFILE=e3-owner terraform destroy
cd ../deployment-attacker
AWS_PROFILE=e3-second terraform destroy
```

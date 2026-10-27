# EB preflight: not a measured result

Read-only checks on 27 October 2026 using the approved working account:

| Check | Observed result |
| --- | --- |
| STS identity | Authenticated |
| EB DescribeApplications, us-east-1 | No applications |
| IAM GetInstanceProfile, aws-elasticbeanstalk-ec2-role | Profile and associated role exist |
| EC2 DescribeVpcs, us-east-1 | One default VPC |
| EC2 DescribeSubnets, us-east-1 | Six subnets, all with automatic public IP assignment enabled |
| EC2 DescribeVpcEndpoints, us-east-1 | None |
| EC2 DescribeNatGateways, us-east-1 | None |
| Bootstrap IAM role-policy listing | AccessDenied; no policy changes attempted |

These observations neither prove that EB creation is denied nor that a safe
private configuration is impossible. They establish that the account does not
already supply a demonstrated isolated EB deployment path. Network configuration
in the other two regions has not been evaluated. Actual CreateEnvironment and
TerminateEnvironment permissions have not been tested.

No EB applications, environments, compute resources, gateways, or endpoints were
created. No EB trial ran. No EB D_owner result is available.

Before execution, establish an approved non-public deployment and its required
outbound connectivity, verify supported platform and service-role configuration,
estimate compute/storage/network charges for creation and recreation, and set
runtime/cleanup limits consistent with the USD 10 ceiling. Do not silently relax
the safety protocol or report free availability checks as owner creation trials.

The S3 observations cannot substitute for these missing EB observations.

## Additional checks after the setup request

- The existing EB EC2 instance role trusts EC2 and has the AWS-managed EB
  web-tier, worker-tier, and multicontainer policies attached. It was not changed.
- The conventional `aws-elasticbeanstalk-service-role` does not exist, but
  `AWSServiceRoleForElasticBeanstalk` does exist and trusts the EB service.
  Its presence alone does not establish that it substitutes for every
  environment service-role option or that the caller has PassRole permission.
- Python 3.12 on Amazon Linux 2023 platform version 4.13.11 is advertised in
  all three target regions.
- Mumbai has three default-VPC subnets and Ireland has three default-VPC
  subnets; all have automatic public-address assignment enabled.
- The us-east-1 default route table has an internet-gateway route.
- EB DescribeEnvironments in us-east-1 returned no environments.
- IAM ListRoles through the experiment role returned AccessDenied. This
  discovery operation was not bypassed; individual known role reads succeeded.

### Lower-infrastructure alternative requiring a decision

AWS documents `DisableDefaultEC2SecurityGroup` under
`aws:autoscaling:launchconfiguration`. It permits using a custom security group
instead of EB's default group, which otherwise allows HTTP/SSH ingress:
https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/using-features.managing.ec2.instances.sg.html

A possible same-account E1 configuration is a single instance in an existing
public subnet, with a public IPv4 address for outbound bootstrap connectivity,
no inbound security-group rules, and EB's default security group disabled.
This avoids NAT gateways, interface endpoints, and a load balancer. It is
**not** private-subnet deployment: public address allocation and associated
charges must be disclosed. It also must be validated against the platform's
actual option support and resulting instance security groups.

This alternative has not been provisioned or approved as the selected design.
If selected, verify route tables in the other regions, required IAM access,
platform option support, pricing and time limits before a canary. Stop rather
than open inbound ports if application health checks or bootstrap fail.

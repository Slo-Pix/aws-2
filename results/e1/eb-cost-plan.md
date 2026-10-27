# Reduced EB campaign cost and runtime plan

Approved scope: us-east-1, 10 confirmatory trials plus one excluded canary.
No new trial may start after six hours from runner start. Cleanup continues
after that deadline if necessary; a timeout is not permission to leave resources.
One environment at a time; original termination completes before the recreated
environment is allowed to progress to another trial.

Configuration: Linux t3.micro, single instance, 8 GiB gp3 root volume, public
IPv4 for outbound setup, custom no-ingress security group, no load balancer,
NAT gateway, interface endpoints, database, or custom application traffic.
The EB default EC2 security group is disabled. The existing VPC, subnet, and
instance profile are reused without modification.

Planning rates (not a billing quote):

- AWS's T3 product page HTML lists t3.micro On-Demand at USD 0.0104/hour:
  https://aws.amazon.com/ec2/instance-types/t3/
- Public IPv4 planning rate: USD 0.005/address-hour.
  https://aws.amazon.com/vpc/pricing/
- gp3 storage planning rate: USD 0.08/GiB-month in this region; 8 GiB for
  six hours is approximately USD 0.0053 using a 730-hour month.
  https://aws.amazon.com/ebs/pricing/
- Allow up to USD 0.10/hour for two fully bursting vCPUs' surplus credits,
  even though idle sample deployments are expected to use less.

Six aggregate instance-hours at these planning rates are approximately
USD 0.70 including the CPU allowance, before bootstrap transfers, request
charges, taxes, minimum billing increments, and any cleanup tail.
Use USD 2 as the operating estimate and retain USD 8 of the approved USD 10
ceiling as contingency, not as permission to add infrastructure.
No actual bill total has been measured. Account pricing:GetProducts was denied;
no billing permissions were broadened.

Six hours is a runtime guard, not a hard monetary cap. Stop if configuration
drifts, extra instances appear, cleanup fails, or the cost assumptions no longer
hold. Each environment gets at most 20 minutes for readiness and 20 minutes
for termination before explicit failure and cleanup escalation. Instances
created during cleanup or retry ambiguity must be reconciled, not ignored.

Ten sequential trials may not finish within six hours. Report only completed
valid trials and explicitly account for incomplete/configuration-invalid ones.
The first canary validates the operational path before confirmatory collection.

# DNS records that point at the testbed resources. Deleting a backing resource
# while its record remains is what creates the dangling reference. All gated on
# a hosted zone you CONTROL (local.enable_dns).

resource "aws_route53_record" "s3cname" {
  count   = local.enable_dns ? 1 : 0
  zone_id = var.hosted_zone_id
  name    = "s3cname.${var.domain_name}"
  type    = "CNAME"
  ttl     = 60
  records = [aws_s3_bucket_website_configuration.s3cname.website_endpoint]
}

resource "aws_route53_record" "ecc" {
  count   = local.enable_dns && var.enable_ec2 ? 1 : 0
  zone_id = var.hosted_zone_id
  name    = "ecc.${var.domain_name}"
  type    = "A"
  ttl     = 60
  records = [aws_eip.host[0].public_ip]
}

resource "aws_route53_record" "ebscname" {
  count   = local.enable_dns && var.enable_beanstalk ? 1 : 0
  zone_id = var.hosted_zone_id
  name    = "ebscname.${var.domain_name}"
  type    = "CNAME"
  ttl     = 60
  records = [aws_elastic_beanstalk_environment.env[0].cname]
}

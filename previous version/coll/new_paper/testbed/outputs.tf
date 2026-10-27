output "s3cname_bucket" {
  description = "Name of the S3 CNAME-variant victim bucket."
  value       = aws_s3_bucket.s3cname.bucket
}

output "s3cname_website_endpoint" {
  description = "S3 website endpoint a dangling CNAME would point to."
  value       = aws_s3_bucket_website_configuration.s3cname.website_endpoint
}

output "ec2_instance_id" {
  description = "EC2 instance ID (null if disabled)."
  value       = var.enable_ec2 ? aws_instance.host[0].id : null
}

output "ec2_public_ip" {
  description = "Elastic IP of the EC2 host (A-record dangling path)."
  value       = var.enable_ec2 ? aws_eip.host[0].public_ip : null
}

output "beanstalk_cname" {
  description = "Elastic Beanstalk environment CNAME (null if disabled)."
  value       = var.enable_beanstalk ? aws_elastic_beanstalk_environment.env[0].cname : null
}

output "dns_records" {
  description = "FQDNs created (empty if no hosted zone supplied)."
  value = local.enable_dns ? compact([
    "s3cname.${var.domain_name}",
    var.enable_ec2 ? "ecc.${var.domain_name}" : "",
    var.enable_beanstalk ? "ebscname.${var.domain_name}" : "",
  ]) : []
}

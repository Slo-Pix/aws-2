variable "region" {
  description = "AWS region to deploy the testbed into."
  type        = string
  default     = "ap-south-1"
}

variable "project" {
  description = "Short prefix applied to resource names and tags."
  type        = string
  default     = "danglingptr"
}

variable "owner" {
  description = "Owner tag value (for cost attribution / cleanup)."
  type        = string
  default     = "cloudsecure"
}

variable "domain_name" {
  description = "Apex domain you CONTROL (e.g. example.com). Empty = skip all DNS records."
  type        = string
  default     = ""
}

variable "hosted_zone_id" {
  description = "Route 53 hosted zone ID for domain_name. Empty = skip DNS records (resources still deploy, no dangling demo)."
  type        = string
  default     = ""
}

variable "enable_ec2" {
  description = "Create the EC2 instance + Elastic IP (A-record dangling path)."
  type        = bool
  default     = true
}

variable "enable_beanstalk" {
  description = "Create the Elastic Beanstalk environment (slower + more costly; opt-in)."
  type        = bool
  default     = false
}

variable "instance_type" {
  description = "EC2 instance type for the testbed host."
  type        = string
  default     = "t3.micro"
}

variable "ami_id" {
  description = "AMI for the EC2 instance. Empty = latest Amazon Linux 2023 via data source."
  type        = string
  default     = ""
}

variable "admin_cidr" {
  description = "Optional CIDR allowed SSH (22) to the EC2 host, e.g. 203.0.113.4/32. Empty = egress only."
  type        = string
  default     = ""

  validation {
    condition     = var.admin_cidr == "" || var.admin_cidr != "0.0.0.0/0"
    error_message = "admin_cidr must not be 0.0.0.0/0; use your own /32."
  }
}

variable "key_name" {
  description = "Optional existing EC2 key pair name for SSH. Empty = no key."
  type        = string
  default     = ""
}

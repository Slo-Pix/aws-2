data "aws_ami" "al2023" {
  count       = var.enable_ec2 && var.ami_id == "" ? 1 : 0
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-*-x86_64"]
  }

  filter {
    name   = "state"
    values = ["available"]
  }
}

locals {
  ec2_ami = var.ami_id != "" ? var.ami_id : (var.enable_ec2 ? data.aws_ami.al2023[0].id : "")
}

resource "aws_security_group" "ec2" {
  count       = var.enable_ec2 ? 1 : 0
  name        = "${local.name_prefix}-ec2-sg"
  description = "Testbed EC2 SG: egress only unless admin_cidr is set."

  dynamic "ingress" {
    for_each = var.admin_cidr != "" ? [var.admin_cidr] : []
    content {
      description = "SSH from admin_cidr"
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }

  egress {
    description = "All egress"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# EC2 host + Elastic IP: the EIP is the target of a dangling A record. Releasing
# the EIP while the A record remains is the dangling-A -> IP takeover path.
resource "aws_instance" "host" {
  count                  = var.enable_ec2 ? 1 : 0
  ami                    = local.ec2_ami
  instance_type          = var.instance_type
  vpc_security_group_ids = [aws_security_group.ec2[0].id]
  key_name               = var.key_name != "" ? var.key_name : null

  tags = {
    Name = "${local.name_prefix}-ecc-host"
  }
}

resource "aws_eip" "host" {
  count  = var.enable_ec2 ? 1 : 0
  domain = "vpc"

  tags = {
    Name = "${local.name_prefix}-ecc-eip"
  }
}

resource "aws_eip_association" "host" {
  count         = var.enable_ec2 ? 1 : 0
  instance_id   = aws_instance.host[0].id
  allocation_id = aws_eip.host[0].id
}

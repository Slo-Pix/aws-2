resource "random_id" "suffix" {
  byte_length = 3
}

# S3 CNAME victim: the bucket name is arbitrary and a Route 53 CNAME points at
# its website endpoint. Deleting this bucket while the CNAME remains is the
# classic dangling-CNAME -> S3 takeover path.
resource "aws_s3_bucket" "s3cname" {
  bucket        = "${local.name_prefix}-s3cname-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_website_configuration" "s3cname" {
  bucket = aws_s3_bucket.s3cname.id

  index_document {
    suffix = "index.html"
  }

  error_document {
    key = "index.html"
  }
}

resource "aws_s3_bucket_public_access_block" "s3cname" {
  bucket                  = aws_s3_bucket.s3cname.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "s3cname" {
  bucket     = aws_s3_bucket.s3cname.id
  depends_on = [aws_s3_bucket_public_access_block.s3cname]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicReadGetObject"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.s3cname.arn}/*"
    }]
  })
}

resource "aws_s3_object" "s3cname_index" {
  bucket       = aws_s3_bucket.s3cname.id
  key          = "index.html"
  content      = "<html><body><h1>${local.name_prefix} testbed (S3 CNAME victim)</h1><p>Owned-account research apparatus for subdomain-takeover study. Not production.</p></body></html>"
  content_type = "text/html"
}

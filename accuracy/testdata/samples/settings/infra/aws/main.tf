resource "tls_private_key" "partner" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "aws_kms_key" "orders" {
  description              = "Order table and backups"
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
  enable_key_rotation      = true
}

resource "aws_kms_key" "invoices" {
  description              = "Signs invoices for the book shop"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "RSA_4096"
}

resource "aws_kms_key" "releases" {
  description              = "Signs reader app releases"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ML_DSA_65"
}

resource "aws_dynamodb_table" "orders" {
  name         = "orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "order_id"

  attribute {
    name = "order_id"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.orders.arn
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "covers" {
  bucket = aws_s3_bucket.covers.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket" "covers" {
  bucket = "covers-books-example-com"
}

resource "aws_lb_listener" "web" {
  load_balancer_arn = var.web_lb_arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.web_certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = var.web_target_group_arn
  }
}

resource "aws_lb_listener" "readers" {
  load_balancer_arn = var.readers_lb_arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
  certificate_arn   = var.readers_certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = var.readers_target_group_arn
  }
}

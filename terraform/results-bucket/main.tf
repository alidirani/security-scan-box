data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

# The role (not the session) running Terraform: it keeps s3:ListBucket, which HeadBucket needs.
data "aws_iam_session_context" "current" {
  arn = data.aws_caller_identity.current.arn
}

locals {
  account_root = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"
  s3_service   = "s3.${data.aws_region.current.region}.amazonaws.com"
  bucket_arn   = aws_s3_bucket.this.arn
  box_prefix   = "${aws_s3_bucket.this.arn}/box/*"
  has_readers  = length(var.reader_arns) > 0
  listers      = distinct(concat(var.reader_arns, [data.aws_iam_session_context.current.issuer_arn]))
}

# ------------------------------------------------------------------------------
# The key: its own, so the key policy decides who can decrypt, not IAM alone
# ------------------------------------------------------------------------------

resource "aws_kms_key" "this" {
  description             = "Encrypts the scanning box's results in ${var.bucket_name}"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 30
  tags                    = var.tags
}

resource "aws_kms_alias" "this" {
  name          = "alias/${var.bucket_name}"
  target_key_id = aws_kms_key.this.key_id
}

# A separate resource, so the policy can name the writer user once it exists.
resource "aws_kms_key_policy" "this" {
  key_id = aws_kms_key.this.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        # The account can manage the key, but not use it: no Encrypt, Decrypt or GenerateDataKey.
        Sid       = "KeyAdministrationOnly"
        Effect    = "Allow"
        Principal = { AWS = local.account_root }
        Action = [
          "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*", "kms:Update*",
          "kms:Revoke*", "kms:Disable*", "kms:Get*", "kms:Delete*", "kms:TagResource",
          "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion", "kms:RotateKeyOnDemand",
        ]
        Resource = "*"
      },
      {
        Sid       = "BoxEncryptsItsObjectsThroughS3"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_user.writer.arn }
        Action    = "kms:GenerateDataKey"
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:ViaService" = local.s3_service }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = local.box_prefix }
        }
      },
      ], local.has_readers ? [
      {
        Sid       = "ReadersDecryptThroughS3"
        Effect    = "Allow"
        Principal = { AWS = var.reader_arns }
        Action    = "kms:Decrypt"
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:ViaService" = local.s3_service }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = "${local.bucket_arn}/*" }
        }
      },
    ] : [])
  })
}

# ------------------------------------------------------------------------------
# The bucket
# ------------------------------------------------------------------------------

resource "aws_s3_bucket" "this" {
  bucket = var.bucket_name
  tags   = var.tags
}

resource "aws_s3_bucket_ownership_controls" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  bucket                  = aws_s3_bucket.this.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "this" {
  bucket = aws_s3_bucket.this.id
  versioning_configuration {
    status = "Enabled"
  }
}

# No bucket key: with one, the KMS encryption context is the bucket, and the key policy above
# could no longer tell the box's prefix from the rest.
resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.this.arn
    }
    bucket_key_enabled = false
  }
}

# Results are kept as long as on the box, and replaced versions a while longer. Lifecycle rules
# aren't subject to the bucket policy, so they still expire objects nobody may delete.
resource "aws_s3_bucket_lifecycle_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    id     = "retention"
    status = "Enabled"
    filter {}

    expiration {
      days = var.retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = var.noncurrent_days
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.this]
}

resource "aws_s3_bucket_policy" "this" {
  bucket = aws_s3_bucket.this.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        # Nobody deletes a result, admins included: the record of what a scan found stays.
        Sid       = "NoObjectDeletes"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
        Resource  = "${local.bucket_arn}/*"
      },
      merge(
        {
          Sid       = "OnlyReadersRead"
          Effect    = "Deny"
          Principal = "*"
          Action    = ["s3:GetObject", "s3:GetObjectVersion"]
          Resource  = "${local.bucket_arn}/*"
        },
        local.has_readers ? { Condition = { ArnNotEquals = { "aws:PrincipalArn" = var.reader_arns } } } : {}
      ),
      {
        Sid       = "OnlyReadersAndTheDeployerList"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:ListBucket", "s3:ListBucketVersions"]
        Resource  = local.bucket_arn
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = local.listers } }
      },
      {
        Sid         = "WritesOnlyUnderBox"
        Effect      = "Deny"
        Principal   = "*"
        Action      = "s3:PutObject"
        NotResource = local.box_prefix
      },
      {
        Sid       = "OnlyTheBoxWritesUnderBox"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = local.box_prefix
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = aws_iam_user.writer.arn } }
      },
      {
        Sid       = "TheBoxWritesOnlyFromTheBox"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = local.box_prefix
        Condition = { NotIpAddress = { "aws:SourceIp" = var.box_ip_cidr } }
      },
      {
        # A write that names its own encryption must name this key; one that names none gets the
        # bucket's default (this key). Without the first condition, the box's uploads, which send
        # no encryption header, would be refused.
        Sid       = "WritesThatNameEncryptionUseThisKey"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arn}/*"
        Condition = {
          Null                    = { "s3:x-amz-server-side-encryption" = "false" }
          StringNotEqualsIfExists = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.this.arn }
        }
      },
      {
        Sid       = "NoCustomerProvidedKeys"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arn}/*"
        Condition = { Null = { "s3:x-amz-server-side-encryption-customer-algorithm" = "false" } }
      },
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.this]
}

# ------------------------------------------------------------------------------
# The box's write-only user. Its access key is created by hand, straight into the box's
# /etc/security-scans/_results.env (README, "Build the box"), so it is never in Terraform state.
# ------------------------------------------------------------------------------

resource "aws_iam_user" "writer" {
  name = var.writer_user_name
  tags = var.tags
}

resource "aws_iam_user_policy" "writer" {
  name = "put-results-from-the-box"
  user = aws_iam_user.writer.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PutResultsUnderBoxFromTheBox"
        Effect    = "Allow"
        Action    = "s3:PutObject"
        Resource  = local.box_prefix
        Condition = { IpAddress = { "aws:SourceIp" = var.box_ip_cidr } }
      },
      {
        Sid      = "EncryptThroughS3"
        Effect   = "Allow"
        Action   = "kms:GenerateDataKey"
        Resource = aws_kms_key.this.arn
        Condition = {
          StringEquals = { "kms:ViaService" = local.s3_service }
        }
      },
    ]
  })
}

# Nothing but the policy above: a policy added by hand is removed at the next apply.
resource "aws_iam_user_policies_exclusive" "writer" {
  user_name    = aws_iam_user.writer.name
  policy_names = [aws_iam_user_policy.writer.name]
}

resource "aws_iam_user_policy_attachments_exclusive" "writer" {
  user_name   = aws_iam_user.writer.name
  policy_arns = []
}

# ------------------------------------------------------------------------------
# What a reader needs on its side: attach this to each reader's role or user.
# ------------------------------------------------------------------------------

resource "aws_iam_policy" "reader" {
  name        = "${var.bucket_name}-reader"
  description = "List and read the scanning box's results"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ListTheBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:ListBucketVersions"]
        Resource = local.bucket_arn
      },
      {
        Sid      = "ReadResults"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:GetObjectVersion"]
        Resource = "${local.bucket_arn}/*"
      },
      {
        Sid       = "DecryptThroughS3"
        Effect    = "Allow"
        Action    = "kms:Decrypt"
        Resource  = aws_kms_key.this.arn
        Condition = { StringEquals = { "kms:ViaService" = local.s3_service } }
      },
    ]
  })
  tags = var.tags
}

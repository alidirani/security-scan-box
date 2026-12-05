# Plans the module against a mocked AWS provider: no account, no credentials. The checks read the
# policies Terraform would send.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "111122223333"
      arn        = "arn:aws:sts::111122223333:assumed-role/terraform/session"
    }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_region" {
    defaults = { region = "eu-west-1" }
  }
  mock_data "aws_iam_session_context" {
    defaults = { issuer_arn = "arn:aws:iam::111122223333:role/terraform" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = {
      arn = "arn:aws:s3:::acme-security-results"
      id  = "acme-security-results"
    }
  }
  mock_resource "aws_kms_key" {
    defaults = {
      arn    = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
      key_id = "1234abcd-12ab-34cd-56ef-1234567890ab"
    }
  }
  mock_resource "aws_iam_user" {
    defaults = { arn = "arn:aws:iam::111122223333:user/scan-box-results" }
  }
  mock_resource "aws_iam_policy" {
    defaults = { arn = "arn:aws:iam::111122223333:policy/acme-security-results-reader" }
  }
}

variables {
  bucket_name = "acme-security-results"
  box_ip_cidr = "198.51.100.7/32"
  reader_arns = ["arn:aws:iam::111122223333:role/ops-agent"]
}

run "bucket_policy" {
  command = apply

  assert {
    condition     = toset([for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement : s.Sid]) == toset(["DenyInsecureTransport", "NoObjectDeletes", "OnlyReadersRead", "OnlyReadersAndTheDeployerList", "WritesOnlyUnderBox", "OnlyTheBoxWritesUnderBox", "TheBoxWritesOnlyFromTheBox", "WritesThatNameEncryptionUseThisKey", "NoCustomerProvidedKeys"])
    error_message = "The bucket policy must hold exactly the expected statements."
  }

  assert {
    condition     = alltrue([for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement : s.Effect == "Deny"])
    error_message = "The bucket policy only denies: every allow comes from IAM and the key policy."
  }

  assert {
    condition     = one([for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement : s.Condition.NotIpAddress["aws:SourceIp"] if s.Sid == "TheBoxWritesOnlyFromTheBox"]) == "198.51.100.7/32"
    error_message = "Writes under box/ must come from the box's IP only."
  }

  assert {
    condition     = one([for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement : s.Resource if s.Sid == "NoObjectDeletes"]) == "arn:aws:s3:::acme-security-results/*"
    error_message = "No object may be deleted."
  }

  assert {
    condition     = toset(one([for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement : s.Condition.ArnNotEquals["aws:PrincipalArn"] if s.Sid == "OnlyReadersAndTheDeployerList"])) == toset(["arn:aws:iam::111122223333:role/ops-agent", "arn:aws:iam::111122223333:role/terraform"])
    error_message = "Only the readers and the role running Terraform may list (HeadBucket needs it)."
  }

  assert {
    condition     = one([for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement : s.Condition if s.Sid == "WritesThatNameEncryptionUseThisKey"]).Null["s3:x-amz-server-side-encryption"] == "false"
    error_message = "The key rule must apply only to writes that name an encryption, or the box's own uploads are refused."
  }
}

run "writer_and_key" {
  command = apply

  assert {
    condition     = toset(flatten([for s in jsondecode(aws_iam_user_policy.writer.policy).Statement : s.Action])) == toset(["s3:PutObject", "kms:GenerateDataKey"])
    error_message = "The box's user may only put objects and have them encrypted: no read, list or delete."
  }

  assert {
    condition     = one([for s in jsondecode(aws_iam_user_policy.writer.policy).Statement : s.Resource if s.Action == "s3:PutObject"]) == "arn:aws:s3:::acme-security-results/box/*"
    error_message = "The box's user may write under box/ only."
  }

  assert {
    condition     = !contains(flatten([for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Action if s.Sid == "KeyAdministrationOnly"]), "kms:Decrypt")
    error_message = "The account administers the key but can't decrypt with it."
  }

  assert {
    condition     = length([for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s if s.Sid == "ReadersDecryptThroughS3"]) == 1
    error_message = "Readers decrypt through S3."
  }

  assert {
    condition     = alltrue([for r in aws_s3_bucket_server_side_encryption_configuration.this.rule : !r.bucket_key_enabled && one([for d in r.apply_server_side_encryption_by_default : d.sse_algorithm]) == "aws:kms"])
    error_message = "SSE-KMS without a bucket key, so the key policy can tell the box's prefix apart."
  }

  assert {
    condition     = aws_s3_bucket_public_access_block.this.block_public_policy && aws_s3_bucket_public_access_block.this.restrict_public_buckets
    error_message = "The bucket is never public."
  }
}

run "no_readers" {
  command = apply

  variables {
    reader_arns = []
  }

  assert {
    condition     = !can(one([for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement : s if s.Sid == "OnlyReadersRead"]).Condition)
    error_message = "With no readers, reading is denied to everyone, with no exception."
  }

  assert {
    condition     = length([for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s if s.Sid == "ReadersDecryptThroughS3"]) == 0
    error_message = "With no readers, the key policy lets nobody decrypt."
  }
}

run "refuses_a_range_for_the_box" {
  command = plan

  variables {
    box_ip_cidr = "0.0.0.0/0"
  }

  expect_failures = [var.box_ip_cidr]
}

run "refuses_a_reader_that_isnt_an_iam_principal" {
  command = plan

  variables {
    reader_arns = ["*"]
  }

  expect_failures = [var.reader_arns]
}

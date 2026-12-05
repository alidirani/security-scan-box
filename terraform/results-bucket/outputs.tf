output "bucket_name" {
  description = "Put it in box.conf as RESULTS_BUCKET."
  value       = aws_s3_bucket.this.bucket
}

output "bucket_region" {
  description = "Put it in box.conf as RESULTS_REGION."
  value       = data.aws_region.current.region
}

output "kms_key_arn" {
  description = "The key that encrypts every result."
  value       = aws_kms_key.this.arn
}

output "writer_user_name" {
  description = "The IAM user whose access key goes in /etc/security-scans/_results.env on the box."
  value       = aws_iam_user.writer.name
}

output "reader_policy_arn" {
  description = "Attach it to each role or user in reader_arns."
  value       = aws_iam_policy.reader.arn
}

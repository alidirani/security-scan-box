# results-bucket

The S3 bucket the scanning box uploads its summaries to, with:

- its own KMS key. The account can administer it but not decrypt. The box's user can only encrypt
  under `box/`, and readers can only decrypt through S3;
- a bucket policy that only denies: TLS only, no deletes by anyone, reads only by `reader_arns`,
  listing only by readers and the role running Terraform, writes only under `box/`, only by the box's
  user and only from `box_ip_cidr`, and no customer-provided or foreign keys;
- versioning, and lifecycle expiry after `retention_days` (183, as on the box) plus
  `noncurrent_days` for replaced versions;
- the box's IAM user, with exactly one inline policy (`PutObject` under `box/` from the box's IP)
  and nothing attached;
- a reader policy to attach to each reader's role or user.

The box's access key is not created here, so its secret never reaches Terraform state: the README's
"Build the box" creates it straight into the box's key file.

```hcl
module "scan_results" {
  source = "./terraform/results-bucket"

  bucket_name = "acme-security-results"
  box_ip_cidr = "198.51.100.7/32"
  reader_arns = ["arn:aws:iam::111122223333:role/ops-agent"]
}
```

Then put the `bucket_name` and `bucket_region` outputs in `box.conf`, and attach
`reader_policy_arn` to each reader.

`terraform test` (mocked AWS, no account needed) checks the policies' statements and the input
validation.

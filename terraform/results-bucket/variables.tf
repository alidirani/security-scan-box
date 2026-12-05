variable "bucket_name" {
  description = "Name of the results bucket. It must be globally unique."
  type        = string
}

variable "box_ip_cidr" {
  description = "The scanning box's public IPv4 as a /32. The box's key can write only from there."
  type        = string

  validation {
    condition     = can(cidrhost(var.box_ip_cidr, 0)) && endswith(var.box_ip_cidr, "/32") && !startswith(var.box_ip_cidr, "0.")
    error_message = "box_ip_cidr must be one IPv4 address as a /32, such as 203.0.113.10/32."
  }
}

variable "reader_arns" {
  description = "IAM roles or users that may list and read the results (an ops agent, a person). With none, nobody can read them."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for a in var.reader_arns : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:(role|user)/[A-Za-z0-9+=,.@_/-]+$", a))])
    error_message = "Each reader must be an IAM role or user ARN."
  }
}

variable "writer_user_name" {
  description = "Name of the IAM user whose access key lives on the box."
  type        = string
  default     = "scan-box-results"
}

variable "retention_days" {
  description = "Days a result is kept, as on the box (the cron file's 183)."
  type        = number
  default     = 183

  validation {
    condition     = var.retention_days >= 1
    error_message = "retention_days must be at least 1."
  }
}

variable "noncurrent_days" {
  description = "Days a replaced version of a result is kept after it was replaced."
  type        = number
  default     = 30
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}

variable "retention_days" {
  type        = number
  description = "Retention window in days for WAF sync audit artifacts"
  default     = 90
}

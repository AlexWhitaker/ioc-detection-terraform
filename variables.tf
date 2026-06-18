variable "datadog_api_key" {
  description = "Datadog API key"
  type        = string
  sensitive   = true
}

variable "datadog_app_key" {
  description = "Datadog Application key"
  type        = string
  sensitive   = true
}

variable "alert_notification_targets" {
  description = "List of notification targets for security alerts (e.g. @jira-project, @slack-channel)"
  type        = list(string)
  default     = []
}

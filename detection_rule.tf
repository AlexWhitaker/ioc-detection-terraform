resource "datadog_security_monitoring_rule" "threat_intelligence_ioc_domain_in_crowdstrike_fdr_logs" {
  name    = "Threat Intelligence IOC Domain in CrowdStrike FDR Logs"
  enabled = true

  query {
    query            = "source:threat_intel_ingestion @indicator_type:domain"
    group_by_fields  = ["@indicator_value"]
    distinct_fields  = []
    aggregation      = "count"
    name             = "threat_intel_domains"
  }

  query {
    query            = "service:crowdstrike_fdr @event_simpleName:DnsRequest"
    group_by_fields  = ["@DomainName"]
    distinct_fields  = []
    aggregation      = "count"
    name             = "dns_requests"
  }

  options {
    keep_alive           = 3600
    max_signal_duration  = 86400
    detection_method     = "threshold"
    evaluation_window    = 3600
  }

  case {
    name          = "IOC Match Detected"
    status        = "medium"
    notifications = var.alert_notification_targets
    condition     = "threat_intel_domains > 0 && dns_requests > 0"
  }

  message = <<-EOT
    # Domain Threat Intelligence Match Detection

    ## Description
    A domain flagged in threat intelligence feeds was observed in CrowdStrike DNS request logs.

    ## Host Information
    - Hostname: {{@hostname}}
    - Last Logged In User: {{@device.last_login_user}}
    - Device External IP: {{@device.external_ip}}
    - Device Local IP: {{@device.local_ip}}
    - System: {{@device.system_product_name}}

    ## DNS Request Details
    - Requested Domain: {{@DomainName}}
    - Source IP: {{@aip}}
    - Process Name: {{@ContextBaseFileName}}
    - Process ID: {{@ContextProcessId}}

    ## Threat Intel Context
    - Feed Name: {{@feed_name}}
    - Feed Description: {{@feed_description}}
    - Feed Created: {{@feed_created}}
    - Indicator Type: {{@indicator_type}}
    - Malicious Domain: {{@indicator_value}}
    - Intel Source: {{@service}}

    ## Investigation Links
    - [View in CrowdStrike](https://falcon.crowdstrike.com/investigate/events/aid/{{@aid}})
    - [View Host Details](https://falcon.crowdstrike.com/hosts/aid/{{@aid}})

    ## Response Steps
    1. Identify the process making the DNS request
    2. Check if the domain is blocked at the DNS layer
    3. Review threat intel context for the flagged domain
    4. Check for additional communication attempts from the same host
    5. Consider implementing domain blocking if validated malicious
  EOT

  tags             = ["security:threat-intel", "source:crowdstrike"]
  has_extended_title = true
  type             = "log_detection"
}

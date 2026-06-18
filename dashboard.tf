resource "datadog_dashboard" "threat_intel_dns_investigation" {
  title       = "Threat Intelligence DNS Investigation"
  description = "Dashboard for investigating DNS requests matching threat intelligence indicators"
  layout_type = "ordered"

  widget {
    query_value_definition {
      title = "Total Matched DNS Requests"
      request {
        q = "sum:crowdstrike_fdr.dns_requests{event_simpleName:DnsRequest} by {DomainName}"
      }
    }
  }

  widget {
    timeseries_definition {
      title = "DNS Requests Timeline"
      request {
        q = "count:crowdstrike_fdr.dns_requests{event_simpleName:DnsRequest} by {DomainName,hostname}"
      }
    }
  }

  widget {
    toplist_definition {
      title = "Top Requesting Hosts"
      request {
        q = "count:crowdstrike_fdr.dns_requests{event_simpleName:DnsRequest} by {hostname}"
      }
    }
  }

  widget {
    table_definition {
      title = "Recent DNS Request Details"
      request {
        q       = "source:crowdstrike_fdr @event_simpleName:DnsRequest"
        columns = ["hostname", "DomainName", "ContextBaseFileName", "aip", "timestamp"]
      }
    }
  }

  widget {
    toplist_definition {
      title = "Top Processes Making DNS Requests"
      request {
        q = "count:crowdstrike_fdr.dns_requests{event_simpleName:DnsRequest} by {ContextBaseFileName}"
      }
    }
  }

  widget {
    table_definition {
      title = "Threat Intel Matches"
      request {
        q       = "source:threat_intel_ingestion @indicator_type:domain"
        columns = ["indicator_value", "feed_name", "feed_description", "status"]
      }
    }
  }

  widget {
    group_definition {
      title = "Host Details"
      widget {
        table_definition {
          title = "Affected Systems"
          request {
            q       = "source:crowdstrike_host"
            columns = ["hostname", "device.last_login_user", "device.external_ip", "device.local_ip", "device.system_product_name"]
          }
        }
      }
    }
  }
}

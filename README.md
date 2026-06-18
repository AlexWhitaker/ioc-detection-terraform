# threat-intel-detection

Terraform resources for correlating threat intelligence IOC feeds against CrowdStrike Falcon DNS telemetry in Datadog. Deploys a detection rule and investigation dashboard as code.

## What it does

The detection rule joins two data streams in real time:

1. **Threat intel feed** (`source:threat_intel_ingestion`) — domain IOCs ingested from public feeds (see [threat-intel-pipeline](https://github.com/AlexWhitaker/threat-intel-pipeline))
2. **CrowdStrike FDR DNS logs** (`service:crowdstrike_fdr @event_simpleName:DnsRequest`) — live DNS requests from endpoints

When a domain appears in both within a 1-hour window, a medium-severity signal fires with full context: host metadata, process making the request, and threat intel provenance.

## Resources

| File | Resource |
|---|---|
| `detection_rule.tf` | `datadog_security_monitoring_rule` — log correlation detection |
| `dashboard.tf` | `datadog_dashboard` — DNS investigation view |
| `variables.tf` | Input variables |
| `provider.tf` | Datadog provider config |
| `examples/` | Sample log payloads showing expected schema |

## Prerequisites

- Datadog Security Monitoring enabled
- CrowdStrike FDR logs flowing to Datadog (`service:crowdstrike_fdr`)
- Threat intel IOCs ingested to Datadog (`source:threat_intel_ingestion`) — see [threat-intel-pipeline](https://github.com/AlexWhitaker/threat-intel-pipeline)
- Terraform >= 1.0, Datadog provider ~> 3.0

## Usage

```bash
cd threat-intel-detection

terraform init

terraform apply \
  -var="datadog_api_key=$DD_API_KEY" \
  -var="datadog_app_key=$DD_APP_KEY" \
  -var='alert_notification_targets=["@slack-security-alerts"]'
```

## Detection logic

```
threat_intel_domains (IOC domain count, grouped by indicator_value)  > 0
  AND
dns_requests (CrowdStrike DNS count, grouped by DomainName)          > 0
  →  signal: medium severity, 1-hour evaluation window
```

The grouping fields act as the join key — Datadog correlates events where `@indicator_value` from the threat feed matches `@DomainName` from CrowdStrike.

## Signal context

Each alert includes:
- Host: hostname, last logged-in user, internal/external IP
- Process: name and PID making the DNS request
- Intel: feed name, feed description, indicator first-seen date
- Links: direct deep-links into CrowdStrike Falcon for the specific agent ID

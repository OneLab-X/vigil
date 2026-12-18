# Connections

![Connections](images/10-connections.webp)

A connection gives Vigil **read-only** access to one cloud account, log platform or identity provider. Each
connection has log sources (for example App Engine request logs, Cloud Audit Logs, CloudTrail management events);
ingestion runs per source, incrementally, with checkpoints.

## Available connectors

Pick a connector for step-by-step setup, what Vigil reads, the least-privilege access to grant and a troubleshooting
guide.

<div class="connector-grid">
<a class="connector-card" href="Google-Cloud"><img src="images/logos/google-cloud.svg" alt="" width="48" height="48"><strong>Google Cloud</strong><span>Cloud provider · audit, App Engine, load balancer, VPC flow logs</span></a>
<a class="connector-card" href="AWS"><img src="images/logos/aws.svg" alt="" width="48" height="48"><strong>Amazon Web Services</strong><span>Cloud provider · CloudTrail, CloudWatch Logs</span></a>
<a class="connector-card" href="Azure"><img src="images/logos/azure.svg" alt="" width="48" height="48"><strong>Microsoft Azure</strong><span>Cloud provider · Activity Log, Entra ID, Defender for Cloud</span></a>
<a class="connector-card" href="Okta"><img src="images/logos/okta.svg" alt="" width="48" height="48"><strong>Okta</strong><span>Identity provider · System Log</span></a>
<a class="connector-card" href="Datadog"><img src="images/logos/datadog.svg" alt="" width="48" height="48"><strong>Datadog</strong><span>Log platform · logs, Cloud SIEM signals, Audit Trail</span></a>
<a class="connector-card" href="New-Relic"><img src="images/logos/new-relic.svg" alt="" width="48" height="48"><strong>New Relic</strong><span>Log platform · logs via NRQL</span></a>
</div>

Logos are simplified marks for navigation; the names are trademarks of their owners.

## Adding a connection

![Add connection](images/11-add-connection.webp)

**Add connection** shows the supported connectors. The onboarding form for each is generated from the connector's
schema and explains exactly which read-only role to grant. Prefer keyless authentication (workload identity
federation, instance roles, managed identity); service-account keys are refused where the cloud supports better.

After saving, **Test** checks access and flags over-privileged credentials, then Vigil discovers available log sources
you can enable and backfill for a time range.

**Inventory** (Google Cloud, AWS, Azure) is optional and off by default. When an owner or admin turns it on, Vigil
also reads who holds which permissions and which resources exist, daily, for the [[Exposure]] page, incident attack
paths and verifying response steps. It needs extra read-only roles (listed on each connector's page) and never
writes.

Only owners and admins can add or change connections. Installation-level settings are in the
[self-hosting guide](https://github.com/OneLab-X/vigil/blob/main/docs/SELF_HOSTING.md#8-connect-your-first-source).

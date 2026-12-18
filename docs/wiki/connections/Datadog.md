# Datadog

<img class="connector-logo" src="images/logos/datadog.svg" alt="" width="64" height="64">

Vigil reads **logs**, **Cloud SIEM signals** and the **Audit Trail** from Datadog through its search APIs only. Cloud
audit logs you already forward to Datadog (CloudTrail, Google Cloud, Azure) are recognised and normalized as if Vigil
had read them from the cloud directly. Vigil never sends data to Datadog and never changes pipelines, indexes,
monitors or rules.

| | |
|---|---|
| Connector id | `datadog` (log platform) |
| Reads | `POST /api/v2/logs/events/search`, `…/security_monitoring/signals/search`, `…/audit/events/search` |
| Authentication | API key + **scoped** application key |
| Least privilege | Application key scopes `logs_read_data` (+ optional `security_monitoring_signals_read`, `audit_logs_read`) |

## What Vigil reads

| Source | Default query | Scope |
|---|---|---|
| Cloud SIEM signals | `*` | `security_monitoring_signals_read` |
| Datadog Audit Trail | `*` — API keys, roles, pipelines, indexes, security rules | `audit_logs_read` |
| AWS CloudTrail (forwarded) | `source:cloudtrail` | `logs_read_data` |
| Google Cloud logs (forwarded) | `source:gcp*` | `logs_read_data` |
| Azure logs (forwarded) | `source:azure*` | `logs_read_data` |
| Web access logs | `source:(nginx OR apache OR haproxy OR traefik)` | `logs_read_data` |
| Authentication logs | `source:(auth OR sshd OR okta OR auth0) OR @evt.category:authentication` | `logs_read_data` |

Every query can be edited before you enable the source.

## Before you start

- Your Datadog **site**: `datadoghq.com` (US1), `us3.datadoghq.com`, `us5.datadoghq.com`, `datadoghq.eu`,
  `ap1.datadoghq.com`, `ap2.datadoghq.com` or `ddog-gov.com`.
- A Datadog admin to create a service account and keys.

## Set up

1. *Organization Settings → Service Accounts* → **New Service Account** `vigil-reader` with the **Datadog Read Only
   Role**, so no key it owns can exceed read access.
2. On that service account, create an **application key** and restrict its **scopes** to `logs_read_data`, plus
   `security_monitoring_signals_read` and `audit_logs_read` if you want those sources. Do not leave it unscoped: an
   unscoped key inherits every permission of its owner.
3. *Organization Settings → API Keys* → **New Key** `vigil-reader`. (The API key only identifies the org.)
4. In Vigil: *Connections → Add connection → Datadog*:

   | Field | Value |
   |---|---|
   | Datadog site | your site |
   | Organization name | a label, e.g. `acme-prod` (used as the account reference) |
   | Log indexes | `*` for every index the key can read, or specific ones |
   | Base query (optional) | ANDed with every source, e.g. `env:prod` |
   | API key / Application key | from steps 2–3; stored encrypted and never shown again |

5. **Test**, then enable sources and ingest history.

## What Test checks

- Validates the API key on your site.
- Tries to list application keys. A correctly scoped key **cannot** (expected). If it can, Vigil reads its scopes and
  flags anything beyond the list above — or an unscoped key — as **over-privileged**.
- Runs a one-record log search, then probes the SIEM signals and Audit Trail endpoints.

## Limits and behaviour

Paging uses the search cursor with explicit `from`/`to` bounds. `X-RateLimit-*` headers are honoured: Vigil retries
after the reset on HTTP 429 and pauses when the window is exhausted. The log search API is rate limited per org —
prefer a few broad sources with a 5–15 minute poll over many narrow ones.

## Troubleshooting

| What you see | Cause | Fix |
|---|---|---|
| Form: *Datadog API keys are 32 alphanumeric characters* / *application keys are 40* | Keys swapped or a key ID pasted | API key = 32 chars, application key = 40 chars |
| Test: *API key validation failed* | Key revoked, or created on another site | Check the site matches where the key was created (e.g. `datadoghq.eu`) |
| Test: *application key is missing the logs_read_data scope* | Scope not selected | Edit the application key's scopes |
| Test: **over-privileged** | Unscoped key, or extra scopes | Restrict scopes to the list above; create keys on a Read Only service account |
| Test: *log search probe failed … 403* | Key cannot read the chosen indexes | Grant index access to the service account's role, or set indexes to `*` |
| SIEM signals / Audit Trail sources unavailable | Optional scope missing, or Cloud SIEM / Audit Trail not enabled on your plan | Add the scope; check the product is enabled |
| Forwarded CloudTrail not normalized as AWS | The log isn't tagged `source:cloudtrail` | Use Datadog's AWS integration, or edit the source query to match your tags |
| *provider HTTP 429* in the job log | Org-wide search rate limit | Fewer sources, longer poll interval; Vigil backs off automatically |

See also [[Connections]] and [[Detection Rules]].

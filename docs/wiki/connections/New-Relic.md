# New Relic

<img class="connector-logo" src="images/logos/new-relic.svg" alt="" width="64" height="64">

Vigil runs read-only NRQL `SELECT` queries against the `Log` event type through NerdGraph. Cloud audit logs you
forward to New Relic (CloudTrail, Google Cloud, Azure / Entra ID) are recognised and normalized as if Vigil had read
them from the cloud directly. Vigil never writes to New Relic.

| | |
|---|---|
| Connector id | `newrelic` (log platform) |
| Reads | `SELECT * FROM Log WHERE … SINCE … UNTIL …` via `https://api.newrelic.com/graphql` (EU: `api.eu.newrelic.com`) |
| Authentication | **User API key** (`NRAK-…`) of a read-only user |
| Least privilege | A user in a group with the **Read Only** role on one account |

## What Vigil reads

| Source | NRQL `WHERE` predicate |
|---|---|
| AWS CloudTrail (forwarded) | `eventSource LIKE '%.amazonaws.com' AND eventName IS NOT NULL` |
| Google Cloud audit logs (forwarded) | `logName LIKE '%cloudaudit.googleapis.com%'` |
| Azure Activity / Entra ID (forwarded) | `resourceId LIKE '/SUBSCRIPTIONS/%' OR … OR category IN ('SignInLogs', 'AuditLogs')` |
| Web access logs | `logtype IN ('nginx', 'apache', 'haproxy', 'alb', 'elb')` |
| Authentication logs | `logtype IN ('auth', 'sshd', 'okta', 'auth0') OR evt.category = 'authentication'` |
| All logs | no filter — high volume, not recommended |

Predicates can be edited before you enable a source.

## Before you start

- Your **account ID** (number) and **data center region** (US or EU).
- A New Relic admin to create a read-only user.

## Set up

1. *Administration → User management* → create `vigil-reader` in a group with the **Read Only** role, granted only on
   the account to monitor.
2. Sign in as that user → *API keys → Create a key* → **Key type: User**. The key starts with `NRAK-`.
   Admin keys (`NRAA-`), license/ingest keys (`…NRAL`), insert keys (`NRII-`) and browser keys (`NRJS-`) are
   rejected — they carry write/admin rights or cannot read.
3. In Vigil: *Connections → Add connection → New Relic* → region, account ID, optional NRQL `WHERE` filter (e.g.
   `environment = 'prod'`, ANDed with every source) and the key → *Save* → **Test** → enable **Sources**.

## What Test checks

- Checks the key type (`NRAK-` only).
- Confirms NerdGraph can reach the account with this key.
- If the key's user can read user management, flags membership of admin/manager groups as **over-privileged**;
  otherwise reminds you to verify the user is read-only.
- Runs a small NRQL query.

## Limits and behaviour

NRQL returns at most 5,000 rows per query. Vigil queries contiguous time windows; a window that hits the cap (or times
out) is halved and re-queried, so nothing is silently truncated. Overlap is removed by `messageId` or content hash.

## Troubleshooting

| What you see | Cause | Fix |
|---|---|---|
| Form: *must be a New Relic User API key (NRAK-…)* | Admin, license, insert or browser key pasted | Create a **User** key as the read-only user |
| Test: *Admin API keys (NRAA-) grant write/admin rights* | Admin key used | Use a User API key |
| Test: *the key's user cannot access account N* | Wrong account ID or the user isn't granted that account | Check the account ID; add the account to the user's group |
| Test: *NerdGraph authentication failed* | Key revoked, or wrong region | Recreate the key; EU accounts must pick region **EU** |
| Test warning: *The key's user is in admin groups* | User has admin rights | Move the user to a Read Only group |
| Form: *NRQL filter must be a WHERE predicate only* | Filter contains `SELECT`, `FROM`, `SINCE`, `LIMIT`, `FACET`… | Enter only the condition, e.g. `environment = 'prod'` |
| Test: *NRQL probe failed* | No `Log` data in the account, or the query timed out | Check logs arrive in New Relic; narrow the filter |
| Forwarded logs not normalized as AWS / GCP / Azure | Attribute names differ from the presets | Edit the source predicate to match how your forwarder names fields |

See also [[Connections]] and [[Detection Rules]].

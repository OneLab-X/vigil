# Okta

<img class="connector-logo" src="images/logos/okta.svg" alt="" width="64" height="64">

Vigil reads your Okta **System Log** to detect account takeover, MFA prompt spam, admin-role abuse and changes that
weaken sign-in security. It only reads: it never changes users, apps, policies or log streams.

| | |
|---|---|
| Connector id | `okta` (identity provider) |
| Reads | `GET /api/v1/logs` — one source, `okta_system_log` |
| Authentication | OAuth API Services app (recommended) or API token (SSWS) |
| Least privilege | Scope `okta.logs.read` + the **Read-only Administrator** role |
| History | Okta keeps System Log events for 90 days; backfill up to that |

## What Vigil reads

Every System Log event is mapped onto Vigil's normalized event, so the generic rules (brute force, credential
creation, policy and logging changes) work on Okta data as well as the Okta-specific ones.

| Okta events | Becomes | Used by |
|---|---|---|
| `user.session.start`, `user.authentication.*` | sign-in success / failure | [[Detection Rules]] such as repeated failures from one IP |
| `user.mfa.okta_verify.deny_push` | failed sign-in (rejected push) | `VGL-OKTA-001`, `VGL-OKTA-002` |
| `user.account.privilege.grant`, `group.privilege.grant` | admin role granted | `VGL-OKTA-004`, `VGL-IAM-001` |
| `system.api_token.create` | credential created | `VGL-IAM-002` |
| `user.mfa.factor.reset_all`, `user.mfa.factor.deactivate` | identity change | `VGL-OKTA-006` |
| `policy.lifecycle.*`, `policy.rule.*` (update / deactivate / delete), network zone changes | security policy change | `VGL-CFG-001` |
| `system.log_stream.lifecycle.*` (deactivate / delete / update) | logging changed | `VGL-CFG-002` |
| `security.threat.detected`, `security.breached_credential.detected`, `user.risk.detect`, `security.attack.*` | security finding | `VGL-OKTA-003` |
| `policy.evaluate_sign_on` with outcome DENY | blocked by policy | — |

Each event keeps the actor, targets, outcome and reason, client IP and user agent, country/city, ASN and ISP,
the MFA factor and Okta's own `threatSuspected` flag under `normalized.okta.*`, so you can filter on them in the
[[Event Explorer]] and in custom rules.

### Okta detection rules

| Rule | Fires when | Severity |
|---|---|---|
| `VGL-OKTA-001` | ≥3 Okta Verify pushes rejected by one user within 15 minutes (MFA fatigue) | high |
| `VGL-OKTA-002` | two rejected pushes, then a successful MFA by the same user within 30 minutes | critical |
| `VGL-OKTA-003` | ThreatInsight, breached-credential detection or Identity Threat Protection raised a finding | high |
| `VGL-OKTA-004` | an Okta admin role was granted to a user or group | high |
| `VGL-OKTA-005` | an administrator started or was granted an impersonation session | high |
| `VGL-OKTA-006` | all MFA factors of a user were reset | medium |

## Before you start

- An Okta **super administrator** (only to create the app and assign its role — Vigil never needs that level).
- Your Okta-hosted org URL: `https://<org>.okta.com`, `<org>.oktapreview.com`, `<org>.okta-emea.com` or
  `<org>.okta-gov.com`. A custom domain (`login.example.com`) is **not** accepted — use the Okta-hosted URL of the
  same org.
- In Vigil: the **owner** or **admin** role.

## Set up an OAuth service app (recommended)

An API Services app can be limited to one read scope and one read-only role, and its private key never leaves your
Vigil installation.

1. **Create the app.** Okta Admin Console → *Applications → Applications → Create App Integration* → **API Services**
   → name it `vigil-reader` → *Save*. Copy the **Client ID**.
2. **Add a key.** On the app: *General → Client Credentials → Edit* → *Client authentication*: **Public key / Private
   key** → *Add key* → **Generate new key** → copy the private key in **PEM** format (or JSON/JWK) → *Done* → *Save*.
   Okta shows the private key only once.
3. **Turn off DPoP.** Still under *General*, clear **Require Demonstrating Proof of Possession (DPoP) header in token
   requests** and save. Vigil does not support DPoP yet.
4. **Grant the scope.** *Okta API Scopes* → **Grant** `okta.logs.read`. Grant nothing else.
5. **Assign a read-only role.** *Admin roles → Edit assignments* → **Read-only Administrator** → *Save changes*.
   Okta requires an admin role for a service app to read the System Log; this is the smallest one.
6. **Add the connection in Vigil.** *Connections → Add connection → Okta*:

   | Field | Value |
   |---|---|
   | Okta org URL | `https://<org>.okta.com` |
   | Authentication | OAuth service app (recommended) |
   | Client ID | from step 1 |
   | Key ID (optional) | the key's **KID**, only if the app has more than one key |
   | Private key | the PEM (`-----BEGIN PRIVATE KEY-----…`) or JWK from step 2; RSA or EC P-256 |

   The key is encrypted in Vigil's secret store, never shown again and removed from every error message.
7. **Test, then enable the source.** Click **Test** (see below), open **Sources**, enable **Okta System Log**, choose a
   time range and **Ingest history**. New events are then pulled every few minutes.

## Alternative: API token (SSWS)

Use this only if you cannot create an API Services app. An API token **cannot be scoped**: it carries every
permission of the admin who created it, and Okta revokes it after 30 days without use.

1. Create a dedicated admin user (for example `vigil-reader@example.com`) and give it only the **Read-only
   Administrator** role.
2. Sign in as that user → *Security → API → Tokens → Create token* → name it `vigil-reader` → copy the token.
3. In Vigil choose **API token (SSWS)** and paste it.

If the token belongs to a super administrator or org administrator, **Test** marks the connection over-privileged.

## What Test checks

| Check | OAuth service app | API token |
|---|---|---|
| Credential works | gets a token from `/oauth2/v1/token` with a signed `private_key_jwt` assertion | `GET /api/v1/users/me` |
| Over-privileged? | any granted scope other than `okta.logs.read` | any admin role on the token's owner other than Read-only or Report Administrator |
| Can read logs | reads one System Log event from the last 15 minutes | same |

A **read-only** result with a warning is normal for OAuth: with `okta.logs.read` alone Vigil cannot see which admin
roles the app holds, so it reminds you to keep it at Read-only Administrator.

## Filtering what is ingested

The source filter uses Okta's System Log filter syntax and is applied by Okta, so filtered-out events never leave your
org. Leave it empty to ingest everything (recommended for detection). Examples:

```text
eventType sw "user."
eventType sw "user.authentication" or eventType sw "policy." or eventType sw "system."
actor.alternateId ne "svc-scim@example.com"
```

## Limits and behaviour

- **Rate limit.** Okta allows roughly 60 System Log requests a minute per org, shared with your other integrations
  (SIEM, log streaming). Vigil reads up to 1,000 events per request, honours `X-Rate-Limit-Reset` on HTTP 429 and pauses
  when the window is spent. If other tools also poll the System Log, expect slower backfills.
- **Paging.** Vigil follows Okta's `after` cursor and only follows pagination links on your own org.
- **Retention.** Okta keeps 90 days. Older history cannot be backfilled.
- **Duplicates.** Overlapping runs are de-duplicated by the event's `uuid`.

## Troubleshooting

| What you see | Cause | Fix |
|---|---|---|
| Form: *must be https://&lt;org&gt;.okta.com …* | A custom domain, `http://`, a port or a path was entered | Use the Okta-hosted URL, e.g. `https://acme.okta.com` |
| Form: *Okta private key is not a valid PEM or JWK private key* | Public key, certificate or a truncated key pasted | Paste the **private** key exactly as Okta showed it, including the `BEGIN`/`END` lines, or generate a new key |
| Test: *this Okta service app requires DPoP …* | DPoP is required on the app | Clear **Require DPoP** on the app's General tab (setup step 3) |
| Test: *token request failed: invalid_client* | Wrong client ID, the key was deleted or deactivated, or the wrong key ID | Check the client ID; make sure the key is **Active**; set Key ID to the KID shown in Okta, or leave it empty if there is one key |
| Test: *token request failed: invalid_scope* | `okta.logs.read` not granted to the app | *Okta API Scopes* → Grant `okta.logs.read` |
| Test: *System Log read failed: provider HTTP 403* | The app or token owner has no admin role | Assign **Read-only Administrator** (setup step 5) |
| Test: *API token rejected (expired, revoked or for another org)* | Token revoked, unused for 30 days, or from a different org | Create a new token, or switch to an OAuth service app |
| Test: **over-privileged** | Extra scopes on the app, or the API token's owner is a super/org admin | Remove extra scopes; use an admin with only Read-only Administrator |
| Test OK but **Sources** shows *no data* | No events in the last 24 hours match the filter | Clear the filter, or sign in to Okta once to generate an event |
| Ingestion slow or *provider HTTP 429* in the job log | Org-wide rate limit shared with other tools | Let Vigil back off; reduce other System Log pollers, or raise the limit in *Security → API → Rate limits* if your plan allows |
| MFA fatigue rule never fires | Users approve pushes with number challenge, or the org doesn't use Okta Verify push | Expected; `VGL-OKTA-001/002` look only for rejected Okta Verify pushes |

Still stuck? Run `sudo vigil diagnostics` on the server; the archive is secret-masked. See also
[[Connections]] and [[Detection Rules]].

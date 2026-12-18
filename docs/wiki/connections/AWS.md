# Amazon Web Services

<img class="connector-logo" src="images/logos/aws.svg" alt="" width="64" height="64">

Vigil reads **CloudTrail management events** and **CloudWatch Logs** in an AWS account by assuming a read-only IAM
role. There are no access keys: every run uses 1-hour credentials from STS `AssumeRole`, locked to your account with a
unique ExternalId.

| | |
|---|---|
| Connector id | `aws` (cloud) |
| Reads | CloudTrail `LookupEvents` (90-day management history), CloudWatch Logs log groups |
| Authentication | STS `AssumeRole` + per-connection ExternalId |
| Least privilege | The permissions policy below (read-only CloudTrail, CloudWatch Logs, GuardDuty, Security Hub) |
| Inventory (optional) | AWS-managed `SecurityAudit` policy on the same role |

## What Vigil reads

| Source | Notes |
|---|---|
| CloudTrail management events | `LookupEvents`; covers the last 90 days per region. Recommended. |
| CloudWatch log groups | Discovered per account (first 50 groups); enable the ones you need |
| GuardDuty findings, Security Hub findings, VPC Flow Logs | Planned — shown in **Sources** but not ingested yet |

## Before you start

- The 12-digit **account ID** you want to monitor and the **regions** to read (default `us-east-1`).
- Permission to create IAM roles in that account.
- Vigil's own AWS identity: `VIGIL_AWS_PRINCIPAL_ARN`. On EC2 this is the instance-profile role created by the
  [AWS deploy guide](https://github.com/OneLab-X/vigil/tree/main/deploy/cloud/aws).

## Set up

1. **Start the connection in Vigil first.** *Connections → Add connection → Amazon Web Services*: account ID, a role
   ARN you are about to create (e.g. `arn:aws:iam::123456789012:role/vigil-reader`) and regions → *Save*. The
   onboarding panel shows a **trust policy** with a generated ExternalId and a **permissions policy**. Copy both.
2. **Create the role** in the monitored account (*IAM → Roles → Create role → Custom trust policy*) and paste the trust
   policy. It looks like this, with your values:
   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Principal": { "AWS": "arn:aws:iam::<VIGIL_ACCOUNT_ID>:role/vigil-connector" },
       "Action": "sts:AssumeRole",
       "Condition": { "StringEquals": { "sts:ExternalId": "vigil-…" } }
     }]
   }
   ```
3. **Attach the permissions policy** as an inline policy:
   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Action": [
         "cloudtrail:LookupEvents", "cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus",
         "logs:DescribeLogGroups", "logs:FilterLogEvents",
         "guardduty:ListDetectors", "guardduty:ListFindings", "guardduty:GetFindings",
         "securityhub:GetFindings"
       ],
       "Resource": "*"
     }]
   }
   ```
   Name the role exactly as the ARN you entered in step 1.
4. **Test**, then open **Sources**, enable CloudTrail (and any log groups) and ingest history.

### Inventory (optional)

For [[Exposure]] and attack paths, also attach the AWS-managed **SecurityAudit** policy to the role, then turn on
**Inventory** on the connection. Vigil reads `iam:GetAccountAuthorizationDetails` once a day.

## What Test checks

- Assumes the role and confirms with `sts:GetCallerIdentity` that it belongs to the account you entered.
- Reads one CloudTrail event from the last 24 hours (required).
- Lists one CloudWatch log group (optional).
- AWS has no cheap way to list a role's write rights without extra permissions, so Test reminds you to keep the role
  to the policy above (or `SecurityAudit` / `ViewOnlyAccess`-style policies).

## Troubleshooting

| What you see | Cause | Fix |
|---|---|---|
| Test: *AssumeRole failed: … not authorized to perform: sts:AssumeRole* | Trust policy principal or ExternalId doesn't match | Paste the trust policy from Vigil's onboarding panel again; the principal must be Vigil's runtime role and the ExternalId must match exactly |
| Test: *AssumeRole failed: Could not load credentials* (Vigil on EC2) | Containers can't reach the instance profile | Set the IMDSv2 hop limit to 2: `aws ec2 modify-instance-metadata-options --instance-id … --http-put-response-hop-limit 2` |
| Test: *assumed role belongs to X, expected Y* | Role ARN is in a different account than the account ID | Fix the account ID or the role ARN |
| Test: *cloudtrail:LookupEvents: AccessDenied* | Permissions policy not attached | Attach the permissions policy from step 3 |
| Test warning: *CloudWatch Logs not readable — optional* | `logs:DescribeLogGroups` missing | Add it if you want log groups; otherwise ignore |
| No events from some regions | Only the regions listed on the connection are read | Add the regions; CloudTrail `LookupEvents` is regional |
| Lost the ExternalId | It is generated per connection and shown only at creation | Delete and recreate the connection, then update the trust policy |
| Throttling in the job log | CloudTrail `LookupEvents` allows ~2 requests/second per region | Vigil retries with back-off; prefer fewer, longer backfills |

See also [[Connections]] and [[Detection Rules]].

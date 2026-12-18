# Google Cloud

<img class="connector-logo" src="images/logos/google-cloud.svg" alt="" width="64" height="64">

Vigil reads **Cloud Logging** for one Google Cloud project: audit logs, App Engine request logs, load balancer and
Cloud Armor logs and VPC flow logs. It only reads — it never creates sinks, changes IAM or touches resources.

| | |
|---|---|
| Connector id | `gcp` (cloud) |
| Reads | Cloud Logging `entries.list` for one project |
| Authentication | Application Default Credentials (ADC) or Workload Identity Federation (WIF) |
| Least privilege | `roles/logging.viewer` (+ `roles/logging.privateLogViewer` for Data Access logs) |
| Inventory (optional) | `roles/cloudasset.viewer` + `roles/iam.securityReviewer` |

## What Vigil reads

| Source | Filter Vigil uses | Recommended |
|---|---|---|
| Admin Activity audit logs | `logName=".../cloudaudit.googleapis.com%2Factivity"` | yes — IAM, firewall and logging changes (always on, free) |
| System Event audit logs | `…%2Fsystem_event` | yes |
| Policy Denied audit logs | `…%2Fpolicy` | yes — VPC Service Controls / org policy denials |
| HTTP(S) Load Balancer logs | `resource.type="http_load_balancer"` | yes |
| App Engine · default module | `resource.type="gae_app" AND resource.labels.module_id="default"` | yes, if you use App Engine |
| Data Access audit logs | `…%2Fdata_access` | optional — must be enabled in your project and needs `privateLogViewer` |
| Cloud Armor enforcement | load balancer logs with an enforced security policy | optional |
| VPC Flow Logs | `…compute.googleapis.com%2Fvpc_flows` | optional — enable per subnet first |

You can edit any filter before enabling a source (for example another App Engine module).

## Before you start

- The **project ID** (not the number), e.g. `my-project-123456`.
- Someone who can grant IAM roles on that project.
- `gcloud` installed, for the commands below.

## Set up

Pick the option that matches where Vigil runs.

### Option A — Vigil runs on Google Cloud (ADC, keyless)

1. Create a read-only service account and grant it Logs Viewer:
   ```bash
   gcloud iam service-accounts create vigil-reader --project=PROJECT_ID --display-name="Vigil read-only"
   gcloud projects add-iam-policy-binding PROJECT_ID \
     --member=serviceAccount:vigil-reader@PROJECT_ID.iam.gserviceaccount.com --role=roles/logging.viewer
   ```
2. Attach `vigil-reader` to the VM or GKE workload running Vigil, and leave `VIGIL_GCP_CREDENTIALS_FILE` empty.
   The [Google Cloud deploy guide](https://github.com/OneLab-X/vigil/tree/main/deploy/cloud/gcp) does this for you.
3. In Vigil: *Connections → Add connection → Google Cloud* → project ID → **Application Default Credentials**.

### Option B — Vigil runs elsewhere (Workload Identity Federation, keyless)

1. Create `vigil-reader` with `roles/logging.viewer` as in option A.
2. Create a workload identity pool and a provider for the platform Vigil runs on (AWS, Azure or any OIDC issuer),
   and let the pool impersonate the service account:
   ```bash
   gcloud iam workload-identity-pools create vigil-pool --location=global --project=PROJECT_ID
   # add a provider for your platform: gcloud iam workload-identity-pools providers create-aws|create-oidc …
   gcloud iam service-accounts add-iam-policy-binding vigil-reader@PROJECT_ID.iam.gserviceaccount.com \
     --role=roles/iam.workloadIdentityUser \
     --member="principalSet://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/vigil-pool/*"
   ```
3. Generate the credential configuration (`gcloud iam workload-identity-pools create-cred-config …`). It is a JSON
   file with `"type": "external_account"` and contains **no key**.
4. In Vigil choose **Workload Identity Federation** and paste that JSON.

Service-account key files are not accepted in the form. (An installation-wide key file in
`VIGIL_GCP_CREDENTIALS_FILE` still works with ADC, but it is the least preferred option.)

### Data Access logs (optional)

Turn them on in *IAM & Admin → Audit Logs* for the services you care about, and add
`roles/logging.privateLogViewer` to `vigil-reader`. They can be high volume and add Cloud Logging cost.

### Inventory (optional)

For [[Exposure]] and attack paths, grant `roles/cloudasset.viewer` and `roles/iam.securityReviewer` on the project,
then turn on **Inventory** on the connection.

## What Test checks

- Calls `testIamPermissions` on the project for `logging.logEntries.list` and `logging.logs.list` (required),
  `logging.privateLogEntries.list` (optional) and a list of write permissions — sink create/update/delete,
  `logging.logs.delete`, `resourcemanager.projects.setIamPolicy`, `iam.serviceAccountKeys.create`,
  `compute.firewalls.update`. Any write permission marks the connection **over-privileged**.
- Reads one log entry to prove access.

## Troubleshooting

| What you see | Cause | Fix |
|---|---|---|
| Test: *read probe failed … PERMISSION_DENIED* | The identity cannot read logs | Grant `roles/logging.viewer` on the project to the identity Vigil runs as |
| Test warning: *Read-only NOT verified: the Cloud Resource Manager API is disabled …* | `testIamPermissions` needs that API; logs still work | `gcloud services enable cloudresourcemanager.googleapis.com --project=PROJECT_ID` (with user ADC, in your quota project) |
| Test: **over-privileged** / connection `degraded` | The identity has write rights (e.g. project Owner or Editor) | Use a dedicated `vigil-reader` with only Logs Viewer |
| Form: *WIF config must be an external_account credential configuration* | A service-account key JSON was pasted | Generate a WIF credential configuration (option B, step 3) |
| Form: *gcloud_cli auth is for local development only* | `gcloud_cli` mode chosen on a production install | Use ADC or WIF |
| Test: *credential error: Could not load the default credentials* | ADC found no identity | Attach a service account to the host, or set `VIGIL_GCP_CREDENTIALS_FILE` |
| Errors mention a **quota project** | User ADC bills API calls to a different project | Set *Quota project* on the connection, or `gcloud auth application-default set-quota-project PROJECT_ID` |
| Data Access source empty | Data Access logs are off, or `privateLogViewer` missing | See *Data Access logs* above |
| App Engine source empty | Your service isn't the `default` module | Edit the filter's `module_id` before enabling |
| VPC Flow Logs source empty | Flow logs not enabled on the subnet | Enable flow logs per subnet in VPC network settings |

See also [[Connections]] and [[Detection Rules]].

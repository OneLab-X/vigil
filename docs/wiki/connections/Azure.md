# Microsoft Azure

<img class="connector-logo" src="images/logos/azure.svg" alt="" width="64" height="64">

Vigil reads one Azure subscription's **Activity Log**, **Defender for Cloud alerts** and your tenant's **Entra ID
sign-in and audit logs** (through Microsoft Graph or a Log Analytics workspace). It never writes to Azure.

| | |
|---|---|
| Connector id | `azure` (cloud) |
| Reads | Activity Log, Defender for Cloud alerts, Entra ID sign-ins and directory audits |
| Authentication | Managed identity or workload identity federation (keyless); client secret as a fallback |
| Least privilege | **Monitoring Reader** on the subscription + Graph **AuditLog.Read.All** (or **Log Analytics Reader**) |
| Inventory (optional) | **Reader** on the subscription |

## What Vigil reads

| Source | Needs |
|---|---|
| Activity Log | Monitoring Reader (or Reader) on the subscription |
| Defender for Cloud alerts | `Microsoft.Security/alerts/read` (included in Monitoring Reader / Reader) |
| Entra ID sign-in logs | Graph `AuditLog.Read.All` (application) with admin consent — **Entra ID P1/P2** — or Log Analytics `SigninLogs` |
| Entra ID audit logs | Graph `AuditLog.Read.All`, or Log Analytics `AuditLogs` |

Pick *Entra ID logs via*: **Microsoft Graph** (default), **Log Analytics workspace** (if you already export Entra logs
there) or **none**.

## Before you start

- **Directory (tenant) ID** and **subscription ID** (GUIDs).
- An administrator who can assign Azure roles on the subscription and grant admin consent in Entra ID.
- The Azure CLI (`az`) for the commands below.

## Set up

1. **Create an app registration** (skip if you use a managed identity):
   ```bash
   az ad app create --display-name vigil-reader
   az ad sp create --id <appId>
   ```
2. **Grant read-only access** — exactly these, nothing broader:
   ```bash
   az role assignment create --assignee <appId> --role "Monitoring Reader" --scope /subscriptions/<subscriptionId>
   # Entra ID logs via Graph: AuditLog.Read.All (application) + admin consent
   az ad app permission add --id <appId> --api 00000003-0000-0000-c000-000000000000 \
     --api-permissions b0afded3-3588-46d8-8b3d-9842eff778da=Role
   az ad app permission admin-consent --id <appId>
   ```
   Using Log Analytics instead of Graph: assign **Log Analytics Reader** on the workspace and skip the Graph permission.
3. **Choose authentication** (in order of preference):

   | Mode | When | What to enter |
   |---|---|---|
   | **Managed identity** | Vigil runs on an Azure VM | Give the VM a managed identity with the roles above; client ID only for a user-assigned identity. The [Azure deploy guide](https://github.com/OneLab-X/vigil/tree/main/deploy/cloud/azure) sets this up |
   | **Workload identity federation** | AKS, GitHub/GitLab OIDC or any OIDC issuer | Add a federated credential to the app, mount the token file and set `VIGIL_AZURE_FEDERATED_TOKEN_FILE`; enter the client ID |
   | **Client secret** | Neither of the above is possible | `az ad app credential reset --id <appId> --years 1`; paste client ID and secret. Rotate by recreating the connection |
   | Azure CLI | Local development only | Refused in production |

4. In Vigil: *Connections → Add connection → Microsoft Azure* → tenant ID, subscription ID, authentication, client ID
   and Entra ID source (plus workspace ID for Log Analytics) → *Save* → **Test** → enable **Sources**.

### Inventory (optional)

Assign **Reader** on the subscription and turn on **Inventory**: Vigil reads Azure Resource Graph once a day for
[[Exposure]] and attack paths.

## What Test checks

- Gets a token and confirms it was issued for your tenant.
- Lists the caller's effective permissions on the subscription and flags Owner / Contributor / User Access
  Administrator-level rights (`*`, role-assignment, resource-group or NSG writes) as **over-privileged**.
- Checks the Graph token's permissions: `AuditLog.Read.All` is required for Entra via Graph; write-capable ones
  (`*.ReadWrite.*`, `Directory.AccessAsUser.All`, …) are flagged.
- Reads the Activity Log (and the Log Analytics workspace if selected).

## Troubleshooting

| What you see | Cause | Fix |
|---|---|---|
| Test: *token issued for tenant X, expected Y* | Tenant ID doesn't match the app or identity | Use the tenant where the app registration / identity lives |
| Test: *Microsoft Graph: AuditLog.Read.All not granted* | Permission added but no admin consent | `az ad app permission admin-consent --id <appId>` |
| Sign-in logs empty or Graph *403* on sign-ins | Tenant has no Entra ID P1/P2 licence | Use Log Analytics (`SigninLogs`) if you export there, or audit logs only |
| Test: **over-privileged** | Owner, Contributor or User Access Administrator assigned | Remove them; keep Monitoring Reader (or Reader) |
| Test warning: *Defender for Cloud alerts not readable — optional* | Role lacks `Microsoft.Security/alerts/read` | Use Monitoring Reader or Reader on the subscription |
| *managed identity token unavailable* | Vigil isn't on an Azure VM, the VM has no identity, or the client ID doesn't match a user-assigned identity | Enable the identity on the VM; leave client ID empty for system-assigned |
| *workload_identity needs AZURE_FEDERATED_TOKEN_FILE* | Token file not mounted / env var missing | Set `VIGIL_AZURE_FEDERATED_TOKEN_FILE` to the projected token path |
| Test: *Log Analytics query failed* | Wrong workspace ID or no Log Analytics Reader | Check the workspace ID (GUID); assign Log Analytics Reader |
| Source filter rejected: *KQL filter must be a single where-predicate* | Filter contains a pipe (`\|`), `;`, `union` or similar | Write only a condition, e.g. `ResultType != 0` |

See also [[Connections]] and [[Detection Rules]].

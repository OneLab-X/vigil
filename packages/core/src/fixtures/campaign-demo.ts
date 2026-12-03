/**
 * SYNTHETIC TEST DATA — never used on production paths.
 * A distributed, automated reconnaissance campaign for the demo tenant and tests: eight rotating source IPs (RFC 5737)
 * with one client enumerate an API, then a service account used from one of those IPs explores IAM and reads
 * secrets. With campaign correlation on, all of it becomes one incident that reaches the discovery stage.
 */
import { gaeRequest, gcpAudit } from "./synthetic.js";
import type { GcpLogEntry } from "../normalize/gcp.js";

export const DEMO_CAMPAIGN_IPS = Array.from({ length: 8 }, (_, i) => `203.0.113.${20 + i}`);
export const DEMO_CAMPAIGN_PRINCIPAL = "svc-reporting@example-project.iam.gserviceaccount.com";

/** `base` is aligned down to the hour so the behaviour windows (15 / 60 min) hold each phase completely. */
export function buildDemoCampaign(base = new Date(Date.now() - 2 * 3_600_000)): GcpLogEntry[] {
  const h = Math.floor(base.getTime() / 3_600_000) * 3_600_000;
  const out: GcpLogEntry[] = [];
  const ua = "python-httpx/0.27.0";
  // phase 1 — enumeration, one IP after the other, ~2 s apart, inside one 15-minute window
  DEMO_CAMPAIGN_IPS.forEach((ip, k) => {
    for (let i = 0; i < 24; i++) {
      const id = 4100 + k * 8 + Math.floor(i / 3);
      const path = [`/api/v1/accounts/${id}`, `/api/v1/accounts/${id}/keys`, `/api/v1/invoices/${id}`][i % 3]!;
      out.push(gaeRequest({ ts: new Date(h + 60_000 + k * 60_000 + i * 2000), ip, path, status: i % 5 === 0 ? 200 : 404, ua }));
    }
  });
  // phase 2 — the service account, called from one of the enumeration IPs, explores IAM and reads secrets
  const ip = DEMO_CAMPAIGN_IPS[7]!;
  const calls: Array<[string, string]> = [
    ["google.cloud.resourcemanager.v3.Projects.GetIamPolicy", "cloudresourcemanager.googleapis.com"],
    ["google.iam.admin.v1.ListRoles", "iam.googleapis.com"], ["google.iam.admin.v1.GetRole", "iam.googleapis.com"],
    ["google.iam.admin.v1.ListServiceAccounts", "iam.googleapis.com"], ["google.iam.admin.v1.QueryGrantableRoles", "iam.googleapis.com"],
    ["google.cloud.resourcemanager.v3.Projects.TestIamPermissions", "cloudresourcemanager.googleapis.com"],
    ["google.cloud.secretmanager.v1.SecretManagerService.ListSecrets", "secretmanager.googleapis.com"],
    ["google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion", "secretmanager.googleapis.com"],
    ["google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion", "secretmanager.googleapis.com"],
    ["google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion", "secretmanager.googleapis.com"],
    ["storage.buckets.list", "storage.googleapis.com"], ["v1.compute.instances.list", "compute.googleapis.com"],
    ["google.cloud.sql.v1.SqlInstancesService.List", "sqladmin.googleapis.com"], ["google.container.v1.ClusterManager.ListClusters", "container.googleapis.com"],
    ["google.cloud.functions.v2.FunctionService.ListFunctions", "cloudfunctions.googleapis.com"], ["google.pubsub.v1.Publisher.ListTopics", "pubsub.googleapis.com"],
    ["google.cloud.run.v2.Services.ListServices", "run.googleapis.com"], ["google.cloud.bigquery.v2.DatasetService.ListDatasets", "bigquery.googleapis.com"],
  ];
  calls.forEach(([method, service], i) => out.push(gcpAudit({
    ts: new Date(h + 20 * 60_000 + i * 45_000), method, service, principal: DEMO_CAMPAIGN_PRINCIPAL, ip, resource: "projects/example-project",
    log: "activity", code: method.includes("TestIamPermissions") ? 7 : undefined,
  })));
  return out;
}

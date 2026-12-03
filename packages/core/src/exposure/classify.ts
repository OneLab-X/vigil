import type { Capability } from "./types.js";

/**
 * Permission → capability classification. Deliberately coarse and conservative: a capability is assigned only when a
 * well-known role or permission clearly grants it. Unknown roles/permissions contribute nothing (and the collector
 * records a warning) rather than being guessed.
 */
const ALL: Capability[] = ["read_data", "write_data", "secret_read", "iam_admin", "credential_create", "impersonate", "compute_exec", "logging_admin", "network_admin", "key_admin"];

// ---------- GCP ----------
const GCP_ROLES: Record<string, Capability[]> = {
  "roles/owner": ALL, "roles/viewer": [], "roles/browser": [], "roles/iam.securityReviewer": [], "roles/logging.viewer": [], "roles/monitoring.viewer": [],
  "roles/editor": ["read_data", "write_data", "compute_exec", "network_admin", "logging_admin", "impersonate", "credential_create"],
  "roles/resourcemanager.projectIamAdmin": ["iam_admin"], "roles/iam.securityAdmin": ["iam_admin"], "roles/iam.roleAdmin": ["iam_admin"],
  "roles/resourcemanager.organizationAdmin": ["iam_admin"], "roles/resourcemanager.folderAdmin": ["iam_admin"],
  "roles/iam.serviceAccountTokenCreator": ["impersonate"], "roles/iam.serviceAccountUser": ["impersonate"], "roles/iam.workloadIdentityUser": ["impersonate"],
  "roles/iam.serviceAccountAdmin": ["impersonate", "iam_admin"], "roles/iam.serviceAccountKeyAdmin": ["credential_create"],
  "roles/secretmanager.secretAccessor": ["secret_read"], "roles/secretmanager.admin": ["secret_read", "iam_admin"],
  "roles/storage.objectViewer": ["read_data"], "roles/storage.objectUser": ["read_data", "write_data"], "roles/storage.objectAdmin": ["read_data", "write_data"],
  "roles/storage.admin": ["read_data", "write_data", "iam_admin"], "roles/bigquery.dataViewer": ["read_data"], "roles/bigquery.dataEditor": ["read_data", "write_data"],
  "roles/bigquery.dataOwner": ["read_data", "write_data", "iam_admin"], "roles/bigquery.admin": ["read_data", "write_data", "iam_admin"],
  "roles/cloudsql.client": ["read_data"], "roles/cloudsql.admin": ["read_data", "write_data"], "roles/spanner.databaseReader": ["read_data"],
  "roles/datastore.user": ["read_data", "write_data"], "roles/datastore.viewer": ["read_data"],
  "roles/logging.admin": ["logging_admin"], "roles/logging.configWriter": ["logging_admin"],
  "roles/compute.admin": ["compute_exec", "network_admin"], "roles/compute.instanceAdmin": ["compute_exec"], "roles/compute.instanceAdmin.v1": ["compute_exec"],
  "roles/run.admin": ["compute_exec"], "roles/run.developer": ["compute_exec"], "roles/cloudfunctions.admin": ["compute_exec"], "roles/cloudfunctions.developer": ["compute_exec"],
  "roles/container.admin": ["compute_exec"], "roles/container.developer": ["compute_exec"], "roles/compute.networkAdmin": ["network_admin"], "roles/compute.securityAdmin": ["network_admin"],
  "roles/cloudkms.admin": ["key_admin", "iam_admin"], "roles/cloudkms.cryptoKeyDecrypter": ["key_admin"], "roles/cloudkms.cryptoKeyEncrypterDecrypter": ["key_admin"],
};
const GCP_PERMS: Array<[RegExp, Capability]> = [
  [/^secretmanager\.versions\.access$/, "secret_read"],
  [/^(storage\.objects\.get|bigquery\.tables\.getData|cloudsql\.instances\.connect|spanner\.databases\.read|datastore\.entities\.get)$/, "read_data"],
  [/^(storage\.objects\.(create|delete|update)|bigquery\.tables\.updateData|datastore\.entities\.(create|update|delete))$/, "write_data"],
  [/\.setIamPolicy$|^iam\.roles\.(create|update)$/, "iam_admin"],
  [/^iam\.serviceAccounts\.(getAccessToken|actAs|signBlob|signJwt|implicitDelegation|getOpenIdToken)$/, "impersonate"],
  [/^iam\.serviceAccountKeys\.create$/, "credential_create"],
  [/^logging\.(sinks\.(update|delete)|logs\.delete|buckets\.(update|delete)|settings\.update)$/, "logging_admin"],
  [/^(compute\.instances\.(create|setMetadata|setServiceAccount)|run\.services\.(create|update)|cloudfunctions\.functions\.(create|update)|container\.pods\.exec)$/, "compute_exec"],
  [/^compute\.firewalls\.(create|update|delete)$/, "network_admin"],
  [/^cloudkms\.cryptoKeyVersions\.useToDecrypt$/, "key_admin"],
];
export function gcpRoleCapabilities(role: string, customPermissions?: string[]): { caps: Capability[]; known: boolean } {
  if (GCP_ROLES[role]) return { caps: GCP_ROLES[role]!, known: true };
  if (customPermissions) return { caps: permsToCaps(customPermissions, GCP_PERMS), known: true };
  return { caps: [], known: false };
}

// ---------- AWS ----------
/** Representative actions per capability; a policy Action glob granting any of them grants the capability. */
const AWS_ACTIONS: Record<Capability, string[]> = {
  iam_admin: ["iam:PutUserPolicy", "iam:PutRolePolicy", "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:CreatePolicyVersion", "iam:UpdateAssumeRolePolicy", "iam:PutGroupPolicy", "iam:AttachGroupPolicy"],
  credential_create: ["iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"],
  impersonate: ["sts:AssumeRole"],
  secret_read: ["secretsmanager:GetSecretValue", "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath"],
  read_data: ["s3:GetObject", "dynamodb:GetItem", "dynamodb:Scan", "dynamodb:Query", "rds-db:connect", "rds-data:ExecuteStatement"],
  write_data: ["s3:PutObject", "s3:DeleteObject", "dynamodb:PutItem", "dynamodb:DeleteItem"],
  compute_exec: ["ec2:RunInstances", "lambda:UpdateFunctionCode", "lambda:CreateFunction", "ssm:SendCommand", "ssm:StartSession", "ecs:RunTask"],
  logging_admin: ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors", "logs:DeleteLogGroup"],
  network_admin: ["ec2:AuthorizeSecurityGroupIngress", "ec2:ModifySecurityGroupRules", "ec2:CreateNetworkAclEntry"],
  key_admin: ["kms:Decrypt", "kms:CreateGrant", "kms:PutKeyPolicy"],
};
const globRe = new Map<string, RegExp>();
export function awsActionMatches(pattern: string, action: string): boolean {
  let re = globRe.get(pattern);
  if (!re) { re = new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`, "i"); globRe.set(pattern, re); }
  return re.test(action);
}
export function awsActionsCapabilities(actions: string[]): Capability[] {
  const out = new Set<Capability>();
  for (const [cap, reps] of Object.entries(AWS_ACTIONS) as Array<[Capability, string[]]>) {
    if (actions.some((p) => reps.some((a) => awsActionMatches(p, a)))) out.add(cap);
  }
  return [...out];
}

// ---------- Azure ----------
const AZURE_ROLES: Record<string, Capability[]> = {
  "owner": ALL, "user access administrator": ["iam_admin"], "role based access control administrator": ["iam_admin"],
  "contributor": ["read_data", "write_data", "compute_exec", "network_admin", "logging_admin"],
  "key vault administrator": ["secret_read", "key_admin"], "key vault secrets officer": ["secret_read"], "key vault secrets user": ["secret_read"],
  "key vault crypto user": ["key_admin"], "storage blob data reader": ["read_data"], "storage blob data contributor": ["read_data", "write_data"],
  "storage blob data owner": ["read_data", "write_data", "iam_admin"], "storage account contributor": ["read_data", "write_data"],
  "virtual machine contributor": ["compute_exec"], "virtual machine administrator login": ["compute_exec"], "website contributor": ["compute_exec"],
  "managed identity operator": ["impersonate"], "network contributor": ["network_admin"], "monitoring contributor": ["logging_admin"],
  "log analytics contributor": ["logging_admin"], "sql db contributor": ["read_data", "write_data"], "cosmos db account reader role": ["read_data"],
};
const AZURE_ACTIONS: Array<[RegExp, Capability]> = [
  [/^\*$/, "iam_admin"], [/^microsoft\.authorization\/(roleassignments|roledefinitions)\/write$/i, "iam_admin"],
  [/^microsoft\.keyvault\/vaults\/secrets\/(getsecret|readmetadata)\/action$/i, "secret_read"],
  [/^microsoft\.storage\/storageaccounts\/blobservices\/containers\/blobs\/read$/i, "read_data"],
  [/^microsoft\.compute\/virtualmachines\/(runcommand|write)/i, "compute_exec"],
  [/^microsoft\.managedidentity\/userassignedidentities\/assign\/action$/i, "impersonate"],
  [/^microsoft\.insights\/diagnosticsettings\/(write|delete)$/i, "logging_admin"],
  [/^microsoft\.network\/networksecuritygroups\/(write|securityrules\/write)$/i, "network_admin"],
];
export function azureRoleCapabilities(roleName: string, actions?: string[]): { caps: Capability[]; known: boolean } {
  const k = roleName.trim().toLowerCase();
  if (AZURE_ROLES[k]) return { caps: AZURE_ROLES[k]!, known: true };
  if (actions?.length) return { caps: actions.includes("*") ? ALL : permsToCaps(actions, AZURE_ACTIONS), known: true };
  return { caps: [], known: false };
}

function permsToCaps(perms: string[], table: Array<[RegExp, Capability]>): Capability[] {
  const out = new Set<Capability>();
  for (const p of perms) for (const [re, c] of table) if (re.test(p)) out.add(c);
  return [...out];
}

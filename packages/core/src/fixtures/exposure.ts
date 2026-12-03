/**
 * SYNTHETIC TEST DATA — never used on production paths.
 * Raw inventory payloads (as the provider APIs return them) for tests and the demo tenant. The GCP fixture matches the
 * demo campaign (svc-reporting@example-project).
 */
import type { GcpIamPolicyResult, GcpResourceResult } from "../exposure/gcp.js";
import type { AwsAuthDetails } from "../exposure/aws.js";
import type { AzureResourceRow, AzureRoleAssignmentRow, AzureRoleDefinitionRow } from "../exposure/azure.js";

const P = "projects/123456789012";
const SA = (e: string) => `//iam.googleapis.com/projects/example-project/serviceAccounts/${e}`;
export const GCP_INVENTORY_FIXTURE: { resources: GcpResourceResult[]; policies: GcpIamPolicyResult[]; customRoles: Record<string, string[]> } = {
  resources: [
    { name: "//cloudresourcemanager.googleapis.com/projects/example-project", assetType: "cloudresourcemanager.googleapis.com/Project", project: P, displayName: "example-project" },
    { name: "//secretmanager.googleapis.com/projects/123456789012/secrets/db-admin-password", assetType: "secretmanager.googleapis.com/Secret", project: P, labels: { "crown-jewel": "true" } },
    { name: "//secretmanager.googleapis.com/projects/123456789012/secrets/api-signing-key", assetType: "secretmanager.googleapis.com/Secret", project: P },
    { name: "//storage.googleapis.com/customer-exports", assetType: "storage.googleapis.com/Bucket", project: P, labels: { crown_jewel: "true" } },
    { name: "//storage.googleapis.com/public-assets", assetType: "storage.googleapis.com/Bucket", project: P },
    { name: SA("svc-reporting@example-project.iam.gserviceaccount.com"), assetType: "iam.googleapis.com/ServiceAccount", project: P, displayName: "Reporting" },
    { name: SA("deployer@example-project.iam.gserviceaccount.com"), assetType: "iam.googleapis.com/ServiceAccount", project: P, displayName: "Deployer" },
    { name: "//logging.googleapis.com/projects/example-project/sinks/_Default", assetType: "logging.googleapis.com/LogSink", project: P },
  ],
  policies: [
    { resource: "//cloudresourcemanager.googleapis.com/projects/example-project", project: P, assetType: "cloudresourcemanager.googleapis.com/Project", policy: { bindings: [
      { role: "roles/owner", members: ["serviceAccount:deployer@example-project.iam.gserviceaccount.com", "user:olivia@example.com"] },
      { role: "roles/viewer", members: ["serviceAccount:svc-reporting@example-project.iam.gserviceaccount.com"] },
      { role: "projects/example-project/roles/logRetention", members: ["group:platform@example.com"] },
      { role: "roles/storage.objectViewer", members: ["group:data-team@example.com"], condition: { title: "business hours" } },
    ] } },
    { resource: "//secretmanager.googleapis.com/projects/123456789012/secrets/db-admin-password", project: P, assetType: "secretmanager.googleapis.com/Secret", policy: { bindings: [
      { role: "roles/secretmanager.secretAccessor", members: ["serviceAccount:svc-reporting@example-project.iam.gserviceaccount.com"] },
    ] } },
    { resource: SA("deployer@example-project.iam.gserviceaccount.com"), project: P, assetType: "iam.googleapis.com/ServiceAccount", policy: { bindings: [
      { role: "roles/iam.serviceAccountTokenCreator", members: ["serviceAccount:svc-reporting@example-project.iam.gserviceaccount.com"] },
    ] } },
    { resource: "//storage.googleapis.com/public-assets", project: P, assetType: "storage.googleapis.com/Bucket", policy: { bindings: [
      { role: "roles/storage.objectViewer", members: ["allUsers"] },
    ] } },
    { resource: "//storage.googleapis.com/customer-exports", project: P, assetType: "storage.googleapis.com/Bucket", policy: { bindings: [
      { role: "roles/storage.legacyBucketReader", members: ["projectViewer:example-project"] },
    ] } },
  ],
  customRoles: { "projects/example-project/roles/logRetention": ["logging.buckets.update", "logging.buckets.get"] },
};

const A = "111122223333";
const doc = (o: unknown) => encodeURIComponent(JSON.stringify(o));
export const AWS_INVENTORY_FIXTURE: AwsAuthDetails = {
  UserDetailList: [
    { Arn: `arn:aws:iam::${A}:user/ci`, UserName: "ci", GroupList: ["builders"], UserPolicyList: [{ PolicyName: "assume-deploy", PolicyDocument: doc({ Statement: [{ Effect: "Allow", Action: "sts:AssumeRole", Resource: `arn:aws:iam::${A}:role/deploy-admin` }] }) }] },
    { Arn: `arn:aws:iam::${A}:user/analyst`, UserName: "analyst", UserPolicyList: [{ PolicyName: "read-exports", PolicyDocument: doc({ Statement: [
      { Effect: "Allow", Action: ["s3:Get*", "s3:List*"], Resource: ["arn:aws:s3:::customer-exports", "arn:aws:s3:::customer-exports/*"] },
      { Effect: "Deny", Action: "s3:GetObject", Resource: "arn:aws:s3:::customer-exports/pii/*" },
    ] }) }] },
  ],
  GroupDetailList: [{ Arn: `arn:aws:iam::${A}:group/builders`, GroupName: "builders", GroupPolicyList: [{ PolicyName: "ssm-read", PolicyDocument: doc({ Statement: [{ Effect: "Allow", Action: "ssm:GetParameter*", Resource: `arn:aws:ssm:us-east-1:${A}:parameter/build/*` }] }) }] }],
  RoleDetailList: [
    { Arn: `arn:aws:iam::${A}:role/deploy-admin`, RoleName: "deploy-admin", AttachedManagedPolicies: [{ PolicyName: "AdministratorAccess", PolicyArn: "arn:aws:iam::aws:policy/AdministratorAccess" }],
      AssumeRolePolicyDocument: doc({ Statement: [{ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:user/ci` }, Action: "sts:AssumeRole" }] }) },
    { Arn: `arn:aws:iam::${A}:role/app-runtime`, RoleName: "app-runtime", RolePolicyList: [{ PolicyName: "secrets", PolicyDocument: doc({ Statement: [{ Effect: "Allow", Action: "secretsmanager:GetSecretValue", Resource: `arn:aws:secretsmanager:us-east-1:${A}:secret:prod/db-AbCdEf`, Condition: { StringEquals: { "aws:RequestedRegion": "us-east-1" } } }] }) }],
      AssumeRolePolicyDocument: doc({ Statement: [{ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:root` }, Action: "sts:AssumeRole" }] }) },
  ],
  Policies: [{ Arn: "arn:aws:iam::aws:policy/AdministratorAccess", PolicyName: "AdministratorAccess", DefaultVersionId: "v1", PolicyVersionList: [{ VersionId: "v1", IsDefaultVersion: true, Document: doc({ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }) }] }],
};

const SUB = "00000000-0000-0000-0000-00000000a5b1";
const kv = `/subscriptions/${SUB}/resourceGroups/prod/providers/Microsoft.KeyVault/vaults/prod-kv`;
const mi = `/subscriptions/${SUB}/resourceGroups/prod/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deploy-mi`;
export const AZURE_INVENTORY_FIXTURE: { subscriptionId: string; resources: AzureResourceRow[]; assignments: AzureRoleAssignmentRow[]; definitions: AzureRoleDefinitionRow[] } = {
  subscriptionId: SUB,
  resources: [
    { id: kv, name: "prod-kv", type: "Microsoft.KeyVault/vaults", tags: { "crown-jewel": "true" } },
    { id: mi, name: "deploy-mi", type: "Microsoft.ManagedIdentity/userAssignedIdentities", properties: { principalId: "33333333-3333-3333-3333-333333333333" } },
    { id: `/subscriptions/${SUB}/resourceGroups/prod/providers/Microsoft.Storage/storageAccounts/exports`, name: "exports", type: "Microsoft.Storage/storageAccounts" },
  ],
  definitions: [
    { id: "/providers/Microsoft.Authorization/roleDefinitions/4633458b-17de-408a-b874-0445c86b69e6", properties: { roleName: "Key Vault Secrets User" } },
    { id: "/providers/Microsoft.Authorization/roleDefinitions/f1a07417-d97a-45cb-824c-7a7467783830", properties: { roleName: "Managed Identity Operator" } },
    { id: "/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635", properties: { roleName: "Owner" } },
  ],
  assignments: [
    { id: "ra1", properties: { principalId: "11111111-1111-1111-1111-111111111111", principalType: "User", roleDefinitionId: "/providers/Microsoft.Authorization/roleDefinitions/f1a07417-d97a-45cb-824c-7a7467783830", scope: mi } },
    { id: "ra2", properties: { principalId: "33333333-3333-3333-3333-333333333333", principalType: "ServicePrincipal", roleDefinitionId: "/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635", scope: `/subscriptions/${SUB}` } },
    { id: "ra3", properties: { principalId: "22222222-2222-2222-2222-222222222222", principalType: "User", roleDefinitionId: "/providers/Microsoft.Authorization/roleDefinitions/4633458b-17de-408a-b874-0445c86b69e6", scope: kv } },
  ],
};

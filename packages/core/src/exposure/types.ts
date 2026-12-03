/**
 * Exposure model: a read-only snapshot of who can do what in a cloud account, reduced to coarse capability classes.
 * Collected by connector inventory adapters (GCP Cloud Asset Inventory, AWS IAM, Azure Resource Graph). Everything is
 * derived from configuration; where Vigil cannot evaluate a policy precisely (conditions, deny statements, SCPs,
 * unexpanded roles) the edge is marked `uncertain` — never upgraded to certain.
 */
export const CAPABILITIES = [
  "read_data", "write_data", "secret_read", "iam_admin", "credential_create", "impersonate", "compute_exec", "logging_admin", "network_admin", "key_admin",
] as const;
export type Capability = (typeof CAPABILITIES)[number];

export type AssetKind =
  | "user" | "service_account" | "role" | "group" | "account" | "secret" | "secret_store" | "bucket" | "database"
  | "compute" | "function" | "kms_key" | "logging" | "network" | "other";

export interface InvAsset {
  /** provider-native identifier (GCP full resource name / email, AWS ARN, Azure resource id lowercased) */
  key: string;
  kind: AssetKind;
  name: string;
  /** scopes this asset sits in (project / account / subscription / resource group …), nearest last */
  ancestors: string[];
  attributes?: Record<string, unknown>;
}

/** principal holds `capabilities` on everything at or under `scope`. */
export interface InvGrant { principal: string; scope: string; capabilities: Capability[]; via: string; uncertain: boolean }
/** `from` can act as `to` (assume role / impersonate service account / use managed identity). */
export interface InvTrust { from: string; to: string; via: string; uncertain: boolean }
export interface InvMembership { member: string; group: string }
export interface InvExposure { asset: string; kind: "public"; detail: string }

export interface InventorySnapshot {
  provider: string;
  account: string;
  collectedAt: string;
  /** "gcp:cloudasset" | "aws:iam" | "azure:resourcegraph" | "fixture" */
  source: string;
  assets: InvAsset[];
  grants: InvGrant[];
  trusts: InvTrust[];
  memberships: InvMembership[];
  exposures: InvExposure[];
  warnings: string[];
}

export const emptySnapshot = (provider: string, account: string, source: string): InventorySnapshot => ({
  provider, account, source, collectedAt: new Date().toISOString(), assets: [], grants: [], trusts: [], memberships: [], exposures: [], warnings: [],
});

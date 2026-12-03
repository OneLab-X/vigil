import { gcpRoleCapabilities } from "./classify.js";
import { emptySnapshot, type AssetKind, type InventorySnapshot } from "./types.js";

/** Subset of Cloud Asset Inventory `searchAllResources` / `searchAllIamPolicies` results we rely on. */
export interface GcpResourceResult { name: string; assetType: string; project?: string; displayName?: string; labels?: Record<string, string>; parentFullResourceName?: string }
export interface GcpIamPolicyResult { resource: string; project?: string; assetType?: string; policy?: { bindings?: Array<{ role: string; members?: string[]; condition?: unknown }> } }

const KIND: Array<[RegExp, AssetKind]> = [
  [/^secretmanager\.googleapis\.com\/Secret$/, "secret"], [/^storage\.googleapis\.com\/Bucket$/, "bucket"],
  [/^(sqladmin\.googleapis\.com\/Instance|bigquery\.googleapis\.com\/(Dataset|Table)|spanner\.googleapis\.com\/Database|firestore\.googleapis\.com\/Database)$/, "database"],
  [/^iam\.googleapis\.com\/ServiceAccount$/, "service_account"], [/^cloudresourcemanager\.googleapis\.com\/Project$/, "account"],
  [/^(compute\.googleapis\.com\/Instance|container\.googleapis\.com\/Cluster)$/, "compute"], [/^(run\.googleapis\.com\/Service|cloudfunctions\.googleapis\.com\/(Cloud)?Function)$/, "function"],
  [/^cloudkms\.googleapis\.com\/CryptoKey$/, "kms_key"], [/^logging\.googleapis\.com\/(LogSink|LogBucket)$/, "logging"],
  [/^compute\.googleapis\.com\/(Firewall|Network)$/, "network"],
];
const kindOf = (t: string): AssetKind => KIND.find(([re]) => re.test(t))?.[1] ?? "other";
const saEmail = (name: string) => /serviceAccounts\/([^/]+@[^/]+)$/.exec(name)?.[1]?.toLowerCase() ?? null;
const shortName = (name: string) => name.split("/").slice(-1)[0] ?? name;
const crownJewel = (labels?: Record<string, string>) => !!labels && Object.entries(labels).some(([k, v]) => /^(vigil-)?crown[-_]jewel$/.test(k) && v !== "false");

/** member → principal key matching Vigil entity values (lowercased email), or null for non-principals. */
export function gcpMemberKey(m: string): string | null {
  const [kind, id] = m.split(/:(.*)/s);
  if (!id) return null;
  if (["user", "serviceAccount", "group"].includes(kind!)) return id.replace(/\?uid=\d+$/, "").toLowerCase();
  if (kind === "deleted") return null;
  return `${kind}:${id}`; // domain:, principalSet:, …
}

/**
 * Build a snapshot from Cloud Asset Inventory results for one project. `customRoles` maps custom role names to their
 * permissions (fetched separately); unknown predefined roles are reported, not guessed.
 */
export function gcpSnapshot(projectId: string, resources: GcpResourceResult[], policies: GcpIamPolicyResult[], customRoles: Record<string, string[]> = {}): InventorySnapshot {
  const snap = emptySnapshot("gcp", projectId, "gcp:cloudasset");
  const projectScopes = new Map<string, string>(); // project resource name or projects/<n> → scope key
  const scopeOf = (r: { project?: string }) => r.project ?? `projects/${projectId}`;
  const seen = new Set<string>();
  const addAsset = (a: InventorySnapshot["assets"][number]) => { if (!seen.has(a.key)) { seen.add(a.key); snap.assets.push(a); } };

  for (const r of resources) {
    const kind = kindOf(r.assetType);
    const scope = scopeOf(r);
    if (kind === "account") { projectScopes.set(r.name, scope); addAsset({ key: scope, kind, name: r.displayName ?? projectId, ancestors: [], attributes: { resource: r.name } }); continue; }
    const key = kind === "service_account" ? saEmail(r.name) ?? r.name : r.name;
    addAsset({ key, kind, name: r.displayName ?? shortName(r.name), ancestors: [scope], attributes: { asset_type: r.assetType, ...(crownJewel(r.labels) ? { crown_jewel: true } : {}) } });
  }
  if (!snap.assets.some((a) => a.kind === "account")) addAsset({ key: `projects/${projectId}`, kind: "account", name: projectId, ancestors: [] });

  const unknownRoles = new Set<string>();
  for (const p of policies) {
    const isProject = p.assetType === "cloudresourcemanager.googleapis.com/Project" || /\/\/cloudresourcemanager\.googleapis\.com\/projects\/[^/]+$/.test(p.resource);
    const scope = isProject ? (projectScopes.get(p.resource) ?? scopeOf(p)) : (saEmail(p.resource) ?? p.resource);
    if (!isProject && !seen.has(scope)) addAsset({ key: scope, kind: saEmail(p.resource) ? "service_account" : kindOf(p.assetType ?? ""), name: shortName(scope), ancestors: [scopeOf(p)] });
    for (const b of p.policy?.bindings ?? []) {
      const { caps, known } = gcpRoleCapabilities(b.role, customRoles[b.role]);
      if (!known) unknownRoles.add(b.role);
      for (const m of b.members ?? []) {
        if (m === "allUsers" || m === "allAuthenticatedUsers") { snap.exposures.push({ asset: scope, kind: "public", detail: `${b.role} granted to ${m}` }); continue; }
        const principal = gcpMemberKey(m);
        if (!principal) continue;
        if (m.startsWith("serviceAccount:")) addAsset({ key: principal, kind: "service_account", name: principal, ancestors: [scopeOf(p)] });
        else if (m.startsWith("user:")) addAsset({ key: principal, kind: "user", name: principal, ancestors: [] });
        else if (m.startsWith("group:")) addAsset({ key: principal, kind: "group", name: principal, ancestors: [] });
        const uncertain = !!b.condition || !known;
        // impersonation roles on a service account resource are a trust edge to that service account
        if (!isProject && saEmail(p.resource) && caps.includes("impersonate")) snap.trusts.push({ from: principal, to: saEmail(p.resource)!, via: b.role, uncertain });
        const rest = caps.filter((c) => !(saEmail(p.resource) && c === "impersonate"));
        if (rest.length) snap.grants.push({ principal, scope, capabilities: rest, via: b.role, uncertain });
      }
    }
  }
  if (unknownRoles.size) snap.warnings.push(`unclassified roles (no capability assumed): ${[...unknownRoles].slice(0, 20).join(", ")}`);
  snap.warnings.push("Group memberships, organization/folder policies and IAM deny policies are not evaluated; affected paths may be missing or over-stated.");
  return snap;
}

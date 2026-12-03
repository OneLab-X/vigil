import { azureRoleCapabilities } from "./classify.js";
import { emptySnapshot, type AssetKind, type InventorySnapshot } from "./types.js";

/** Resource Graph rows: `resources | project id, name, type, tags` and `authorizationresources` role assignments / definitions. */
export interface AzureResourceRow { id: string; name: string; type: string; tags?: Record<string, string> | null; properties?: { principalId?: string } | null }
export interface AzureRoleAssignmentRow { id: string; properties: { principalId: string; principalType?: string; roleDefinitionId: string; scope: string; condition?: string | null } }
export interface AzureRoleDefinitionRow { id: string; properties: { roleName: string; permissions?: Array<{ actions?: string[]; dataActions?: string[] }> } }

const KIND: Array<[RegExp, AssetKind]> = [
  [/^microsoft\.keyvault\/vaults$/, "secret_store"], [/^microsoft\.storage\/storageaccounts$/, "bucket"],
  [/^microsoft\.(sql\/servers(\/databases)?|documentdb\/databaseaccounts|dbfor\w+\/\w+)$/, "database"],
  [/^microsoft\.compute\/virtualmachines$/, "compute"], [/^microsoft\.web\/sites$/, "function"],
  [/^microsoft\.managedidentity\/userassignedidentities$/, "service_account"], [/^microsoft\.network\/networksecuritygroups$/, "network"],
  [/^microsoft\.insights\/diagnosticsettings$|^microsoft\.operationalinsights\/workspaces$/, "logging"],
];
const kindOf = (t: string): AssetKind => KIND.find(([re]) => re.test(t.toLowerCase()))?.[1] ?? "other";
/** /subscriptions/s/resourceGroups/rg/providers/… → ["/subscriptions/s", "/subscriptions/s/resourcegroups/rg"] */
function ancestorsOf(id: string): string[] {
  const parts = id.toLowerCase().split("/");
  const out: string[] = [];
  if (parts[1] === "subscriptions" && parts[2]) out.push(`/subscriptions/${parts[2]}`);
  if (parts[3] === "resourcegroups" && parts[4]) out.push(`/subscriptions/${parts[2]}/resourcegroups/${parts[4]}`);
  return out;
}

/**
 * Principals are Entra object ids (Resource Graph does not return names), so they only match campaign identities that
 * are object ids; this is reported as a warning.
 */
export function azureSnapshot(subscriptionId: string, resources: AzureResourceRow[], assignments: AzureRoleAssignmentRow[], definitions: AzureRoleDefinitionRow[]): InventorySnapshot {
  const snap = emptySnapshot("azure", subscriptionId, "azure:resourcegraph");
  const sub = `/subscriptions/${subscriptionId.toLowerCase()}`;
  snap.assets.push({ key: sub, kind: "account", name: subscriptionId, ancestors: [] });
  for (const r of resources) {
    const key = r.id.toLowerCase();
    snap.assets.push({ key, kind: kindOf(r.type), name: r.name, ancestors: ancestorsOf(key).filter((a) => a !== key), attributes: { type: r.type, ...(r.tags && Object.keys(r.tags).some((k) => /^(vigil-)?crown[-_]jewel$/i.test(k)) ? { crown_jewel: true } : {}) } });
  }
  // a managed identity is granted roles by its object (principal) id; acting as it means acting as that principal
  const miPrincipal = new Map(resources.filter((r) => kindOf(r.type) === "service_account" && r.properties?.principalId).map((r) => [r.id.toLowerCase(), r.properties!.principalId!.toLowerCase()]));
  const defs = new Map(definitions.map((d) => [d.id.toLowerCase().split("/").pop()!, d]));
  const unknown = new Set<string>();
  for (const a of assignments) {
    const d = defs.get(a.properties.roleDefinitionId.toLowerCase().split("/").pop()!);
    const name = d?.properties.roleName ?? a.properties.roleDefinitionId;
    const { caps, known } = azureRoleCapabilities(name, d?.properties.permissions?.flatMap((p) => [...(p.actions ?? []), ...(p.dataActions ?? [])]));
    if (!known) unknown.add(name);
    if (!caps.length) continue;
    const principal = a.properties.principalId.toLowerCase();
    if (!snap.assets.some((x) => x.key === principal)) snap.assets.push({ key: principal, kind: a.properties.principalType === "ServicePrincipal" ? "service_account" : a.properties.principalType === "Group" ? "group" : "user", name: principal, ancestors: [] });
    const scope = a.properties.scope.toLowerCase();
    const uncertain = !!a.properties.condition || !known;
    const target = snap.assets.find((x) => x.key === scope);
    if (caps.includes("impersonate") && target?.kind === "service_account") snap.trusts.push({ from: principal, to: miPrincipal.get(scope) ?? scope, via: name, uncertain });
    const rest = caps.filter((c) => !(c === "impersonate" && target?.kind === "service_account"));
    if (rest.length) snap.grants.push({ principal, scope, capabilities: rest, via: name, uncertain });
  }
  if (unknown.size) snap.warnings.push(`unclassified role definitions (no capability assumed): ${[...unknown].slice(0, 20).join(", ")}`);
  snap.warnings.push("Principals are Entra object ids; campaign identities seen as user principal names are not matched. Key Vault access policies, deny assignments and PIM eligibility are not evaluated.");
  return snap;
}

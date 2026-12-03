import type { Stage } from "../campaign/stages.js";
import type { Capability, InvAsset, InventorySnapshot } from "./types.js";

/**
 * Attack-path engine. From identities a campaign already controls, find what they can reach *according to the
 * collected configuration*: bounded BFS over impersonation/assume-role edges and capability grants to crown-jewel
 * assets. Results are "reachable per configuration as of <snapshot time>", never predictions. Any uncertain hop makes
 * the whole path uncertain.
 */
export type HopEdge = "member_of" | "impersonate" | "create_credentials" | "grant";
export interface Hop { edge: HopEdge; from: string; to: string; capability?: Capability; via: string; uncertain: boolean }
export interface AttackPath {
  start: string;
  target: { key: string; name: string; kind: InvAsset["kind"] };
  goal: Capability;
  hops: Hop[];
  uncertain: boolean;
  score: number;
}

/** Which capability on which kind of asset is a goal ("crown jewel"). */
const GOALS: Partial<Record<InvAsset["kind"], Capability[]>> = {
  secret: ["secret_read"], secret_store: ["secret_read"], bucket: ["read_data", "write_data"], database: ["read_data", "write_data"],
  kms_key: ["key_admin"], logging: ["logging_admin"], account: ["iam_admin", "secret_read", "read_data", "logging_admin"],
};
const GOAL_WEIGHT: Record<Capability, number> = { iam_admin: 10, secret_read: 8, read_data: 7, key_admin: 6, write_data: 5, logging_admin: 5, credential_create: 4, impersonate: 3, compute_exec: 3, network_admin: 2 };
export function goalsFor(a: InvAsset): Capability[] {
  const g = [...(GOALS[a.kind] ?? [])];
  // a crown-jewel tag makes an otherwise ordinary asset a data target; it does not turn a bucket into a secret
  if (a.attributes?.crown_jewel && !g.length) g.push("read_data", "write_data");
  return g;
}

const PRINCIPAL_KINDS = new Set(["user", "service_account", "role", "group"]);
const applies = (scope: string, a: InvAsset) => a.key === scope || a.ancestors.includes(scope);

/** Vigil entity value (email, ARN, assumed-role session ARN, object id) → candidate principal keys in snapshots. */
export function principalKeysForEntity(v: string): string[] {
  const out = new Set([v, v.toLowerCase()]);
  const m = /^arn:(aws[\w-]*):sts::(\d{12}):assumed-role\/([^/]+)\//.exec(v);
  if (m) out.add(`arn:${m[1]}:iam::${m[2]}:role/${m[3]}`);
  return [...out];
}

export interface PathOptions { maxDepth?: number; maxPaths?: number }

export function findAttackPaths(snap: InventorySnapshot, starts: string[], opts: PathOptions = {}): AttackPath[] {
  const maxDepth = opts.maxDepth ?? 4, maxPaths = opts.maxPaths ?? 50;
  const assets = new Map(snap.assets.map((a) => [a.key, a]));
  const grantsBy = new Map<string, InventorySnapshot["grants"]>();
  for (const g of snap.grants) grantsBy.set(g.principal, [...(grantsBy.get(g.principal) ?? []), g]);
  const groupsOf = new Map<string, string[]>();
  for (const m of snap.memberships) groupsOf.set(m.member, [...(groupsOf.get(m.member) ?? []), m.group]);
  const trustsFrom = new Map<string, InventorySnapshot["trusts"]>();
  for (const t of snap.trusts) trustsFrom.set(t.from, [...(trustsFrom.get(t.from) ?? []), t]);
  const accountKeys = snap.assets.filter((a) => a.kind === "account").map((a) => a.key);

  const best = new Map<string, AttackPath>();
  const record = (p: AttackPath) => {
    const k = `${p.start}|${p.target.key}|${p.goal}`;
    const cur = best.get(k);
    if (!cur || (cur.uncertain && !p.uncertain) || (cur.uncertain === p.uncertain && p.hops.length < cur.hops.length)) best.set(k, p);
  };
  const score = (goal: Capability, hops: Hop[], uncertain: boolean) => GOAL_WEIGHT[goal] * 10 - hops.length * 5 - (uncertain ? 30 : 0);

  for (const start of [...new Set(starts)].filter((s) => assets.has(s) || grantsBy.has(s) || trustsFrom.has(s) || groupsOf.has(s)).sort()) {
    const depthSeen = new Map<string, number>([[start, 0]]);
    const queue: Array<{ node: string; hops: Hop[] }> = [{ node: start, hops: [] }];
    while (queue.length) {
      const { node, hops } = queue.shift()!;
      if (hops.length >= maxDepth) continue;
      const enqueue = (to: string, hop: Hop) => {
        const nh = [...hops, hop];
        if ((depthSeen.get(to) ?? Infinity) <= nh.length || nh.some((h, i) => i < nh.length - 1 && h.from === to)) return;
        depthSeen.set(to, nh.length);
        queue.push({ node: to, hops: nh });
      };
      // direct grants, then grants inherited through group membership
      const sources: Array<{ grants: InventorySnapshot["grants"]; prefix: Hop[] }> = [{ grants: grantsBy.get(node) ?? [], prefix: [] }];
      for (const g of groupsOf.get(node) ?? []) sources.push({ grants: grantsBy.get(g) ?? [], prefix: [{ edge: "member_of", from: node, to: g, via: "group membership", uncertain: false }] });
      let impersonateOnAccount = false;
      for (const { grants, prefix } of sources) for (const g of grants) {
        if (accountKeys.includes(g.scope) && g.capabilities.includes("impersonate")) impersonateOnAccount = true;
        for (const a of snap.assets) {
          if (!applies(g.scope, a)) continue;
          for (const c of g.capabilities) {
            const hop: Hop = { edge: "grant", from: prefix.length ? prefix[0]!.to : node, to: a.key, capability: c, via: g.via, uncertain: g.uncertain };
            const all = [...hops, ...prefix, hop];
            if (goalsFor(a).includes(c) && !(a.key === start)) {
              const unc = all.some((h) => h.uncertain);
              record({ start, target: { key: a.key, name: a.name, kind: a.kind }, goal: c, hops: all, uncertain: unc, score: score(c, all, unc) });
            }
            if (PRINCIPAL_KINDS.has(a.kind) && a.key !== node && (c === "impersonate" || c === "credential_create")) {
              enqueue(a.key, { edge: c === "impersonate" ? "impersonate" : "create_credentials", from: hop.from, to: a.key, via: g.via, uncertain: g.uncertain });
            }
          }
        }
      }
      for (const t of [...(trustsFrom.get(node) ?? []), ...(impersonateOnAccount ? accountKeys.flatMap((k) => trustsFrom.get(k) ?? []) : [])]) {
        if (t.to !== node) enqueue(t.to, { edge: "impersonate", from: node, to: t.to, via: t.via, uncertain: t.uncertain || t.from !== node });
      }
    }
  }
  return [...best.values()].sort((a, b) => b.score - a.score || a.target.key.localeCompare(b.target.key)).slice(0, maxPaths);
}

// ---------- campaign overlay: next plausible stage ----------
export interface Achieved { principals: ReadonlySet<string>; assets: ReadonlySet<string>; capabilities: ReadonlySet<Capability> }

export function hopStage(h: Hop): Stage {
  if (h.edge === "impersonate" || h.edge === "member_of") return "privilege_escalation";
  if (h.edge === "create_credentials") return "persistence";
  switch (h.capability) {
    case "secret_read": case "key_admin": return "credential_access";
    case "read_data": return "collection";
    case "write_data": return "impact";
    case "iam_admin": return "privilege_escalation";
    case "credential_create": return "persistence";
    case "logging_admin": case "network_admin": return "defense_evasion";
    case "compute_exec": return "execution";
    default: return "discovery";
  }
}

export interface PathWithProgress extends AttackPath {
  achievedHops: number;
  /** first hop not yet observed in the campaign, its stage, and the control that cuts it */
  next: { hopIndex: number; stage: Stage; control: Control } | null;
}

export function overlayCampaign(paths: AttackPath[], achieved: Achieved, provider: string): PathWithProgress[] {
  return paths.map((p) => {
    let i = 0;
    for (; i < p.hops.length; i++) {
      const h = p.hops[i]!;
      const done = achieved.principals.has(h.to) || (h.edge === "grant" && (achieved.assets.has(h.to) || (achieved.principals.has(h.from) && !!h.capability && achieved.capabilities.has(h.capability))));
      if (!done) break;
    }
    const hop = p.hops[i];
    return { ...p, achievedHops: i, next: hop ? { hopIndex: i, stage: hopStage(hop), control: controlFor(hop, provider) } : null };
  });
}

// ---------- preventive controls ----------
export interface Control { title: string; action: string; resource: string; cuts: string }

const nm = (k: string) => k.split("/").pop() ?? k;
export function controlFor(h: Hop, provider: string): Control {
  const cuts = `${nm(h.from)} → ${nm(h.to)}`;
  if (h.edge === "member_of") return { title: "Remove group membership", action: `Remove ${nm(h.from)} from ${nm(h.to)} or narrow the group's permissions`, resource: h.to, cuts };
  if (h.edge === "impersonate") {
    const action = provider === "gcp" ? `Remove ${h.via} for ${h.from} on service account ${h.to}`
      : provider === "aws" ? `Restrict the trust policy of ${h.to} (and sts:AssumeRole in ${h.from}'s policies) so ${nm(h.from)} cannot assume it; require ExternalId/MFA conditions`
      : `Remove ${h.via} for ${h.from} on identity ${h.to}`;
    return { title: "Block impersonation", action, resource: h.to, cuts };
  }
  if (h.edge === "create_credentials") return { title: "Block credential creation", action: provider === "gcp" ? `Remove ${h.via} on ${h.to}; enforce the constraints/iam.disableServiceAccountKeyCreation organization policy` : `Remove iam:CreateAccessKey / login-profile permissions granted by ${h.via}`, resource: h.to, cuts };
  const what: Partial<Record<Capability, string>> = {
    secret_read: "secret access", read_data: "data read access", write_data: "data write access", iam_admin: "IAM administration", key_admin: "key usage",
    logging_admin: "logging configuration rights", network_admin: "network/firewall administration", compute_exec: "code execution rights",
  };
  const action = provider === "gcp" ? `Remove ${h.via} for ${h.from} on ${h.to}, or grant it on the specific resource that needs it`
    : provider === "aws" ? `Scope ${h.via} for ${nm(h.from)}: remove the ${h.capability} actions or restrict Resource to what is needed (${nm(h.to)})`
    : `Remove the ${h.via} assignment for ${h.from} at ${h.to}, or assign at a narrower scope`;
  return { title: `Remove ${what[h.capability!] ?? h.capability}`, action, resource: h.to, cuts };
}

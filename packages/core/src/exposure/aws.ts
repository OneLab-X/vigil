import { awsActionsCapabilities } from "./classify.js";
import { emptySnapshot, type AssetKind, type InventorySnapshot } from "./types.js";

/** Subset of IAM GetAccountAuthorizationDetails we rely on (documents URL-decoded JSON or objects). */
interface PolicyRef { PolicyName?: string; PolicyArn?: string; PolicyDocument?: unknown }
export interface AwsAuthDetails {
  UserDetailList?: Array<{ Arn: string; UserName: string; GroupList?: string[]; UserPolicyList?: PolicyRef[]; AttachedManagedPolicies?: PolicyRef[]; Tags?: Array<{ Key: string; Value: string }> }>;
  GroupDetailList?: Array<{ Arn: string; GroupName: string; GroupPolicyList?: PolicyRef[]; AttachedManagedPolicies?: PolicyRef[] }>;
  RoleDetailList?: Array<{ Arn: string; RoleName: string; AssumeRolePolicyDocument?: unknown; RolePolicyList?: PolicyRef[]; AttachedManagedPolicies?: PolicyRef[]; Tags?: Array<{ Key: string; Value: string }> }>;
  Policies?: Array<{ Arn: string; PolicyName: string; DefaultVersionId?: string; PolicyVersionList?: Array<{ VersionId?: string; IsDefaultVersion?: boolean; Document?: unknown }> }>;
}
interface Statement { Effect?: string; Action?: string | string[]; NotAction?: unknown; Resource?: string | string[]; NotResource?: unknown; Condition?: unknown; Principal?: unknown }

const doc = (d: unknown): { Statement?: Statement | Statement[] } => {
  if (typeof d === "string") { try { return JSON.parse(decodeURIComponent(d)); } catch { try { return JSON.parse(d); } catch { return {}; } } }
  return (d as any) ?? {};
};
const arr = <T>(x: T | T[] | undefined): T[] => (x === undefined ? [] : Array.isArray(x) ? x : [x]);

function arnKind(arn: string): AssetKind {
  if (/^arn:aws[\w-]*:s3:::[^/]+$/.test(arn)) return "bucket";
  if (/:secretsmanager:/.test(arn) || /:ssm:.*:parameter\//.test(arn)) return "secret";
  if (/:rds:|:dynamodb:|rds-db:/.test(arn)) return "database";
  if (/:kms:/.test(arn)) return "kms_key";
  if (/:iam::\d+:role\//.test(arn)) return "role";
  if (/:iam::\d+:user\//.test(arn)) return "user";
  if (/:lambda:/.test(arn)) return "function";
  if (/:ec2:/.test(arn)) return "compute";
  if (/:cloudtrail:|:logs:/.test(arn)) return "logging";
  return "other";
}
const tagged = (tags?: Array<{ Key: string; Value: string }>) => !!tags?.some((t) => /^(vigil-)?crown[-_]jewel$/i.test(t.Key) && t.Value !== "false");

/**
 * Build a snapshot from GetAccountAuthorizationDetails. Allow statements become grants on the resources they name
 * (`*` → the whole account). NotAction/NotResource, Conditions and any Deny in the same principal's policies mark that
 * principal's grants uncertain; SCPs and permission boundaries are not visible and are reported as a warning.
 */
export function awsSnapshot(accountId: string, d: AwsAuthDetails): InventorySnapshot {
  const snap = emptySnapshot("aws", accountId, "aws:iam");
  const acct = `aws:${accountId}`;
  const seen = new Set<string>();
  const add = (key: string, kind: AssetKind, name: string, attrs?: Record<string, unknown>) => { if (!seen.has(key)) { seen.add(key); snap.assets.push({ key, kind, name, ancestors: kind === "account" ? [] : [acct], ...(attrs ? { attributes: attrs } : {}) }); } };
  add(acct, "account", accountId);
  const managed = new Map<string, unknown>();
  for (const p of d.Policies ?? []) {
    const v = p.PolicyVersionList?.find((x) => x.IsDefaultVersion || x.VersionId === p.DefaultVersionId);
    if (v) managed.set(p.Arn, v.Document);
  }
  const groupsByName = new Map((d.GroupDetailList ?? []).map((g) => [g.GroupName, g.Arn]));

  const ingest = (principal: string, inline: PolicyRef[] = [], attached: PolicyRef[] = []) => {
    const stmts: Array<{ s: Statement; via: string }> = [];
    for (const p of inline) for (const s of arr(doc(p.PolicyDocument).Statement)) stmts.push({ s, via: `inline:${p.PolicyName ?? "?"}` });
    for (const p of attached) {
      const dd = p.PolicyArn ? managed.get(p.PolicyArn) : undefined;
      if (dd === undefined) { snap.warnings.push(`managed policy ${p.PolicyArn} not in the snapshot; its permissions are not evaluated`); continue; }
      for (const s of arr(doc(dd).Statement)) stmts.push({ s, via: p.PolicyName ?? p.PolicyArn! });
    }
    const hasDeny = stmts.some(({ s }) => s.Effect === "Deny");
    for (const { s, via } of stmts) {
      if (s.Effect !== "Allow") continue;
      const fuzzy = s.NotAction !== undefined || s.NotResource !== undefined || s.Condition !== undefined || hasDeny;
      const caps = s.NotAction !== undefined ? [] : awsActionsCapabilities(arr(s.Action));
      if (!caps.length) continue;
      for (const r of arr(s.Resource).length ? arr(s.Resource) : ["*"]) {
        // role ARN under sts:AssumeRole → trust edge; everything else → grant on resource (or account)
        let res = r.replace(/\/\*$/, "");
        let wild = res.includes("*");
        if (wild) res = acct;
        if (caps.includes("impersonate") && /:iam::\d+:role\//.test(res)) {
          add(res, "role", res.split("/").pop()!);
          snap.trusts.push({ from: principal, to: res, via, uncertain: fuzzy });
        }
        const rest = caps.filter((c) => !(c === "impersonate" && res !== acct));
        if (!rest.length) continue;
        if (res !== acct) add(res, arnKind(res), res.split(/[:/]/).pop() ?? res);
        snap.grants.push({ principal, scope: res, capabilities: rest, via, uncertain: fuzzy || (wild && r !== "*") });
      }
    }
  };

  for (const u of d.UserDetailList ?? []) {
    add(u.Arn, "user", u.UserName, tagged(u.Tags) ? { crown_jewel: true } : undefined);
    ingest(u.Arn, u.UserPolicyList, u.AttachedManagedPolicies);
    for (const g of u.GroupList ?? []) { const ga = groupsByName.get(g); if (ga) snap.memberships.push({ member: u.Arn, group: ga }); }
  }
  for (const g of d.GroupDetailList ?? []) { add(g.Arn, "group", g.GroupName); ingest(g.Arn, g.GroupPolicyList, g.AttachedManagedPolicies); }
  for (const r of d.RoleDetailList ?? []) {
    add(r.Arn, "role", r.RoleName, tagged(r.Tags) ? { crown_jewel: true } : undefined);
    ingest(r.Arn, r.RolePolicyList, r.AttachedManagedPolicies);
    // trust policy: who may assume this role. Account-root principals delegate to IAM policies → uncertain.
    for (const s of arr(doc(r.AssumeRolePolicyDocument).Statement)) {
      if (s.Effect !== "Allow") continue;
      const p = (s.Principal ?? {}) as { AWS?: string | string[]; Service?: unknown; Federated?: unknown };
      for (const a of arr(p.AWS)) {
        const root = /:root$/.test(a) || /^\d{12}$/.test(a);
        snap.trusts.push({ from: root ? `aws:${/(\d{12})/.exec(a)?.[1] ?? accountId}` : a, to: r.Arn, via: "trust policy", uncertain: root || s.Condition !== undefined });
      }
    }
  }
  snap.warnings.push("Service control policies, permission boundaries, session policies and resource-based policies are not evaluated; affected paths may be over-stated.");
  return snap;
}

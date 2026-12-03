import { createHash } from "node:crypto";
import { stageIndex, type Stage } from "../campaign/stages.js";
import { awsName, cidr, gcpMember, gcpShort, ipValue, isArn, isEmail, isGuid, nameValue, principalValue, q, render } from "./commands.js";
import type { PlanContext, PlannedStep, Playbook, StepTemplate, VerifySpec } from "./types.js";

const DUE_MINUTES: Record<PlanContext["severity"], number> = { critical: 4 * 60, high: 24 * 60, medium: 3 * 24 * 60, low: 7 * 24 * 60, info: 14 * 24 * 60 };
const h = (s: string) => createHash("sha256").update(s).digest("hex").slice(0, 16);

function matches(pb: Playbook, ctx: PlanContext): boolean {
  const t = pb.triggers;
  if (t.rules?.some((r) => ctx.ruleIds.includes(r))) return true;
  if (t.techniques?.some((p) => ctx.techniques.some((x) => x === p || x.startsWith(`${p}.`)))) return true;
  if (t.stages?.some((s) => ctx.stage === s)) return true;
  if (t.signals?.includes("path_cut") && ctx.pathCuts.length) return true;
  if (t.signals?.includes("public_exposure") && ctx.publicExposures.length) return true;
  if (t.signals?.includes("credential_seen") && ctx.accessKeys.length && stageIndex(ctx.stage) >= stageIndex("credential_access")) return true;
  return false;
}

// ---------- commands per playbook step ----------
type Cmd = { provider: string; label: string; command: string };
function principalCommands(step: string, principals: string[]): Cmd[] {
  const out: Cmd[] = [];
  for (const p of principals) {
    if (/\.gserviceaccount\.com$/.test(p)) {
      if (step === "disable-keys") {
        const c1 = render(() => `gcloud iam service-accounts keys list --iam-account=${q(principalValue(p))} --managed-by=user`);
        const c2 = render(() => `gcloud iam service-accounts keys disable <KEY_ID> --iam-account=${q(principalValue(p))}`);
        if (c1 && c2) out.push({ provider: "gcp", label: `List, then disable user-managed keys of ${p}`, command: `${c1}\n${c2}` });
      }
    } else if (isArn(p) && /:user\//.test(p)) {
      if (step === "disable-keys") {
        const c = render(() => `aws iam list-access-keys --user-name ${q(awsName(p))}\naws iam update-access-key --user-name ${q(awsName(p))} --access-key-id <ACCESS_KEY_ID> --status Inactive`);
        if (c) out.push({ provider: "aws", label: `List, then deactivate access keys of ${awsName(p)}`, command: c });
      }
    } else if (isArn(p) && /:(role|assumed-role)\//.test(p)) {
      if (step === "disable-keys") {
        const role = p.includes(":assumed-role/") ? p.split("/")[1]! : p.split("/").pop()!;
        const c = render(() => `aws iam put-role-policy --role-name ${q(nameValue(role))} --policy-name VigilRevokeOlderSessions --policy-document ${q(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Deny", Action: "*", Resource: "*", Condition: { DateLessThan: { "aws:TokenIssueTime": "<NOW_ISO8601>" } } }] }))}`);
        if (c) out.push({ provider: "aws", label: `Revoke sessions issued for role ${role} before now`, command: c });
      }
    } else if (isEmail(p) || isGuid(p)) {
      if (step === "disable-keys") {
        const c = render(() => `az rest --method POST --url ${q(`https://graph.microsoft.com/v1.0/users/${principalValue(p)}/revokeSignInSessions`)}`);
        if (c) out.push({ provider: "azure", label: `Revoke Entra sign-in sessions for ${p} (Google Workspace users: sign out and reset in the Admin console)`, command: c });
      }
    }
  }
  return out;
}

function ipCommands(ips: string[], providers: string[]): Cmd[] {
  const list = ips.map((i) => render(() => cidr(ipValue(i)))).filter((x): x is string => !!x);
  if (!list.length) return [];
  const out: Cmd[] = [];
  if (providers.includes("gcp")) out.push({ provider: "gcp", label: "Cloud Armor deny rule", command: `gcloud compute security-policies rules create <PRIORITY> --security-policy=<POLICY_NAME> --src-ip-ranges=${q(list.join(","))} --action=deny-403 --description=${q("Vigil response: block enumeration sources")}` });
  if (providers.includes("aws")) out.push({ provider: "aws", label: "Add to a WAF IP set (keep the existing addresses in --addresses)", command: `aws wafv2 update-ip-set --scope REGIONAL --name <IP_SET_NAME> --id <IP_SET_ID> --lock-token <LOCK_TOKEN> --addresses <EXISTING_ADDRESSES> ${list.map((x) => q(x)).join(" ")}` });
  if (providers.includes("azure")) out.push({ provider: "azure", label: "Network security group deny rule", command: `az network nsg rule create --resource-group <RESOURCE_GROUP> --nsg-name <NSG_NAME> --name VigilBlockSources --priority <PRIORITY> --direction Inbound --access Deny --source-address-prefixes ${list.map((x) => q(x)).join(" ")}` });
  return out;
}

function pathCutCommands(cut: PlanContext["pathCuts"][number]): Cmd[] {
  const { hop, provider } = cut;
  let c: string | null = null;
  if (provider === "gcp") {
    if (hop.edge === "impersonate") c = render(() => `gcloud iam service-accounts remove-iam-policy-binding ${q(principalValue(hop.to))} --member=${q(gcpMember(hop.from))} --role=${q(nameValue(hop.via))}`);
    else if (hop.edge === "grant" && /^projects\//.test(hop.to)) c = render(() => `gcloud projects remove-iam-policy-binding <PROJECT_ID> --member=${q(gcpMember(hop.from))} --role=${q(nameValue(hop.via))}`);
    else if (hop.edge === "grant" && hop.to.startsWith("//secretmanager.googleapis.com/")) c = render(() => `gcloud secrets remove-iam-policy-binding ${q(gcpShort(hop.to))} --member=${q(gcpMember(hop.from))} --role=${q(nameValue(hop.via))}`);
    else if (hop.edge === "grant" && hop.to.startsWith("//storage.googleapis.com/")) c = render(() => `gcloud storage buckets remove-iam-policy-binding ${q(`gs://${gcpShort(hop.to)}`)} --member=${q(gcpMember(hop.from))} --role=${q(nameValue(hop.via))}`);
  } else if (provider === "aws") {
    if (hop.edge === "impersonate" && isArn(hop.to)) c = render(() => `aws iam get-role --role-name ${q(awsName(hop.to))} --query Role.AssumeRolePolicyDocument > trust.json\n# edit trust.json: remove ${principalValue(hop.from)} from Principal.AWS, then:\naws iam update-assume-role-policy --role-name ${q(awsName(hop.to))} --policy-document file://trust.json`);
    else if (hop.edge === "grant" && isArn(hop.from) && hop.via.startsWith("inline:")) {
      const kind = /:user\//.test(hop.from) ? "user" : /:role\//.test(hop.from) ? "role" : "group";
      c = render(() => `aws iam delete-${kind}-policy --${kind}-name ${q(awsName(hop.from))} --policy-name ${q(nameValue(hop.via.slice(7)))}`);
    }
  } else if (provider === "azure") {
    if (isGuid(hop.from)) c = render(() => `az role assignment delete --assignee ${q(principalValue(hop.from))} --role ${q(hop.via)} --scope <SCOPE>`);
  }
  return c ? [{ provider, label: cut.action, command: c }] : [];
}

function publicCommands(e: PlanContext["publicExposures"][number]): Cmd[] {
  const role = /granted to/.test(e.detail) ? e.detail.split(" granted to")[0]! : "<ROLE>";
  if (e.provider === "gcp" && e.asset.startsWith("//storage.googleapis.com/")) {
    const c = render(() => `gcloud storage buckets remove-iam-policy-binding ${q(`gs://${gcpShort(e.asset)}`)} --member=allUsers --role=${q(nameValue(role))}`);
    return c ? [{ provider: "gcp", label: `Remove public access from ${e.name}`, command: c }] : [];
  }
  return [];
}

function secretCommands(s: PlanContext["secretsRead"][number]): Cmd[] {
  if (s.provider === "gcp") {
    const c = render(() => `gcloud secrets versions add ${q(gcpShort(s.key))} --data-file=<NEW_VALUE_FILE>\ngcloud secrets versions disable <OLD_VERSION> --secret=${q(gcpShort(s.key))}`);
    return c ? [{ provider: "gcp", label: `Rotate ${s.name}`, command: c }] : [];
  }
  if (s.provider === "aws" && isArn(s.key)) {
    const c = render(() => `aws secretsmanager rotate-secret --secret-id ${q(principalValue(s.key))}`);
    return c ? [{ provider: "aws", label: `Rotate ${s.name}`, command: c }] : [];
  }
  return [];
}

// ---------- generator ----------
function verifyFor(t: StepTemplate, targets: string[], extra?: { edge?: VerifySpec; asset?: VerifySpec }): VerifySpec {
  if (t.verify === "no_activity" && targets.length) return { kind: "no_activity", entity: t.target === "source_ips" ? "ip" : "principal", values: targets, window_minutes: 60 };
  if (t.verify === "inventory_absent" && extra?.edge) return extra.edge;
  if (t.verify === "public_absent" && extra?.asset) return extra.asset;
  return { kind: "manual", instructions: t.instructions };
}

/**
 * Deterministic plan: matching playbooks (by order), each step expanded over its targets, then AI recommendations.
 * Same context ⇒ same steps in the same order with the same dedup keys.
 */
export function generatePlan(ctx: PlanContext, playbooks: Playbook[]): PlannedStep[] {
  const due = DUE_MINUTES[ctx.severity];
  const out: PlannedStep[] = [];
  const seen = new Set<string>();
  const push = (s: PlannedStep) => { if (!seen.has(s.dedupKey)) { seen.add(s.dedupKey); out.push(s); } };
  const base = (pb: Playbook, t: StepTemplate) => ({ source: "playbook" as const, playbookId: pb.playbookId, stepKey: t.key, why: t.why, risk: t.risk, rollback: t.rollback, ownerRole: t.owner_role, instructions: t.instructions, evidenceEventIds: [], dueMinutes: due });

  for (const pb of [...playbooks].sort((a, b) => a.order - b.order || a.playbookId.localeCompare(b.playbookId))) {
    if (!matches(pb, ctx)) continue;
    for (const t of pb.steps) {
      switch (t.target) {
        case "path_cut":
          for (const cut of ctx.pathCuts) {
            const tgt = [`${cut.hop.from} → ${cut.hop.to}`];
            push({ ...base(pb, t), source: "exposure", dedupKey: `${pb.playbookId}:${t.key}:${h(JSON.stringify(cut.hop))}`, title: `${cut.title}: ${cut.hop.from.split("/").pop()} → ${cut.hop.to.split("/").pop()}`,
              why: `${t.why} Next plausible stage if not cut: ${cut.stage.replace(/_/g, " ")}${cut.certain ? "" : " (path partly uncertain)"}.`, targets: tgt,
              commands: pathCutCommands(cut), verify: verifyFor(t, tgt, { edge: { kind: "inventory_absent", provider: cut.provider, edge: { type: cut.hop.edge === "impersonate" ? "trust" : "grant", from: cut.hop.from, to: cut.hop.to, via: cut.hop.via } } }) });
          }
          break;
        case "public_exposure":
          for (const e of ctx.publicExposures) push({ ...base(pb, t), dedupKey: `${pb.playbookId}:${t.key}:${h(e.asset)}`, title: `${t.title}: ${e.name}`, targets: [e.asset],
            commands: publicCommands(e), verify: verifyFor(t, [e.asset], { asset: { kind: "public_absent", provider: e.provider, asset: e.asset } }) });
          break;
        case "secrets_read":
          if (ctx.secretsRead.length) {
            const tg = ctx.secretsRead.map((s) => s.key).sort();
            push({ ...base(pb, t), dedupKey: `${pb.playbookId}:${t.key}:${h(tg.join("|"))}`, title: t.title, targets: tg, commands: ctx.secretsRead.flatMap(secretCommands), verify: verifyFor(t, tg) });
          }
          break;
        case "none":
          push({ ...base(pb, t), dedupKey: `${pb.playbookId}:${t.key}`, title: t.title, targets: [], commands: [], verify: verifyFor(t, []) });
          break;
        default: {
          const tg = [...new Set(t.target === "principals" ? ctx.principals : t.target === "source_ips" ? ctx.sourceIps : t.target === "resources" ? ctx.resources : ctx.accessKeys.map((k) => `${k.kind} …${k.hint ?? "?"}`))].sort();
          if (!tg.length) break;
          const commands = t.target === "principals" ? principalCommands(t.key, tg) : t.target === "source_ips" ? ipCommands(tg, ctx.providers) : [];
          push({ ...base(pb, t), dedupKey: `${pb.playbookId}:${t.key}:${h(tg.join("|"))}`, title: t.title, targets: tg, commands, verify: verifyFor(t, tg) });
        }
      }
    }
  }
  for (const r of [...ctx.ai].sort((a, b) => a.id.localeCompare(b.id))) {
    push({ dedupKey: `ai:${r.id}`, source: "ai", playbookId: null, stepKey: "ai-recommendation", title: r.action, why: r.rationale ?? "Recommended by the AI investigation.", targets: [], risk: "Review before accepting: proposed by the AI investigation.", rollback: "Depends on the action.", ownerRole: "analyst",
      instructions: "AI-proposed. Accept only if the cited evidence supports it.", commands: [], verify: { kind: "manual", instructions: "Record what was done." }, evidenceEventIds: r.evidenceEventIds, dueMinutes: due });
  }
  return out;
}

export { stageIndex };
export type { Stage };

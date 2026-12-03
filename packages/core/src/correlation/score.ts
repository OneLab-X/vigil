import { NON_ROUTABLE } from "../enrich/network.js";
import type { CorrelationConfig } from "./config.js";
import { entityKey, type CampaignAgg, type Decision, type EntityObs, type FindingNode, type LinkReason, type LinkScore, type TimingSig } from "./types.js";

const round = (n: number) => Math.round(n * 1000) / 1000;

/** Entity types that identify an actor (used for "campaign has several actors"). */
export const ACTOR_TYPES = new Set(["ip", "principal", "access_key"]);

interface Ctx { cfg: CorrelationConfig; blocked: ReadonlySet<string>; sameAccount: boolean }

/** Weight a shared entity contributes, or null when it must not link. */
function entityWeight(e: EntityObs, other: EntityObs, ctx: Ctx): { strength: "strong" | "weak"; weight: number } | null {
  const { cfg } = ctx;
  if (ctx.blocked.has(entityKey(e))) return null;
  const p = e.prevalence ?? other.prevalence;
  if (p !== null && p >= cfg.prevalenceCeiling) return null;
  const weak = (w: number) => ({ strength: "weak" as const, weight: round(p === null ? w * cfg.coldFactor : w * (1 - p)) });
  switch (e.type) {
    case "principal":
    case "access_key":
      return { strength: "strong", weight: 1 };
    case "ip": {
      const cls = e.ipClass ?? other.ipClass ?? null;
      // shared private/CGNAT space only means something inside one account
      if (cls && NON_ROUTABLE.has(cls) && !ctx.sameAccount) return null;
      if (p === null || p < cfg.strongIpPrevalence) return { strength: "strong", weight: 1 };
      return weak(cfg.weights.ip_weak);
    }
    case "resource":
      if (p !== null && p < cfg.rareResourcePrevalence) return { strength: "strong", weight: 1 };
      return weak(cfg.weights.resource_weak);
    case "user_agent_fp": {
      const w = weak(cfg.weights.user_agent_fp);
      // the same browser build is shared by huge populations; declared tools/scripts are more specific
      const cls = e.uaClass ?? other.uaClass;
      return cls === "browser" ? { ...w, weight: round(w.weight * 0.5) } : w;
    }
    case "netblock": return weak(cfg.weights.netblock);
    case "asn": return weak(cfg.weights.asn);
    case "path_template": return weak(cfg.weights.path_template);
    case "account": return null; // context only
  }
}

function jaccard(a: Iterable<string>, b: Set<string>): { sim: number; shared: string[] } {
  const A = new Set(a);
  const shared = [...A].filter((x) => b.has(x));
  const union = A.size + b.size - shared.length;
  return { sim: union ? shared.length / union : 0, shared };
}

function timingSimilar(a: TimingSig, b: TimingSig): boolean {
  if (a.cv === null || b.cv === null || a.rate === null || b.rate === null || a.rate <= 0 || b.rate <= 0) return false;
  return Math.abs(a.cv - b.cv) <= 0.15 && Math.max(a.rate, b.rate) / Math.min(a.rate, b.rate) <= 1.5;
}

/**
 * Score a finding against a campaign. Strong link: any one high-specificity shared entity. Weak links only count
 * when they add up to the merge threshold AND come from ≥ 2 different kinds of evidence (so one common user agent
 * or one shared /24 can never merge activity on its own).
 */
export function scoreLink(node: FindingNode, agg: CampaignAgg, cfg: CorrelationConfig, blocked: ReadonlySet<string> = new Set()): LinkScore {
  const sameAccount = node.accounts.some((a) => agg.accounts.has(a)) || (!node.accounts.length && !agg.accounts.size);
  const ctx: Ctx = { cfg, blocked, sameAccount };
  const reasons: LinkReason[] = [];
  const weakKinds = new Set<string>();
  let strong = false;
  let score = 0;
  for (const e of node.entities) {
    const other = agg.entities.get(entityKey(e));
    if (!other) continue;
    const w = entityWeight(e, other, ctx);
    if (!w || w.weight <= 0) continue;
    const label = e.label ?? other.label;
    reasons.push({ kind: "shared_entity", entity: { type: e.type, value: e.value, ...(label ? { label } : {}) }, strength: w.strength, weight: w.weight, prevalence: e.prevalence ?? other.prevalence });
    score += w.weight;
    if (w.strength === "strong") strong = true; else weakKinds.add(e.type);
  }
  if (node.targets.length >= 3 && agg.targets.size >= 3) {
    const { sim, shared } = jaccard(node.targets, agg.targets);
    if (sim >= 0.5) {
      const weight = round(cfg.weights.target_overlap * sim);
      reasons.push({ kind: "target_overlap", similarity: round(sim), shared: shared.slice(0, 20), weight });
      score += weight;
      weakKinds.add("target_overlap");
    }
  }
  if (node.timing) {
    const m = agg.timings.find((t) => timingSimilar(node.timing!, t));
    if (m) { reasons.push({ kind: "timing", a: node.timing, b: m, weight: cfg.weights.timing }); score += cfg.weights.timing; weakKinds.add("timing"); }
  }
  // same rule adds confidence but is never evidence of shared actors on its own (not a weak kind)
  if (agg.ruleIds.has(node.ruleId) && (strong || weakKinds.size)) { reasons.push({ kind: "same_rule", ruleId: node.ruleId, weight: cfg.weights.same_rule }); score += cfg.weights.same_rule; }
  return { score: round(score), strong, weakKinds: weakKinds.size, reasons };
}

export function qualifies(l: LinkScore, threshold: number): boolean {
  return l.strong ? l.score >= threshold : l.score >= threshold && l.weakKinds >= 2;
}

function inWindow(node: FindingNode, agg: CampaignAgg, cfg: CorrelationConfig): boolean {
  const w = cfg.windowHours * 3_600_000;
  return node.firstSeen - agg.lastSeen <= w && agg.firstSeen - node.lastSeen <= w;
}

/**
 * Decide where a finding goes: attach to the best qualifying campaign, merge several campaigns it bridges (only if it
 * links to each of them at the higher bridge threshold — prevents chaining unrelated campaigns through one shared
 * value), or open a new campaign. Deterministic: ties break on campaign id.
 */
export function assignFinding(node: FindingNode, campaigns: CampaignAgg[], cfg: CorrelationConfig, blocked: ReadonlySet<string> = new Set()): Decision {
  const considered: Array<{ campaignId: string; score: number; why: string }> = [];
  const scored: Array<{ agg: CampaignAgg; link: LinkScore }> = [];
  let capped: CampaignAgg | null = null;
  for (const agg of [...campaigns].sort((a, b) => a.id.localeCompare(b.id))) {
    if (!inWindow(node, agg, cfg)) { considered.push({ campaignId: agg.id, score: 0, why: "outside window" }); continue; }
    const link = scoreLink(node, agg, cfg, blocked);
    const ok = qualifies(link, cfg.mergeThreshold);
    if (ok && agg.findingCount >= cfg.maxFindings) { considered.push({ campaignId: agg.id, score: link.score, why: "campaign at size cap" }); if (!capped || link.score > 0) capped = agg; continue; }
    considered.push({ campaignId: agg.id, score: link.score, why: ok ? "qualifies" : link.strong ? "below threshold" : link.weakKinds < 2 ? "weak evidence of one kind only" : "below threshold" });
    if (ok) scored.push({ agg, link });
  }
  if (!scored.length) return capped ? { action: "new", continuationOf: capped.id, considered } : { action: "new", considered };
  scored.sort((a, b) => b.link.score - a.link.score || a.agg.firstSeen - b.agg.firstSeen || a.agg.id.localeCompare(b.agg.id));
  if (scored.length > 1) {
    const bridging = scored.filter((s) => qualifies(s.link, cfg.bridgeThreshold));
    if (bridging.length >= 2) {
      // merge into the oldest campaign
      const target = [...bridging].sort((a, b) => a.agg.firstSeen - b.agg.firstSeen || a.agg.id.localeCompare(b.agg.id))[0]!;
      return {
        action: "bridge", campaignId: target.agg.id, absorb: bridging.filter((b) => b !== target).map((b) => b.agg.id), link: target.link,
        links: Object.fromEntries(bridging.map((b) => [b.agg.id, b.link])), considered,
      };
    }
    for (const s of scored.slice(1)) {
      const c = considered.find((x) => x.campaignId === s.agg.id);
      if (c) c.why = "qualifies, but bridge threshold not met for a merge";
    }
  }
  return { action: "attach", campaignId: scored[0]!.agg.id, link: scored[0]!.link, considered };
}

/** Fold a finding into an aggregate (in-memory; mirrors what the API persists). */
export function absorb(agg: CampaignAgg, node: FindingNode, caps = { targets: 200, timings: 20 }): void {
  agg.firstSeen = Math.min(agg.firstSeen, node.firstSeen);
  agg.lastSeen = Math.max(agg.lastSeen, node.lastSeen);
  agg.findingCount++;
  for (const e of node.entities) {
    const k = entityKey(e);
    if (!agg.entities.has(k)) agg.entities.set(k, e);
  }
  for (const t of node.targets) if (agg.targets.size < caps.targets) agg.targets.add(t);
  if (node.timing && agg.timings.length < caps.timings) agg.timings.push(node.timing);
  agg.ruleIds.add(node.ruleId);
  for (const a of node.accounts) agg.accounts.add(a);
}

export function mergeAgg(into: CampaignAgg, from: CampaignAgg): void {
  into.firstSeen = Math.min(into.firstSeen, from.firstSeen);
  into.lastSeen = Math.max(into.lastSeen, from.lastSeen);
  into.findingCount += from.findingCount;
  for (const [k, e] of from.entities) if (!into.entities.has(k)) into.entities.set(k, e);
  for (const t of from.targets) if (into.targets.size < 200) into.targets.add(t);
  for (const t of from.timings) if (into.timings.length < 20) into.timings.push(t);
  for (const r of from.ruleIds) into.ruleIds.add(r);
  for (const a of from.accounts) into.accounts.add(a);
}

export function newAgg(id: string, node: FindingNode): CampaignAgg {
  const agg: CampaignAgg = { id, firstSeen: node.firstSeen, lastSeen: node.lastSeen, findingCount: 0, entities: new Map(), targets: new Set(), timings: [], ruleIds: new Set(), accounts: new Set() };
  absorb(agg, node);
  return agg;
}

/** Distinct actor identities (ip / principal / access key) in a campaign. */
export const actorCount = (agg: CampaignAgg) => [...agg.entities.values()].filter((e) => ACTOR_TYPES.has(e.type)).length;

/**
 * A campaign involves several actors of the same kind: ≥ 2 source IPs, ≥ 2 identities or ≥ 2 access keys. One identity
 * calling from its one IP is a single actor (counted as two entities, but not a campaign).
 */
export function isMultiActor(agg: Pick<CampaignAgg, "entities">): boolean {
  const n: Record<string, number> = {};
  for (const e of agg.entities.values()) if (ACTOR_TYPES.has(e.type)) n[e.type] = (n[e.type] ?? 0) + 1;
  return Object.values(n).some((c) => c >= 2);
}

/**
 * Cluster findings in time order with the same incremental algorithm the live correlator uses (dry-run replay,
 * evaluation). Returns campaign id per finding (campaign ids are the founding finding's id).
 */
export function clusterFindings(nodes: FindingNode[], cfg: CorrelationConfig, blocked: ReadonlySet<string> = new Set()): { assignment: Map<string, string>; decisions: Map<string, Decision>; campaigns: Map<string, CampaignAgg> } {
  const campaigns = new Map<string, CampaignAgg>();
  const assignment = new Map<string, string>();
  const decisions = new Map<string, Decision>();
  for (const node of [...nodes].sort((a, b) => a.firstSeen - b.firstSeen || a.id.localeCompare(b.id))) {
    const d = assignFinding(node, [...campaigns.values()], cfg, blocked);
    decisions.set(node.id, d);
    if (d.action === "new") { campaigns.set(node.id, newAgg(node.id, node)); assignment.set(node.id, node.id); continue; }
    const target = campaigns.get(d.campaignId)!;
    if (d.action === "bridge") {
      for (const id of d.absorb) {
        mergeAgg(target, campaigns.get(id)!);
        campaigns.delete(id);
        for (const [f, c] of assignment) if (c === id) assignment.set(f, target.id);
      }
    }
    absorb(target, node);
    assignment.set(node.id, target.id);
  }
  return { assignment, decisions, campaigns };
}

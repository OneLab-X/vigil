import { z } from "zod";
import { isKnownTechnique } from "./attack.js";
import { FEATURE_NAMES } from "../behavior/features.js";
import { STAGES } from "../campaign/stages.js";

const sev = z.enum(["info", "low", "medium", "high", "critical"]);
const EvidenceItem = z.object({
  event_id: z.string().uuid(),
  claim: z.string().min(3).max(2000),
  /** Field values the agent asserts about the event; each is checked against the stored event. */
  cited_fields: z.record(z.string(), z.union([z.string(), z.number(), z.null()])).nullable().optional(),
});

export const InvestigationContractV1Schema = z.object({
  case_id: z.string().regex(/^CASE-\d{4,}$/),
  verdict: z.enum(["confirmed", "likely", "benign", "inconclusive", "needs_more_data"]),
  severity: sev,
  confidence: z.number().min(0).max(1),
  summary: z.string().min(10).max(6000),
  timeline: z.array(z.object({ timestamp: z.string(), description: z.string().max(1000), event_id: z.string().uuid().nullable().optional() })).max(200),
  entities: z.object({
    ips: z.array(z.string()).default([]),
    principals: z.array(z.string()).default([]),
    resources: z.array(z.string()).default([]),
  }),
  evidence: z.array(EvidenceItem).max(100),
  contradictory_evidence: z.array(EvidenceItem).max(100),
  impact_assessment: z.object({
    outcome: z.enum(["succeeded", "failed", "blocked", "unknown"]),
    scope: z.string().max(2000),
    data_exposure: z.enum(["none_observed", "possible", "confirmed", "unknown"]),
  }),
  recommended_actions: z.array(z.object({ action: z.string().max(500), rationale: z.string().max(2000), priority: z.enum(["low", "medium", "high", "urgent"]) })).max(20),
  requires_human_approval: z.literal(true),
  abstention_reason: z.string().max(2000).nullable().optional(),
});
export type InvestigationContractV1 = z.infer<typeof InvestigationContractV1Schema>;

const uuid = z.string().uuid();
/**
 * Contract v2 (campaign-aware). Adds an explicit separation of what was OBSERVED (facts, each with events), what is
 * HYPOTHESISED (with confidence, support, and what would confirm or refute it) and what is UNKNOWN; ATT&CK techniques
 * with evidence; the likely objective; whether activity is coordinated (citing correlation links); and a
 * behaviour-only automation assessment that never names a model, vendor or agent framework.
 */
export const InvestigationContractV2Schema = InvestigationContractV1Schema.extend({
  contract_version: z.literal(2),
  observations: z.array(z.object({
    statement: z.string().min(5).max(1000),
    event_ids: z.array(uuid).min(1).max(20),
  })).max(50),
  hypotheses: z.array(z.object({
    statement: z.string().min(5).max(1000),
    confidence: z.number().min(0).max(1),
    supporting_event_ids: z.array(uuid).max(20).default([]),
    supporting_link_ids: z.array(uuid).max(20).default([]),
    would_confirm: z.string().min(3).max(500),
    would_refute: z.string().min(3).max(500),
  })).max(20),
  unknowns: z.array(z.object({
    question: z.string().min(5).max(500),
    why_unknown: z.string().min(3).max(500),
    data_needed: z.string().min(3).max(500),
  })).max(20),
  techniques: z.array(z.object({
    mitre_id: z.string().regex(/^T\d{4}(\.\d{3})?$/),
    name: z.string().min(3).max(200),
    evidence_event_ids: z.array(uuid).min(1).max(20),
  })).max(30),
  objective_assessment: z.object({
    likely_objectives: z.array(z.string().min(3).max(300)).max(5),
    basis_hypotheses: z.array(z.number().int().min(0)).max(20),
    stage: z.enum(STAGES).nullable(),
    confidence: z.number().min(0).max(1),
  }).nullable(),
  campaign_assessment: z.object({
    coordinated: z.enum(["yes", "likely", "no", "unknown"]),
    actor_count: z.number().int().min(0).max(100_000),
    basis_link_ids: z.array(uuid).max(50),
  }),
  automation_assessment: z.object({
    assessment: z.enum(["machine_like", "human_like", "mixed", "unknown"]),
    basis: z.string().min(3).max(1000),
    cited_features: z.partialRecord(z.enum(FEATURE_NAMES), z.number()).default({}),
  }),
});
export type InvestigationContractV2 = z.infer<typeof InvestigationContractV2Schema>;

/** v2 is tried first; v1 (no contract_version) stays accepted for agents on the older prompt. */
export const InvestigationContractSchema = z.union([InvestigationContractV2Schema, InvestigationContractV1Schema]);
export type InvestigationContract = InvestigationContractV1 | InvestigationContractV2;
export const isV2 = (c: InvestigationContract): c is InvestigationContractV2 => (c as InvestigationContractV2).contract_version === 2;

export const TriageOutputSchema = z.object({
  should_investigate: z.boolean(),
  rationale: z.string().min(5).max(4000),
  priority: z.enum(["low", "medium", "high", "urgent"]),
  related_event_ids: z.array(z.string().uuid()).max(100).default([]),
  unexplained_patterns: z.array(z.string().max(500)).max(20).default([]),
});
export type TriageOutput = z.infer<typeof TriageOutputSchema>;

export interface GroundingEvent {
  id: string;
  eventTimestamp: string;
  sourceIp: string | null;
  destinationIp: string | null;
  principal: string | null;
  resourceId: string | null;
  action: string | null;
  status: string | null;
  httpStatus: number | null;
  urlPath: string | null;
  userAgent?: string | null;
}

export interface GroundingIssue { path: string; problem: string }

const IP_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const FIELD_MAP: Record<string, keyof GroundingEvent> = {
  source_ip: "sourceIp", destination_ip: "destinationIp", principal: "principal", resource_id: "resourceId",
  action: "action", status: "status", http_status: "httpStatus", url_path: "urlPath", event_timestamp: "eventTimestamp", timestamp: "eventTimestamp",
};

/**
 * Anti-fabrication check. `seen` = events the agent actually received from the tool broker in
 * this run (by id). Any reference to an event, IP or timestamp the agent could not have seen
 * is an error, and the verdict is rejected.
 */
/** Extra grounding context for v2: correlation link ids that belong to this incident. */
export interface GroundingContext { linkIds?: ReadonlySet<string> }

/** Speculation words that must not appear in OBSERVATIONS (they belong in hypotheses). */
const HEDGE_RE = /\b(likely|probably|possibly|perhaps|may|might|could|appears?|seems?|suggests?|presumably|suspected|indicat(?:e|es|ing) that)\b/i;
/**
 * Naming a specific AI model, vendor or agent framework as the actor is never supported by telemetry. Allowed only
 * when the exact name appears in a retrieved event's user agent (the client declared itself).
 */
const ATTRIBUTION_RE = /\b(gpt[- ]?\d[\w.-]*|chatgpt|openai|claude|anthropic|gemini|bard|llama|mistral|deepseek|qwen|grok|copilot|langchain|langgraph|autogpt|auto-gpt|babyagi|crewai|autogen|smolagents|llamaindex|agentgpt|semantic kernel)\b/gi;

export function validateGrounding(c: InvestigationContract, seen: Map<string, GroundingEvent>, ctx: GroundingContext = {}): GroundingIssue[] {
  const issues: GroundingIssue[] = [];
  const knownIps = new Set<string>();
  for (const e of seen.values()) { if (e.sourceIp) knownIps.add(e.sourceIp); if (e.destinationIp) knownIps.add(e.destinationIp); }

  const checkItem = (item: z.infer<typeof EvidenceItem>, path: string) => {
    const ev = seen.get(item.event_id);
    if (!ev) { issues.push({ path, problem: `event ${item.event_id} was not returned by any tool call in this run` }); return; }
    for (const [k, v] of Object.entries(item.cited_fields ?? {})) {
      const col = FIELD_MAP[k];
      if (!col) { issues.push({ path: `${path}.cited_fields.${k}`, problem: "unknown field" }); continue; }
      const actual = ev[col];
      const same = col === "eventTimestamp"
        ? typeof v === "string" && Date.parse(v) === Date.parse(String(actual))
        : String(actual ?? "") === String(v ?? "");
      if (!same) issues.push({ path: `${path}.cited_fields.${k}`, problem: `cited ${JSON.stringify(v)} but event has ${JSON.stringify(actual)}` });
    }
    for (const ip of item.claim.match(IP_RE) ?? []) if (!knownIps.has(ip)) issues.push({ path: `${path}.claim`, problem: `IP ${ip} not present in any retrieved event` });
  };

  c.evidence.forEach((e, i) => checkItem(e, `evidence[${i}]`));
  c.contradictory_evidence.forEach((e, i) => checkItem(e, `contradictory_evidence[${i}]`));
  c.timeline.forEach((t, i) => {
    if (!t.event_id) return;
    const ev = seen.get(t.event_id);
    if (!ev) issues.push({ path: `timeline[${i}]`, problem: `event ${t.event_id} not retrieved in this run` });
    else if (Math.abs(Date.parse(t.timestamp) - Date.parse(ev.eventTimestamp)) > 1000) issues.push({ path: `timeline[${i}].timestamp`, problem: `timestamp ${t.timestamp} does not match event (${ev.eventTimestamp})` });
  });
  c.entities.ips.forEach((ip, i) => { if (!knownIps.has(ip)) issues.push({ path: `entities.ips[${i}]`, problem: `IP ${ip} not present in any retrieved event` }); });
  for (const ip of c.summary.match(IP_RE) ?? []) if (!knownIps.has(ip)) issues.push({ path: "summary", problem: `IP ${ip} not present in any retrieved event` });

  if (isV2(c)) issues.push(...validateV2(c, seen, knownIps, ctx));

  // Strong verdicts require evidence. Abstention verdicts don't.
  if ((c.verdict === "confirmed" || c.verdict === "likely") && c.evidence.length === 0) issues.push({ path: "evidence", problem: `verdict ${c.verdict} requires at least one evidence item` });
  if (c.verdict === "confirmed" && c.confidence < 0.5) issues.push({ path: "confidence", problem: "confirmed verdict with confidence < 0.5 is inconsistent" });
  return issues;
}

function validateV2(c: InvestigationContractV2, seen: Map<string, GroundingEvent>, knownIps: Set<string>, ctx: GroundingContext): GroundingIssue[] {
  const issues: GroundingIssue[] = [];
  const ids = (list: string[], path: string) => list.forEach((id, i) => { if (!seen.has(id)) issues.push({ path: `${path}[${i}]`, problem: `event ${id} was not returned by any tool call in this run` }); });
  const links = (list: string[], path: string) => list.forEach((id, i) => { if (!ctx.linkIds?.has(id)) issues.push({ path: `${path}[${i}]`, problem: `correlation link ${id} does not belong to this incident (use ids returned by get_entity_links)` }); });
  const ips = (text: string, path: string) => { for (const ip of text.match(IP_RE) ?? []) if (!knownIps.has(ip)) issues.push({ path, problem: `IP ${ip} not present in any retrieved event` }); };
  const declared = [...seen.values()].map((e) => (e.userAgent ?? "").toLowerCase()).join("\n");
  const attribution = (text: string, path: string) => {
    for (const m of text.match(ATTRIBUTION_RE) ?? []) {
      if (!declared.includes(m.toLowerCase())) issues.push({ path, problem: `names "${m}" — attribution to a specific model, vendor or agent framework is not supported by telemetry; describe behaviour instead` });
    }
  };

  c.observations.forEach((o, i) => {
    ids(o.event_ids, `observations[${i}].event_ids`);
    ips(o.statement, `observations[${i}].statement`);
    const hedge = o.statement.match(HEDGE_RE);
    if (hedge) issues.push({ path: `observations[${i}].statement`, problem: `"${hedge[0]}" is speculation; state only what the events show, or move it to hypotheses` });
  });
  c.hypotheses.forEach((h, i) => {
    if (!h.supporting_event_ids.length && !h.supporting_link_ids.length) issues.push({ path: `hypotheses[${i}]`, problem: "a hypothesis needs at least one supporting event or correlation link" });
    ids(h.supporting_event_ids, `hypotheses[${i}].supporting_event_ids`);
    links(h.supporting_link_ids, `hypotheses[${i}].supporting_link_ids`);
    ips(h.statement, `hypotheses[${i}].statement`);
    attribution(h.statement, `hypotheses[${i}].statement`);
  });
  c.techniques.forEach((t, i) => {
    if (!isKnownTechnique(t.mitre_id)) issues.push({ path: `techniques[${i}].mitre_id`, problem: `${t.mitre_id} is not in Vigil's bundled ATT&CK technique list; omit techniques you cannot map with confidence` });
    ids(t.evidence_event_ids, `techniques[${i}].evidence_event_ids`);
  });
  if (c.objective_assessment) {
    c.objective_assessment.basis_hypotheses.forEach((n, i) => { if (n >= c.hypotheses.length) issues.push({ path: `objective_assessment.basis_hypotheses[${i}]`, problem: `no hypothesis #${n}` }); });
    if (c.objective_assessment.likely_objectives.length && !c.objective_assessment.basis_hypotheses.length) issues.push({ path: "objective_assessment.basis_hypotheses", problem: "objectives must be based on at least one hypothesis" });
    c.objective_assessment.likely_objectives.forEach((o, i) => attribution(o, `objective_assessment.likely_objectives[${i}]`));
  }
  links(c.campaign_assessment.basis_link_ids, "campaign_assessment.basis_link_ids");
  if ((c.campaign_assessment.coordinated === "yes" || c.campaign_assessment.coordinated === "likely") && !c.campaign_assessment.basis_link_ids.length) {
    issues.push({ path: "campaign_assessment.basis_link_ids", problem: "a coordinated assessment must cite the correlation links it rests on" });
  }
  attribution(c.automation_assessment.basis, "automation_assessment.basis");
  if (c.automation_assessment.assessment !== "unknown" && !Object.keys(c.automation_assessment.cited_features).length) {
    issues.push({ path: "automation_assessment.cited_features", problem: "an automation assessment must cite the behavioural feature values it rests on" });
  }
  attribution(c.summary, "summary");
  if ((c.verdict === "inconclusive" || c.verdict === "needs_more_data") && !c.unknowns.length) issues.push({ path: "unknowns", problem: `verdict ${c.verdict} must list what is unknown` });
  return issues;
}

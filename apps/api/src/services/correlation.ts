import { randomUUID } from "node:crypto";
import { and, asc, eq, gte, inArray, isNull, lt, or, sql, gt } from "drizzle-orm";
import {
  CORRELATION_VERSION, CorrelationConfigSchema, DEFAULT_CORRELATION_CONFIG, actorCount, isMultiActor, absorb, assignFinding, clusterFindings, computeFeatures,
  derivedOf, maxSeverity, newAgg, entityKey,
  type CampaignAgg, type CorrelationConfig, type Decision, type DetectableEvent, type EntityObs, type FindingNode, type LinkScore, type Severity, type TimingSig,
} from "@vigil/core";
import {
  correlationDecisions, entities, findings, incidentEntities, incidentEvents, incidentLinks, incidents, securityEvents, securityKnowledge, tenants,
  knowledgeApprovals, type Tx,
} from "@vigil/db";
import { env } from "../env.js";
import { audit } from "../lib/audit.js";
import { pgQueue } from "../lib/queue.js";
import { enqueueIncidentAlert } from "./notifications.js";
import { refreshStage } from "./campaign.js";

export const ACTIVE_STATUSES = ["new", "investigating", "needs_review", "confirmed", "remediation_pending"] as const;
type FindingRow = typeof findings.$inferSelect;
type IncidentRow = typeof incidents.$inferSelect;
export interface Actor { type: "system" | "user"; id: string }
const SYSTEM: Actor = { type: "system", id: "correlator" };

// ---------- configuration ----------
export type CorrelationMode = "legacy" | "campaign";

/** Tenant settings `correlation: { mode?, ...config }` override VIGIL_CORRELATION_MODE and the default weights. */
export async function correlationSettings(tx: Tx, tenantId: string): Promise<{ mode: CorrelationMode; cfg: CorrelationConfig }> {
  const [t] = await tx.select({ settings: tenants.settings }).from(tenants).where(eq(tenants.id, tenantId));
  const s = ((t?.settings as Record<string, unknown> | undefined)?.correlation ?? {}) as Record<string, unknown>;
  const mode = s.mode === "campaign" || s.mode === "legacy" ? s.mode : env.correlationMode;
  const { mode: _m, ...rest } = s;
  const parsed = CorrelationConfigSchema.safeParse(rest);
  return { mode, cfg: parsed.success ? parsed.data : DEFAULT_CORRELATION_CONFIG };
}

/** Approved `shared_infrastructure` knowledge: entity keys ("type:value") that must never link activity. */
export async function blockedEntities(tx: Tx): Promise<Set<string>> {
  const rows = await tx.select({ key: securityKnowledge.key }).from(securityKnowledge).where(and(
    eq(securityKnowledge.kind, "shared_infrastructure"), eq(securityKnowledge.status, "approved"),
    or(isNull(securityKnowledge.expiresAt), gt(securityKnowledge.expiresAt, new Date())),
  ));
  return new Set(rows.map((r) => r.key));
}

// ---------- building nodes ----------
const prevalenceOf = (attrs: unknown): number | null => {
  const r = (attrs as any)?.prevalence?.ratio;
  return typeof r === "number" ? r : null;
};
const toObs = (e: { type: string; value: string; attributes: unknown }): EntityObs => ({
  type: e.type as EntityObs["type"], value: e.value, prevalence: prevalenceOf(e.attributes),
  ipClass: (e.attributes as any)?.ip_class ?? null, uaClass: (e.attributes as any)?.ua_class ?? null,
  label: e.type === "user_agent_fp" ? String((e.attributes as any)?.family ?? (e.attributes as any)?.sample ?? "").slice(0, 80) || null
    : e.type === "asn" ? ((e.attributes as any)?.org ?? null) : null,
});

function rowToDetectable(e: typeof securityEvents.$inferSelect): DetectableEvent {
  return {
    id: e.id, cloudProvider: e.cloudProvider, projectOrAccountReference: e.projectOrAccountReference, region: e.region, sourceType: e.sourceType,
    sourceName: e.sourceName, eventTimestamp: e.eventTimestamp.toISOString(), resourceType: e.resourceType, resourceId: e.resourceId,
    serviceName: e.serviceName, severity: e.severity, principal: e.principal, sourceIp: e.sourceIp, destinationIp: e.destinationIp, action: e.action,
    status: e.status, httpStatus: e.httpStatus, httpMethod: e.httpMethod, urlPath: e.urlPath, userAgent: e.userAgent, traceId: e.traceId,
    requestId: e.requestId, normalizedEventType: e.normalizedEventType, categories: e.categories, normalized: e.normalizedPayload as Record<string, unknown>,
  };
}

export interface BuiltNode { node: FindingNode; entityIds: string[]; row: FindingRow }

/** Reduce findings to correlation nodes from their (sampled) events and those events' entities. */
export async function buildFindingNodes(tx: Tx, rows: FindingRow[]): Promise<Map<string, BuiltNode>> {
  const out = new Map<string, BuiltNode>();
  const allIds = [...new Set(rows.flatMap((f) => (f.eventIds as string[]).slice(0, 200)))];
  if (!allIds.length) {
    for (const f of rows) out.set(f.id, { row: f, entityIds: [], node: { id: f.id, ruleId: f.ruleId, firstSeen: f.firstSeen.getTime(), lastSeen: f.lastSeen.getTime(), entities: [], targets: [], timing: null, accounts: [] } });
    return out;
  }
  const evs = new Map<string, DetectableEvent>();
  const ents = new Map<string, Array<{ id: string; type: string; value: string; attributes: unknown }>>();
  for (let i = 0; i < allIds.length; i += 1000) {
    const part = allIds.slice(i, i + 1000);
    for (const e of await tx.select().from(securityEvents).where(inArray(securityEvents.id, part))) evs.set(e.id, rowToDetectable(e));
    const links = await tx.execute(sql`select ee.event_id, e.id, e.type, e.value, e.attributes from event_entities ee join entities e on e.id = ee.entity_id
      where ee.event_id = any(${`{${part.join(",")}}`}::uuid[])`) as unknown as Array<{ event_id: string; id: string; type: string; value: string; attributes: unknown }>;
    for (const l of links) { const arr = ents.get(l.event_id) ?? []; arr.push(l); ents.set(l.event_id, arr); }
  }
  // derived netblock / asn entities (not linked per event) via the ip entity's attributes
  const derivedKeys = new Set<string>();
  for (const arr of ents.values()) for (const e of arr) if (e.type === "ip") {
    const a = e.attributes as any;
    if (a?.netblock) derivedKeys.add(`netblock\u0000${a.netblock}`);
    if (a?.asn) derivedKeys.add(`asn\u0000${a.asn}`);
  }
  const derived = new Map<string, { id: string; type: string; value: string; attributes: unknown }>();
  if (derivedKeys.size) {
    const vals = [...derivedKeys].map((k) => k.split("\u0000")[1]!);
    for (const r of await tx.select({ id: entities.id, type: entities.type, value: entities.value, attributes: entities.attributes }).from(entities)
      .where(and(inArray(entities.type, ["netblock", "asn"]), inArray(entities.value, vals)))) derived.set(`${r.type}\u0000${r.value}`, r);
  }
  for (const f of rows) {
    const ids = (f.eventIds as string[]).slice(0, 200);
    const fe = ids.map((id) => evs.get(id)).filter((e): e is DetectableEvent => !!e).sort((a, b) => Date.parse(a.eventTimestamp) - Date.parse(b.eventTimestamp));
    const obs = new Map<string, EntityObs>();
    const entityIds = new Set<string>();
    for (const id of ids) for (const e of ents.get(id) ?? []) {
      obs.set(entityKey(e), toObs(e)); entityIds.add(e.id);
      if (e.type === "ip") for (const t of ["netblock", "asn"]) {
        const v = (e.attributes as any)?.[t];
        const d = v ? derived.get(`${t}\u0000${v}`) : undefined;
        if (d) { obs.set(entityKey(d), toObs(d)); entityIds.add(d.id); }
      }
    }
    const targets: string[] = [];
    const seen = new Set<string>();
    for (const e of fe) {
      const t = derivedOf(e).pathTemplate ?? (e.action ? `action:${e.action}` : null);
      if (t && !seen.has(t)) { seen.add(t); targets.push(t); }
    }
    const feat = (f.details as any)?.features;
    let timing: TimingSig | null = null;
    if (feat && (typeof feat.interarrival_cv === "number" || typeof feat.request_rate_per_min === "number")) {
      timing = { cv: feat.interarrival_cv ?? null, rate: feat.request_rate_per_min ?? null };
    } else if (fe.length >= 6) {
      const v = computeFeatures(fe, ["interarrival_cv", "request_rate_per_min"], { windowStart: 0 });
      timing = { cv: v.interarrival_cv ?? null, rate: v.request_rate_per_min ?? null };
    }
    const accounts = [...new Set(fe.filter((e) => e.projectOrAccountReference).map((e) => `${e.cloudProvider}:${e.projectOrAccountReference}`))];
    out.set(f.id, { row: f, entityIds: [...entityIds], node: { id: f.id, ruleId: f.ruleId, firstSeen: f.firstSeen.getTime(), lastSeen: f.lastSeen.getTime(), entities: [...obs.values()], targets, timing, accounts } });
  }
  return out;
}

// ---------- campaign aggregates ----------
interface CampaignJson { targets?: string[]; timings?: TimingSig[]; rule_ids?: string[]; accounts?: string[]; finding_count?: number; continuation_of?: string | null }

async function loadAggs(tx: Tx, rows: IncidentRow[]): Promise<CampaignAgg[]> {
  if (!rows.length) return [];
  const ids = rows.map((r) => r.id);
  const ents = await tx.select({ incidentId: incidentEntities.incidentId, type: entities.type, value: entities.value, attributes: entities.attributes })
    .from(incidentEntities).innerJoin(entities, eq(entities.id, incidentEntities.entityId)).where(inArray(incidentEntities.incidentId, ids));
  const counts = await tx.select({ incidentId: findings.incidentId, n: sql<number>`count(*)::int` }).from(findings).where(inArray(findings.incidentId, ids)).groupBy(findings.incidentId);
  return rows.map((r) => {
    const c = r.campaign as CampaignJson;
    const m = new Map<string, EntityObs>();
    for (const e of ents) if (e.incidentId === r.id) m.set(entityKey(e), toObs(e));
    return {
      id: r.id, firstSeen: r.firstSeen.getTime(), lastSeen: r.lastSeen.getTime(), findingCount: counts.find((x) => x.incidentId === r.id)?.n ?? 0,
      entities: m, targets: new Set(c.targets ?? []), timings: c.timings ?? [], ruleIds: new Set(c.rule_ids ?? []), accounts: new Set(c.accounts ?? []),
    };
  });
}

const aggJson = (agg: CampaignAgg, prev: CampaignJson = {}): CampaignJson => ({
  ...prev, targets: [...agg.targets].slice(0, 200), timings: agg.timings.slice(0, 20), rule_ids: [...agg.ruleIds].slice(0, 100),
  accounts: [...agg.accounts].slice(0, 50), finding_count: agg.findingCount,
});

/** Open incidents that share at least one entity with the node and are within the time window. */
async function candidates(tx: Tx, built: BuiltNode, cfg: CorrelationConfig): Promise<CampaignAgg[]> {
  if (!built.entityIds.length) return [];
  const since = new Date(built.node.firstSeen - cfg.windowHours * 3_600_000);
  const rows = await tx.selectDistinct({ i: incidents }).from(incidents).innerJoin(incidentEntities, eq(incidentEntities.incidentId, incidents.id))
    .where(and(inArray(incidentEntities.entityId, built.entityIds), inArray(incidents.status, [...ACTIVE_STATUSES]), isNull(incidents.mergedInto), gte(incidents.lastSeen, since)))
    .limit(50);
  return loadAggs(tx, rows.map((r) => r.i));
}

// ---------- persistence helpers ----------
/** Attach events (≤ 200 of the finding) to an incident and aggregate their entities into incident_entities. */
async function attachEvents(tx: Tx, tenantId: string, incidentId: string, findingId: string, eventIds: string[]) {
  const ids = eventIds.slice(0, 200);
  if (!ids.length) return;
  const ins = await tx.insert(incidentEvents).values(ids.map((eventId) => ({ tenantId, incidentId, eventId, findingId }))).onConflictDoNothing().returning({ eventId: incidentEvents.eventId });
  await addIncidentEntities(tx, tenantId, incidentId, ins.map((r) => r.eventId));
}

export async function addIncidentEntities(tx: Tx, tenantId: string, incidentId: string, eventIds: string[]) {
  if (!eventIds.length) return;
  const arr = `{${eventIds.join(",")}}`;
  await tx.execute(sql`
    insert into incident_entities as ie (tenant_id, incident_id, entity_id, role, first_seen, last_seen, event_count)
    select ${tenantId}::uuid, ${incidentId}::uuid, x.entity_id, x.role, min(x.ts), max(x.ts), count(*)::int from (
      select ee.entity_id, ee.role, ee.event_timestamp as ts from event_entities ee where ee.event_id = any(${arr}::uuid[])
      union all
      select d.id, 'actor', ee.event_timestamp from event_entities ee
        join entities ip on ip.id = ee.entity_id and ip.type = 'ip' and ee.role = 'actor'
        join entities d on d.tenant_id = ip.tenant_id and ((d.type = 'netblock' and d.value = ip.attributes->>'netblock') or (d.type = 'asn' and d.value = ip.attributes->>'asn'))
      where ee.event_id = any(${arr}::uuid[])
    ) x group by x.entity_id, x.role
    on conflict (incident_id, entity_id, role) do update set first_seen = least(ie.first_seen, excluded.first_seen),
      last_seen = greatest(ie.last_seen, excluded.last_seen), event_count = ie.event_count + excluded.event_count`);
}

async function decision(tx: Tx, tenantId: string, incidentId: string | null, action: string, actor: Actor, reason: string | null, details: Record<string, unknown>) {
  await tx.insert(correlationDecisions).values({ tenantId, incidentId, action, actorType: actor.type, actorId: actor.id, reason, details });
}

async function link(tx: Tx, tenantId: string, incidentId: string, findingId: string, kind: string, l: LinkScore | null, createdBy = "correlator", extra: unknown[] = []) {
  await tx.insert(incidentLinks).values({ tenantId, incidentId, findingId, decision: kind, score: l?.score ?? null, reasons: [...(l?.reasons ?? []), ...extra], correlationVersion: CORRELATION_VERSION, createdBy });
}

function primaryEntity(groupKey: Record<string, unknown>): { field: string; value: string } | null {
  for (const f of ["sourceIp", "principal", "resourceId", "destinationIp", "serviceName", "projectOrAccountReference"]) {
    const v = groupKey[f];
    if (typeof v === "string" && v) return { field: f, value: v };
  }
  for (const [k, v] of Object.entries(groupKey)) if (typeof v === "string" && v) return { field: k, value: v };
  return null;
}

async function openIncident(tx: Tx, tenantId: string, built: BuiltNode, continuationOf?: string): Promise<string> {
  const f = built.row;
  const id = randomUUID();
  const [{ n }] = (await tx.execute(sql`select vigil_next_case_number(${tenantId}::uuid) as n`)) as unknown as Array<{ n: number }>;
  const agg = newAgg(id, built.node);
  await tx.insert(incidents).values({
    id, tenantId, caseNumber: n, title: f.title, severity: f.severity, primaryEntity: primaryEntity(f.groupKey as Record<string, unknown>) ?? {},
    correlationKey: `campaign:${id}`, firstSeen: f.firstSeen, lastSeen: f.lastSeen, summary: null, kind: "single",
    campaign: aggJson(agg, { continuation_of: continuationOf ?? null }),
  });
  return id;
}

// ---------- the correlator ----------
/**
 * Campaign correlation (CORRELATION_MODE=campaign): each new finding is scored against open incidents that share an
 * entity with it and attached to the best qualifying one, bridged into a merge, or opened as a new incident. Every
 * outcome is recorded with its reasons (incident_links + correlation_decisions) and audited.
 */
export async function correlateCampaigns(tx: Tx, tenantId: string, findingIds: string[]): Promise<string[]> {
  if (!findingIds.length) return [];
  const { cfg } = await correlationSettings(tx, tenantId);
  const blocked = await blockedEntities(tx);
  const rows = await tx.select().from(findings).where(inArray(findings.id, findingIds)).orderBy(asc(findings.firstSeen), asc(findings.id));
  const built = await buildFindingNodes(tx, rows);
  const touched = new Set<string>();
  for (const f of rows) {
    const b = built.get(f.id)!;
    const cands = await candidates(tx, b, cfg);
    const d: Decision = assignFinding(b.node, cands, cfg, blocked);
    const considered = d.considered.sort((x, y) => y.score - x.score).slice(0, 5);
    if (d.action === "new") {
      const incidentId = await openIncident(tx, tenantId, b, d.continuationOf);
      await tx.update(findings).set({ incidentId }).where(eq(findings.id, f.id));
      await attachEvents(tx, tenantId, incidentId, f.id, f.eventIds as string[]);
      await link(tx, tenantId, incidentId, f.id, "founding", null, "correlator", d.continuationOf ? [{ kind: "continuation_of", incident_id: d.continuationOf }] : []);
      await decision(tx, tenantId, incidentId, "new", SYSTEM, null, { finding_id: f.id, considered, continuation_of: d.continuationOf ?? null });
      await audit(tx, { tenantId, actorType: "system", actorId: "correlator", action: "incident.created", targetType: "incident", targetId: incidentId, details: { finding_id: f.id, mode: "campaign" } });
      await pgQueue.enqueue(tx, tenantId, "agent_run", { incidentId, role: "detection_analyst", trigger: "auto" }, { idempotencyKey: `triage:${incidentId}` });
      await enqueueIncidentAlert(tx, tenantId, incidentId, "incident.created", f.severity as Severity);
      touched.add(incidentId);
      continue;
    }
    if (d.action === "bridge") {
      await mergeIncidents(tx, tenantId, d.campaignId, d.absorb, SYSTEM, "bridged by a finding linked to each campaign", "bridge", { finding_id: f.id, links: d.links });
    }
    const target = cands.find((c) => c.id === d.campaignId)!;
    const [inc] = await tx.select().from(incidents).where(eq(incidents.id, d.campaignId));
    const actorsBefore = actorCount(target);
    const agg = d.action === "bridge" ? (await loadAggs(tx, [inc!]))[0]! : target;
    absorb(agg, b.node);
    const sev = maxSeverity(inc!.severity as Severity, f.severity as Severity);
    await tx.update(findings).set({ incidentId: inc!.id }).where(eq(findings.id, f.id));
    await attachEvents(tx, tenantId, inc!.id, f.id, f.eventIds as string[]);
    const after = (await loadAggs(tx, [inc!]))[0]!;
    const actorsAfter = actorCount(after);
    await tx.update(incidents).set({
      severity: sev, firstSeen: f.firstSeen < inc!.firstSeen ? f.firstSeen : inc!.firstSeen, lastSeen: f.lastSeen > inc!.lastSeen ? f.lastSeen : inc!.lastSeen,
      campaign: aggJson(agg, inc!.campaign as CampaignJson), campaignScore: Math.max(inc!.campaignScore ?? 0, d.link.score),
      kind: isMultiActor(after) ? "campaign" : inc!.kind, updatedAt: new Date(),
    }).where(eq(incidents.id, inc!.id));
    await link(tx, tenantId, inc!.id, f.id, d.action === "bridge" ? "bridge" : "attach", d.link);
    await decision(tx, tenantId, inc!.id, d.action, SYSTEM, null, { finding_id: f.id, score: d.link.score, considered });
    await audit(tx, { tenantId, actorType: "system", actorId: "correlator", action: "incident.finding_attached", targetType: "incident", targetId: inc!.id, details: { finding_id: f.id, score: d.link.score, decision: d.action } });
    if (sev !== inc!.severity) await enqueueIncidentAlert(tx, tenantId, inc!.id, "incident.severity_raised", sev);
    if (actorsAfter > actorsBefore && isMultiActor(after)) await enqueueIncidentAlert(tx, tenantId, inc!.id, "incident.campaign_expanded", sev, String(actorsAfter));
    touched.add(inc!.id);
  }
  return [...touched];
}

// ---------- rebuild / merge / split ----------
/** Recompute an incident's entities, campaign aggregate, time span, severity floor and kind from its findings. */
export async function rebuildIncident(tx: Tx, tenantId: string, incidentId: string): Promise<void> {
  await tx.delete(incidentEntities).where(eq(incidentEntities.incidentId, incidentId));
  const evIds = (await tx.select({ e: incidentEvents.eventId }).from(incidentEvents).where(eq(incidentEvents.incidentId, incidentId))).map((r) => r.e);
  for (let i = 0; i < evIds.length; i += 2000) await addIncidentEntities(tx, tenantId, incidentId, evIds.slice(i, i + 2000));
  const fs = await tx.select().from(findings).where(eq(findings.incidentId, incidentId)).orderBy(asc(findings.firstSeen)).limit(500);
  const [inc] = await tx.select().from(incidents).where(eq(incidents.id, incidentId));
  if (!inc) return;
  if (!fs.length) { await tx.update(incidents).set({ campaign: { ...(inc.campaign as CampaignJson), finding_count: 0 }, updatedAt: new Date() }).where(eq(incidents.id, incidentId)); return; }
  const nodes = await buildFindingNodes(tx, fs);
  const agg = newAgg(incidentId, nodes.get(fs[0]!.id)!.node);
  for (const f of fs.slice(1)) absorb(agg, nodes.get(f.id)!.node);
  const [full] = await loadAggs(tx, [inc]);
  const sev = fs.reduce<Severity>((s, f) => maxSeverity(s, f.severity as Severity), "info");
  await tx.update(incidents).set({
    campaign: aggJson(agg, inc.campaign as CampaignJson), firstSeen: new Date(agg.firstSeen), lastSeen: new Date(agg.lastSeen),
    severity: maxSeverity(sev, "info"), kind: isMultiActor(full!) ? "campaign" : "single", updatedAt: new Date(),
  }).where(eq(incidents.id, incidentId));
  await refreshStage(tx, tenantId, incidentId);
}

/** Move all findings/events of `sourceIds` into `targetId`; sources are closed and point at the target. */
export async function mergeIncidents(tx: Tx, tenantId: string, targetId: string, sourceIds: string[], actor: Actor, reason: string | null, kind: "bridge" | "analyst_merge", details: Record<string, unknown> = {}): Promise<void> {
  const srcs = sourceIds.filter((s) => s !== targetId);
  if (!srcs.length) return;
  const moved = await tx.select({ id: findings.id }).from(findings).where(inArray(findings.incidentId, srcs));
  await tx.update(findings).set({ incidentId: targetId }).where(inArray(findings.incidentId, srcs));
  await tx.execute(sql`insert into incident_events (tenant_id, incident_id, event_id, finding_id, added_by, created_at)
    select tenant_id, ${targetId}::uuid, event_id, finding_id, added_by, created_at from incident_events where incident_id = any(${`{${srcs.join(",")}}`}::uuid[])
    on conflict do nothing`);
  await tx.delete(incidentEvents).where(inArray(incidentEvents.incidentId, srcs));
  await tx.update(incidentLinks).set({ incidentId: targetId }).where(inArray(incidentLinks.incidentId, srcs));
  for (const m of moved) await link(tx, tenantId, targetId, m.id, kind, null, actor.type === "user" ? `user:${actor.id}` : actor.id, [{ kind: "merged_from", incident_ids: srcs }]);
  await tx.update(incidents).set({ status: "closed", mergedInto: targetId, updatedAt: new Date() }).where(inArray(incidents.id, srcs));
  await tx.delete(incidentEntities).where(inArray(incidentEntities.incidentId, srcs));
  await rebuildIncident(tx, tenantId, targetId);
  await decision(tx, tenantId, targetId, kind === "bridge" ? "bridge" : "merge", actor, reason, { merged: srcs, findings: moved.length, ...details });
  await audit(tx, { tenantId, actorType: actor.type, actorId: actor.id, action: "incident.merged", targetType: "incident", targetId, details: { merged: srcs, findings: moved.length, reason, kind } });
}

/** Move findings out of an incident into a new incident (analyst split). Returns the new incident id. */
export async function splitFindings(tx: Tx, tenantId: string, incidentId: string, findingIds: string[], actor: Actor, reason: string | null): Promise<string> {
  const fs = await tx.select().from(findings).where(and(eq(findings.incidentId, incidentId), inArray(findings.id, findingIds))).orderBy(asc(findings.firstSeen));
  if (!fs.length) throw new Error("no such findings in this incident");
  const remaining = await tx.select({ id: findings.id }).from(findings).where(eq(findings.incidentId, incidentId));
  if (remaining.length === fs.length) throw new Error("cannot split every finding out of an incident");
  const built = await buildFindingNodes(tx, [fs[0]!]);
  const newId = await openIncident(tx, tenantId, built.get(fs[0]!.id)!);
  const ids = fs.map((f) => f.id);
  await tx.update(findings).set({ incidentId: newId }).where(inArray(findings.id, ids));
  await tx.execute(sql`insert into incident_events (tenant_id, incident_id, event_id, finding_id, added_by, created_at)
    select tenant_id, ${newId}::uuid, event_id, finding_id, 'analyst_split', created_at from incident_events where incident_id = ${incidentId}::uuid and finding_id = any(${`{${ids.join(",")}}`}::uuid[])
    on conflict do nothing`);
  await tx.delete(incidentEvents).where(and(eq(incidentEvents.incidentId, incidentId), inArray(incidentEvents.findingId, ids)));
  await tx.update(incidentLinks).set({ rejectedAt: new Date(), rejectedBy: actor.type === "user" ? actor.id : null }).where(and(eq(incidentLinks.incidentId, incidentId), inArray(incidentLinks.findingId, ids), isNull(incidentLinks.rejectedAt)));
  for (const f of fs) await link(tx, tenantId, newId, f.id, "analyst_split", null, `user:${actor.id}`, [{ kind: "split_from", incident_id: incidentId, reason }]);
  await rebuildIncident(tx, tenantId, newId);
  await rebuildIncident(tx, tenantId, incidentId);
  await decision(tx, tenantId, incidentId, "split", actor, reason, { findings: ids, new_incident_id: newId });
  await audit(tx, { tenantId, actorType: actor.type, actorId: actor.id, action: "incident.split", targetType: "incident", targetId: incidentId, details: { findings: ids, new_incident_id: newId, reason } });
  return newId;
}

/**
 * Reject a correlator link: the finding is split out, and optionally the entity that caused the link is recorded as
 * approved `shared_infrastructure` knowledge so it never links activity again.
 */
export async function rejectLink(tx: Tx, tenantId: string, linkId: string, user: { id: string; email: string }, reason: string, blockEntity?: { type: string; value: string }) {
  const [l] = await tx.select().from(incidentLinks).where(eq(incidentLinks.id, linkId));
  if (!l) throw Object.assign(new Error("link not found"), { status: 404 });
  if (l.rejectedAt) throw Object.assign(new Error("link already rejected"), { status: 409 });
  let knowledgeId: string | null = null;
  if (blockEntity) {
    const named = (l.reasons as Array<{ kind: string; entity?: { type: string; value: string } }>).some((r) => r.kind === "shared_entity" && r.entity?.type === blockEntity.type && r.entity?.value === blockEntity.value);
    if (!named) throw Object.assign(new Error("blockEntity must be one of the link's shared entities"), { status: 400 });
    const key = `${blockEntity.type}:${blockEntity.value}`;
    const [k] = await tx.insert(securityKnowledge).values({
      tenantId, kind: "shared_infrastructure", key, title: `Shared infrastructure: ${key}`.slice(0, 300),
      body: `Marked while rejecting a correlation link: ${reason}`.slice(0, 10_000), owner: user.email, status: "approved", sourceIncidentId: l.incidentId, proposedByUserId: user.id,
    }).returning({ id: securityKnowledge.id });
    knowledgeId = k!.id;
    await tx.insert(knowledgeApprovals).values({ tenantId, knowledgeId, decision: "approved", decidedBy: user.id, comment: reason });
  }
  const actor: Actor = { type: "user", id: user.id };
  let newIncidentId: string | null = null;
  const others = await tx.select({ id: findings.id }).from(findings).where(eq(findings.incidentId, l.incidentId));
  if (others.length > 1) newIncidentId = await splitFindings(tx, tenantId, l.incidentId, [l.findingId], actor, reason);
  else await tx.update(incidentLinks).set({ rejectedAt: new Date(), rejectedBy: user.id }).where(eq(incidentLinks.id, l.id));
  await decision(tx, tenantId, l.incidentId, "reject_link", actor, reason, { link_id: l.id, finding_id: l.findingId, new_incident_id: newIncidentId, blocked_entity: blockEntity ?? null, knowledge_id: knowledgeId });
  await audit(tx, { tenantId, actorType: "user", actorId: user.id, action: "incident.link_rejected", targetType: "incident", targetId: l.incidentId, details: { link_id: l.id, new_incident_id: newIncidentId, knowledge_id: knowledgeId } });
  return { newIncidentId, knowledgeId };
}

// ---------- dry-run replay ----------
/** Re-cluster findings of a window with the current configuration without writing anything; compare with today. */
export async function replayCorrelation(tx: Tx, tenantId: string, window: { start: Date; end: Date }, limit = 2000) {
  const { cfg, mode } = await correlationSettings(tx, tenantId);
  const blocked = await blockedEntities(tx);
  const rows = await tx.select().from(findings).where(and(gte(findings.firstSeen, window.start), lt(findings.firstSeen, window.end))).orderBy(asc(findings.firstSeen)).limit(limit);
  const built = await buildFindingNodes(tx, rows);
  const r = clusterFindings([...built.values()].map((b) => b.node), cfg, blocked);
  const incIds = [...new Set(rows.map((f) => f.incidentId).filter((x): x is string => !!x))];
  const incs = incIds.length ? await tx.select({ id: incidents.id, caseNumber: incidents.caseNumber }).from(incidents).where(inArray(incidents.id, incIds)) : [];
  const caseOf = new Map(incs.map((i) => [i.id, i.caseNumber]));
  const clusters = new Map<string, Array<{ finding_id: string; title: string; rule_id: string; current_case: number | null }>>();
  for (const f of rows) {
    const c = r.assignment.get(f.id)!;
    const arr = clusters.get(c) ?? [];
    arr.push({ finding_id: f.id, title: f.title, rule_id: f.ruleId, current_case: f.incidentId ? caseOf.get(f.incidentId) ?? null : null });
    clusters.set(c, arr);
  }
  const proposed = [...clusters.entries()].map(([id, fs]) => ({
    proposed_campaign: id, findings: fs.length, actors: actorCount(r.campaigns.get(id)!), current_cases: [...new Set(fs.map((x) => x.current_case))], members: fs.slice(0, 50),
  })).sort((a, b) => b.findings - a.findings);
  return {
    mode, config: cfg, window: { start: window.start.toISOString(), end: window.end.toISOString() }, findings: rows.length, truncated: rows.length === limit,
    proposed_campaigns: proposed.length, current_incidents: incIds.length,
    would_merge: proposed.filter((p) => p.current_cases.filter((c) => c !== null).length > 1).length,
    would_split: incIds.filter((id) => new Set(rows.filter((f) => f.incidentId === id).map((f) => r.assignment.get(f.id))).size > 1).length,
    clusters: proposed.slice(0, 100),
  };
}

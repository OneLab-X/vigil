import { and, asc, eq, sql } from "drizzle-orm";
import {
  SEVERITY_ORDER, STAGE_LABEL, campaignStage, derivedOf, maxSeverity, ruleStage, stageIndex, stageSeverityFloor, summarizeCampaign,
  type DetectableEvent, type Severity, type Stage,
} from "@vigil/core";
import { detectionRules, findings, incidentLinks, incidents, type Tx } from "@vigil/db";
import { audit } from "../lib/audit.js";
import { enqueueIncidentAlert } from "./notifications.js";

const SUCCESS_SQL = sql`(se.status = 'success' or (se.http_status between 200 and 399))`;

/** Per finding: its rule's furthest stage and whether any of its sampled events succeeded. */
async function findingStages(tx: Tx, incidentId: string) {
  const rows = (await tx.execute(sql`
    select f.id, f.severity, r.mitre, r.rule_id,
      -- the finding's own (sampled) events: an event shared by several findings is attached to the incident once,
      -- under the first finding, so incident_events.finding_id cannot be used here
      exists (select 1 from security_events se where se.id in (select (jsonb_array_elements_text(f.event_ids))::uuid)
              and ${SUCCESS_SQL}) as succeeded
    from findings f join detection_rules r on r.id = f.rule_id where f.incident_id = ${incidentId}::uuid`)) as unknown as Array<{ id: string; severity: Severity; mitre: unknown; rule_id: string; succeeded: boolean }>;
  return rows.map((r) => ({ id: r.id, ruleId: r.rule_id, severity: r.severity, stage: ruleStage(r.mitre as Array<{ tactic?: string }>), succeeded: !!r.succeeded }));
}

/**
 * Recompute an incident's attempted/achieved kill-chain stage. When the achieved stage moves forward, apply the
 * documented severity floor, raise `incident.stage_advanced` (and `severity_raised` if severity went up) and audit.
 */
export async function refreshStage(tx: Tx, tenantId: string, incidentId: string): Promise<{ attempted: Stage | null; achieved: Stage | null; advanced: boolean }> {
  const [inc] = await tx.select().from(incidents).where(eq(incidents.id, incidentId));
  if (!inc) return { attempted: null, achieved: null, advanced: false };
  const st = campaignStage(await findingStages(tx, incidentId));
  const prev = inc.stage as Stage | null;
  const advanced = stageIndex(st.achieved) > stageIndex(prev);
  const floor = stageSeverityFloor(st.achieved);
  const sev = floor ? maxSeverity(inc.severity as Severity, floor) : (inc.severity as Severity);
  if (st.achieved !== inc.stage || st.attempted !== inc.attemptedStage || sev !== inc.severity) {
    await tx.update(incidents).set({ stage: st.achieved, attemptedStage: st.attempted, severity: sev, updatedAt: new Date() }).where(eq(incidents.id, incidentId));
  }
  if (advanced && st.achieved) {
    await audit(tx, { tenantId, actorType: "system", actorId: "campaign-stage", action: "incident.stage_advanced", targetType: "incident", targetId: incidentId, details: { from: prev, to: st.achieved, attempted: st.attempted, severity: sev } });
    await enqueueIncidentAlert(tx, tenantId, incidentId, "incident.stage_advanced", sev, st.achieved);
  }
  if (SEVERITY_ORDER[sev] > SEVERITY_ORDER[inc.severity as Severity]) await enqueueIncidentAlert(tx, tenantId, incidentId, "incident.severity_raised", sev);
  return { ...st, advanced };
}

// ---------- read models ----------
const MAX_ENTITY_NODES = 300;
const MAX_FINDING_NODES = 200;
const MAX_TIMELINE_EVENTS = 2000;

export async function incidentSummary(tx: Tx, incidentId: string) {
  const [inc] = await tx.select().from(incidents).where(eq(incidents.id, incidentId));
  if (!inc) return null;
  const ents = (await tx.execute(sql`select e.type, e.value, e.attributes, sum(ie.event_count)::int as events from incident_entities ie join entities e on e.id = ie.entity_id
    where ie.incident_id = ${incidentId}::uuid group by e.type, e.value, e.attributes`)) as unknown as Array<{ type: string; value: string; attributes: Record<string, unknown>; events: number }>;
  const [ev] = (await tx.execute(sql`select count(*)::int as total, count(*) filter (where ${SUCCESS_SQL})::int as succeeded
    from incident_events ie join security_events se on se.id = ie.event_id where ie.incident_id = ${incidentId}::uuid`)) as unknown as Array<{ total: number; succeeded: number }>;
  const fs = await tx.select({ ruleId: detectionRules.ruleId, details: findings.details }).from(findings).innerJoin(detectionRules, eq(detectionRules.id, findings.ruleId)).where(eq(findings.incidentId, incidentId));
  const summary = summarizeCampaign({
    entities: ents.map((e) => ({ type: e.type, value: e.value, events: e.events, attributes: e.attributes })), firstSeen: inc.firstSeen, lastSeen: inc.lastSeen,
    stage: { attempted: inc.attemptedStage as Stage | null, achieved: inc.stage as Stage | null }, events: ev ?? { total: 0, succeeded: 0 }, findings: fs,
  });
  return { incidentId, kind: inc.kind, campaignScore: inc.campaignScore, mergedInto: inc.mergedInto, continuationOf: (inc.campaign as any)?.continuation_of ?? null, summary };
}

/**
 * Entity/finding graph. Nodes: findings, actor entities (ip, principal, access_key, user_agent_fp, netblock, asn) and
 * targets (path_template, resource). Edges: finding → entity (with whether the entity was a link reason for that
 * finding) and ip → netblock/asn. Capped; `truncated` says so.
 */
export async function incidentGraph(tx: Tx, incidentId: string) {
  const fs = await tx.select({ f: findings, ruleId: detectionRules.ruleId, ruleName: detectionRules.name, mitre: detectionRules.mitre })
    .from(findings).innerJoin(detectionRules, eq(detectionRules.id, findings.ruleId)).where(eq(findings.incidentId, incidentId)).orderBy(asc(findings.firstSeen)).limit(MAX_FINDING_NODES + 1);
  const ents = (await tx.execute(sql`select e.id, e.type, e.value, e.attributes, sum(ie.event_count)::int as events from incident_entities ie join entities e on e.id = ie.entity_id
    where ie.incident_id = ${incidentId}::uuid and e.type <> 'account' group by e.id order by sum(ie.event_count) desc, e.value limit ${MAX_ENTITY_NODES + 1}`)) as unknown as Array<{ id: string; type: string; value: string; attributes: Record<string, unknown>; events: number }>;
  const truncated = fs.length > MAX_FINDING_NODES || ents.length > MAX_ENTITY_NODES;
  const fRows = fs.slice(0, MAX_FINDING_NODES);
  const eRows = ents.slice(0, MAX_ENTITY_NODES);
  const entIds = new Set(eRows.map((e) => e.id));
  const fe = (await tx.execute(sql`select ie.finding_id, ee.entity_id, count(*)::int as n from incident_events ie join event_entities ee on ee.event_id = ie.event_id
    where ie.incident_id = ${incidentId}::uuid and ie.finding_id is not null group by 1, 2`)) as unknown as Array<{ finding_id: string; entity_id: string; n: number }>;
  const links = await tx.select().from(incidentLinks).where(and(eq(incidentLinks.incidentId, incidentId)));
  const linking = new Map<string, Set<string>>();
  for (const l of links) {
    if (l.rejectedAt) continue;
    const set = linking.get(l.findingId) ?? new Set<string>();
    for (const r of l.reasons as Array<{ kind: string; entity?: { type: string; value: string } }>) if (r.kind === "shared_entity" && r.entity) set.add(`${r.entity.type}:${r.entity.value}`);
    linking.set(l.findingId, set);
  }
  const byKey = new Map(eRows.map((e) => [`${e.type}:${e.value}`, e]));
  const fIds = new Set(fRows.map((r) => r.f.id));
  const edges: Array<{ from: string; to: string; kind: string; events?: number; linking?: boolean }> = [];
  for (const x of fe) if (fIds.has(x.finding_id) && entIds.has(x.entity_id)) {
    const e = eRows.find((r) => r.id === x.entity_id)!;
    edges.push({ from: `f:${x.finding_id}`, to: `e:${x.entity_id}`, kind: "observed", events: x.n, linking: linking.get(x.finding_id)?.has(`${e.type}:${e.value}`) ?? false });
  }
  // derived netblock / asn: edge from each ip, and from findings whose link reason named them
  for (const ip of eRows.filter((e) => e.type === "ip")) for (const t of ["netblock", "asn"]) {
    const v = ip.attributes?.[t];
    const d = typeof v === "string" ? byKey.get(`${t}:${v}`) : undefined;
    if (d) edges.push({ from: `e:${ip.id}`, to: `e:${d.id}`, kind: `in_${t}` });
  }
  for (const [fid, set] of linking) if (fIds.has(fid)) for (const k of set) {
    const d = byKey.get(k);
    if (d && (d.type === "netblock" || d.type === "asn")) edges.push({ from: `f:${fid}`, to: `e:${d.id}`, kind: "observed", linking: true });
  }
  const linkByFinding = new Map(links.filter((l) => !l.rejectedAt).map((l) => [l.findingId, l]));
  return {
    truncated, limits: { findings: MAX_FINDING_NODES, entities: MAX_ENTITY_NODES },
    nodes: [
      ...fRows.map((r) => ({ id: `f:${r.f.id}`, kind: "finding" as const, label: r.ruleName, ruleId: r.ruleId, severity: r.f.severity, stage: ruleStage(r.mitre as any), firstSeen: r.f.firstSeen, eventCount: r.f.eventCount, linkDecision: linkByFinding.get(r.f.id)?.decision ?? null, linkScore: linkByFinding.get(r.f.id)?.score ?? null })),
      ...eRows.map((e) => ({ id: `e:${e.id}`, kind: "entity" as const, type: e.type, label: e.type === "user_agent_fp" ? String(e.attributes?.family ?? e.attributes?.sample ?? e.value) : e.value, value: e.value, events: e.events,
        attributes: { ua_class: e.attributes?.ua_class ?? null, ip_class: e.attributes?.ip_class ?? null, org: e.attributes?.org ?? null, prevalence: (e.attributes?.prevalence as any)?.ratio ?? null, hint: e.attributes?.hint ?? null } })),
    ],
    edges,
  };
}

/** Actor swim-lane timeline: events (capped) with actor lane, finding, stage and success, plus gaps > 1 h. */
export async function incidentTimeline(tx: Tx, incidentId: string) {
  const rows = (await tx.execute(sql`
    select se.id, se.event_timestamp, se.source_ip, se.principal, se.user_agent, se.url_path, se.action, se.status, se.http_status, se.http_method,
      se.normalized_event_type, ie.finding_id, r.rule_id, r.mitre, ${SUCCESS_SQL} as succeeded
    from incident_events ie join security_events se on se.id = ie.event_id
      left join findings f on f.id = ie.finding_id left join detection_rules r on r.id = f.rule_id
    where ie.incident_id = ${incidentId}::uuid order by se.event_timestamp, se.id limit ${MAX_TIMELINE_EVENTS + 1}`)) as unknown as Array<Record<string, any>>;
  const truncated = rows.length > MAX_TIMELINE_EVENTS;
  // An event shared by several detections is attached once (under the first); its stage is the furthest stage of any
  // detection that includes it, so it does not depend on attachment order.
  const fs = await tx.select({ eventIds: findings.eventIds, mitre: detectionRules.mitre, ruleId: detectionRules.ruleId }).from(findings)
    .innerJoin(detectionRules, eq(detectionRules.id, findings.ruleId)).where(eq(findings.incidentId, incidentId));
  const best = new Map<string, { stage: Stage | null; ruleId: string }>();
  for (const f of fs) {
    const st = ruleStage(f.mitre as any);
    for (const id of f.eventIds as string[]) {
      const cur = best.get(id);
      if (!cur || stageIndex(st) > stageIndex(cur.stage)) best.set(id, { stage: st, ruleId: f.ruleId });
    }
  }
  const evs = rows.slice(0, MAX_TIMELINE_EVENTS).map((r) => {
    const actor = r.principal ? `principal:${r.principal}` : r.source_ip ? `ip:${r.source_ip}` : r.user_agent ? `ua:${derivedOf({ userAgent: r.user_agent } as DetectableEvent).uaFp}` : "unknown";
    const b = best.get(r.id);
    const stage = b ? b.stage : ruleStage(r.mitre);
    return {
      id: r.id as string, ts: new Date(r.event_timestamp).toISOString(), actor, findingId: r.finding_id as string | null, ruleId: (b?.ruleId ?? r.rule_id) as string | null,
      stage, succeeded: !!r.succeeded, label: r.action ?? (r.http_method && r.url_path ? `${r.http_method} ${r.url_path}` : r.normalized_event_type), status: r.http_status ?? r.status,
    };
  });
  const laneCount = new Map<string, number>();
  for (const e of evs) laneCount.set(e.actor, (laneCount.get(e.actor) ?? 0) + 1);
  const lanes = [...laneCount.entries()].sort((a, b) => {
    const fa = evs.find((e) => e.actor === a[0])!.ts, fb = evs.find((e) => e.actor === b[0])!.ts;
    return fa.localeCompare(fb) || a[0].localeCompare(b[0]);
  });
  const MAX_LANES = 40;
  const shown = new Set(lanes.slice(0, MAX_LANES).map(([k]) => k));
  for (const e of evs) if (!shown.has(e.actor)) e.actor = "other";
  const gaps: Array<{ from: string; to: string; minutes: number }> = [];
  for (let i = 1; i < evs.length; i++) {
    const g = Date.parse(evs[i]!.ts) - Date.parse(evs[i - 1]!.ts);
    if (g > 3_600_000) gaps.push({ from: evs[i - 1]!.ts, to: evs[i]!.ts, minutes: Math.round(g / 60_000) });
  }
  const stages = [...new Set(evs.map((e) => e.stage).filter((s): s is Stage => !!s))].sort((a, b) => stageIndex(a) - stageIndex(b)).map((s) => ({ stage: s, label: STAGE_LABEL[s] }));
  return {
    truncated, events: evs, gaps, stages,
    lanes: [...lanes.slice(0, MAX_LANES).map(([k, n]) => ({ actor: k, events: n })), ...(lanes.length > MAX_LANES ? [{ actor: "other", events: lanes.slice(MAX_LANES).reduce((s, [, n]) => s + n, 0) }] : [])],
  };
}


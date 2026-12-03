/**
 * Campaign intelligence phase 3: cross-entity campaign correlation through the real pipeline, analyst
 * merge / split / reject, dry-run replay, related-incident lookup and isolation.
 */
import { describe, it, expect, beforeAll } from "vitest";
import { and, eq, inArray, sql } from "drizzle-orm";
import type { CanonicalEvent } from "@vigil/core";
import {
  correlationDecisions, detectionRules, findings, incidentEntities, incidentLinks, incidents, jobs, securityKnowledge, withTenant,
} from "@vigil/db";
import { getDb } from "../src/db.js";
import { storeRawPage } from "../src/services/ingestion.js";
import { runDetection } from "../src/services/detection.js";
import { TOOLS } from "../src/services/broker.js";
import { as, ownerDb, resetDb, seedTenant } from "./helpers.js";

const W = 15 * 60_000;
const base = Math.floor((Date.now() - 2 * 3_600_000) / W) * W + 60_000; // inside one aligned 15-minute window
let n = 0;
function agentEvents(ip: string, offset: number, count = 25): CanonicalEvent[] {
  return Array.from({ length: count }, (_, i) => ({
    cloudProvider: "gcp", projectOrAccountReference: "example-project", region: null, sourceType: "gcp_gae_app", sourceName: null,
    eventTimestamp: new Date(base + offset + i * 2000).toISOString(), resourceType: "gae_app", resourceId: "apps/example-project", serviceName: "default",
    severity: null, principal: null, sourceIp: ip, destinationIp: null, action: null, status: "failure", httpStatus: 404, httpMethod: "GET",
    urlPath: `/api/${["users", "orders", "keys"][i % 3]}/${1000 + Math.floor(i / 3)}`, userAgent: "python-httpx/0.27.0 agentkit", traceId: null, requestId: `r${++n}`,
    normalizedEventType: "http.request", categories: ["http.request", "http.not_found"], providerEventId: `p${n}`, normalized: { n },
  }));
}
const tx = <T>(tenantId: string, f: Parameters<typeof withTenant<T>>[2]) => withTenant(getDb(), { tenantId }, f);
const store = (tenantId: string, evs: CanonicalEvent[]) => tx(tenantId, (t) => storeRawPage(t, { tenantId, cloudAccountId: null, logSourceId: null, sourceType: "x" }, evs, (r) => r as CanonicalEvent));
const IPS = Array.from({ length: 8 }, (_, i) => `203.0.113.${20 + i}`);
const detect = (tenantId: string) => runDetection(getDb(), tenantId, { start: new Date(base - 60_000), end: new Date(base + 10 * 60_000) });

let A: Awaited<ReturnType<typeof seedTenant>>, B: Awaited<ReturnType<typeof seedTenant>>;
beforeAll(async () => {
  await resetDb();
  A = await seedTenant("camp-a");
  B = await seedTenant("camp-b");
  const o = await ownerDb();
  await o.db.execute(sql`update tenants set settings = jsonb_set(settings, '{correlation}', '{"mode":"campaign"}') where id = ${A.tenantId}`);
  await o.db.execute(sql`update detection_rules set enabled = true where rule_id = 'VGL-BHV-001' and tenant_id in (${A.tenantId}, ${B.tenantId})`);
  // keep the classic per-IP 404 rule out of the way so each IP yields exactly one finding
  await o.db.execute(sql`update detection_rules set enabled = false where rule_id = 'VGL-HTTP-002'`);
  await o.close();
  for (const [i, ip] of IPS.entries()) { await store(A.tenantId, agentEvents(ip, i * 7000)); await store(B.tenantId, agentEvents(ip, i * 7000)); }
});

describe("campaign mode", () => {
  it("8 rotating IPs with one client and one target list become one campaign incident", async () => {
    await detect(A.tenantId);
    const fs = await tx(A.tenantId, (t) => t.select().from(findings));
    expect(fs).toHaveLength(8);
    const incs = await tx(A.tenantId, (t) => t.select().from(incidents));
    expect(incs).toHaveLength(1);
    expect(incs[0]).toMatchObject({ kind: "campaign", correlationKey: `campaign:${incs[0]!.id}` });
    expect((incs[0]!.campaign as any).finding_count).toBe(8);
    const links = await tx(A.tenantId, (t) => t.select().from(incidentLinks));
    expect(links.filter((l) => l.decision === "founding")).toHaveLength(1);
    const attach = links.filter((l) => l.decision === "attach");
    expect(attach).toHaveLength(7);
    for (const l of attach) {
      expect(l.score!).toBeGreaterThanOrEqual(1);
      expect((l.reasons as any[]).map((r) => r.kind)).toEqual(expect.arrayContaining(["shared_entity", "target_overlap"]));
    }
    const ents = await tx(A.tenantId, (t) => t.execute(sql`select e.type, count(*)::int as n from incident_entities ie join entities e on e.id = ie.entity_id group by e.type`)) as unknown as Array<{ type: string; n: number }>;
    expect(ents.find((x) => x.type === "ip")!.n).toBe(8);
    expect(ents.find((x) => x.type === "netblock")!.n).toBe(1);
    const expanded = await tx(A.tenantId, (t) => t.select().from(jobs).where(sql`payload->>'event' = 'incident.campaign_expanded'`));
    expect(expanded.length).toBe(7);
    const dec = await tx(A.tenantId, (t) => t.select().from(correlationDecisions));
    expect(dec.map((d) => d.action).sort()).toEqual(["attach", "attach", "attach", "attach", "attach", "attach", "attach", "new"]);
  });

  it("legacy mode on identical data still opens one incident per IP", async () => {
    await detect(B.tenantId);
    const incs = await tx(B.tenantId, (t) => t.select().from(incidents));
    expect(incs).toHaveLength(8);
    expect(incs.every((i) => i.kind === "single" && i.correlationKey.startsWith("sourceIp:"))).toBe(true);
    // legacy mode maintains incident_entities and legacy links too
    expect((await tx(B.tenantId, (t) => t.select().from(incidentLinks))).every((l) => l.decision === "legacy")).toBe(true);
    expect((await tx(B.tenantId, (t) => t.select().from(incidentEntities))).length).toBeGreaterThan(0);
  });

  it("replay (dry run) on the legacy tenant proposes the single campaign and writes nothing", async () => {
    const admin = await as("owner@camp-b.test", "pw-owner-123456");
    const before = (await tx(B.tenantId, (t) => t.select().from(incidents))).length;
    const r = await admin.req("POST", "/correlation/replay", { start: new Date(base - 3_600_000).toISOString(), end: new Date(base + 3_600_000).toISOString() });
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ findings: 8, proposed_campaigns: 1, current_incidents: 8, would_merge: 1, mode: "legacy" });
    expect(r.json.clusters[0].actors).toBe(8);
    expect((await tx(B.tenantId, (t) => t.select().from(incidents))).length).toBe(before);
  });

  it("links endpoint explains every finding", async () => {
    const [inc] = await tx(A.tenantId, (t) => t.select().from(incidents));
    const r = await (await as("viewer@camp-a.test", "pw-viewer-123456")).req("GET", `/incidents/${inc!.id}/links`);
    expect(r.status).toBe(200);
    expect(r.json.items).toHaveLength(8);
    expect(r.json.items.every((l: any) => l.active && l.ruleId === "VGL-BHV-001")).toBe(true);
    expect(r.json.decisions.length).toBe(8);
  });

  it("related-incident lookup works through entities", async () => {
    const incs = await tx(B.tenantId, (t) => t.select().from(incidents));
    const res = await tx(B.tenantId, (t) => TOOLS.get_related_incidents!.run({ tx: t, incidentId: incs[0]!.id } as any, { entity_value: "203.0.113.0/24", limit: 20 }));
    expect((res.data as any[]).length).toBe(7);
  });
});

describe("analyst control", () => {
  it("reject a link: viewers cannot; analysts split the finding out and can block the linking entity", async () => {
    const [inc] = await tx(A.tenantId, (t) => t.select().from(incidents));
    const [l] = await tx(A.tenantId, (t) => t.select().from(incidentLinks).where(and(eq(incidentLinks.incidentId, inc!.id), eq(incidentLinks.decision, "attach"))).limit(1));
    const ua = (l!.reasons as any[]).find((r) => r.kind === "shared_entity" && r.entity.type === "user_agent_fp").entity;
    const viewer = await as("viewer@camp-a.test", "pw-viewer-123456");
    expect((await viewer.req("POST", `/incident-links/${l!.id}/reject`, { reason: "not related" })).status).toBe(403);
    const analyst = await as("analyst@camp-a.test", "pw-analyst-123456");
    expect((await analyst.req("POST", `/incident-links/${l!.id}/reject`, { reason: "nope", blockEntity: { type: "principal", value: "x" } })).status).toBe(400);
    const r = await analyst.req("POST", `/incident-links/${l!.id}/reject`, { reason: "This client is our own load-test tool", blockEntity: ua });
    expect(r.status).toBe(200);
    const [moved] = await tx(A.tenantId, (t) => t.select().from(findings).where(eq(findings.id, l!.findingId)));
    expect(moved!.incidentId).toBe(r.json.newIncidentId);
    const [k] = await tx(A.tenantId, (t) => t.select().from(securityKnowledge).where(eq(securityKnowledge.kind, "shared_infrastructure")));
    expect(k).toMatchObject({ key: `user_agent_fp:${ua.value}`, status: "approved" });
    const [old] = await tx(A.tenantId, (t) => t.select().from(incidentLinks).where(eq(incidentLinks.id, l!.id)));
    expect(old!.rejectedAt).not.toBeNull();
    expect((await analyst.req("POST", `/incident-links/${l!.id}/reject`, { reason: "again" })).status).toBe(409);
    const [orig] = await tx(A.tenantId, (t) => t.select().from(incidents).where(eq(incidents.id, inc!.id)));
    expect((orig!.campaign as any).finding_count).toBe(7);
  });

  it("merge: findings move, sources close with merged_into; merged incidents cannot be merged again", async () => {
    const analyst = await as("analyst@camp-b.test", "pw-analyst-123456");
    const incs = await tx(B.tenantId, (t) => t.select().from(incidents).orderBy(incidents.caseNumber));
    const [t0, s1, s2] = incs;
    const r = await analyst.req("POST", `/incidents/${t0!.id}/merge`, { incidentIds: [s1!.id, s2!.id], reason: "Same automated client across IPs" });
    expect(r.status).toBe(200);
    expect((await tx(B.tenantId, (t) => t.select().from(findings).where(eq(findings.incidentId, t0!.id)))).length).toBe(3);
    const srcs = await tx(B.tenantId, (t) => t.select().from(incidents).where(inArray(incidents.id, [s1!.id, s2!.id])));
    expect(srcs.every((s) => s.status === "closed" && s.mergedInto === t0!.id)).toBe(true);
    const [tgt] = await tx(B.tenantId, (t) => t.select().from(incidents).where(eq(incidents.id, t0!.id)));
    expect(tgt!.kind).toBe("campaign");
    expect((await analyst.req("POST", `/incidents/${incs[3]!.id}/merge`, { incidentIds: [s1!.id], reason: "again please" })).status).toBe(400);
    expect((await analyst.req("POST", `/incidents/${t0!.id}/merge`, { incidentIds: [t0!.id], reason: "self merge" })).status).toBe(400);
  });

  it("split: findings leave into a new incident; cannot split everything", async () => {
    const analyst = await as("analyst@camp-b.test", "pw-analyst-123456");
    const [t0] = await tx(B.tenantId, (t) => t.select().from(incidents).orderBy(incidents.caseNumber).limit(1));
    const fs = await tx(B.tenantId, (t) => t.select().from(findings).where(eq(findings.incidentId, t0!.id)));
    expect((await analyst.req("POST", `/incidents/${t0!.id}/split`, { findingIds: fs.map((f) => f.id), reason: "all of them" })).status).toBe(400);
    const r = await analyst.req("POST", `/incidents/${t0!.id}/split`, { findingIds: [fs[0]!.id], reason: "different actor" });
    expect(r.status).toBe(200);
    expect((await tx(B.tenantId, (t) => t.select().from(findings).where(eq(findings.incidentId, r.json.incidentId)))).length).toBe(1);
    const dec = await tx(B.tenantId, (t) => t.select().from(correlationDecisions).where(eq(correlationDecisions.action, "split")));
    expect(dec).toHaveLength(1);
  });

  it("app role cannot rewrite decision history", async () => {
    await expect(tx(A.tenantId, (t) => t.execute(sql`update correlation_decisions set reason = 'x'`))).rejects.toMatchObject({ cause: { code: "42501" } });
  });

  it("isolation", async () => {
    const aLinks = await tx(A.tenantId, (t) => t.select().from(incidentLinks));
    const bLinks = await tx(B.tenantId, (t) => t.select().from(incidentLinks));
    expect(aLinks.some((l) => bLinks.some((m) => m.id === l.id))).toBe(false);
    expect(aLinks.every((l) => l.tenantId === A.tenantId)).toBe(true);
  });
});

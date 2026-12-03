/**
 * Campaign intelligence phase 4: the demo campaign end to end — one incident across rotating IPs and a cloud
 * identity, kill-chain stage with severity floor and alert, summary / graph / timeline read models.
 */
import { describe, it, expect, beforeAll } from "vitest";
import { sql } from "drizzle-orm";
import { buildDemoCampaign, DEMO_CAMPAIGN_IPS, DEMO_CAMPAIGN_PRINCIPAL, normalizeGcpEntry } from "@vigil/core";
import { incidents, jobs, withTenant } from "@vigil/db";
import { getDb } from "../src/db.js";
import { storeRawPage } from "../src/services/ingestion.js";
import { runDetection } from "../src/services/detection.js";
import { as, ownerDb, resetDb, seedTenant } from "./helpers.js";

const base = new Date(Date.now() - 3 * 3_600_000);
const raw = buildDemoCampaign(base);
const h = Math.floor(base.getTime() / 3_600_000) * 3_600_000;
let T: Awaited<ReturnType<typeof seedTenant>>;
let incId: string;

beforeAll(async () => {
  await resetDb();
  T = await seedTenant("recon");
  const o = await ownerDb();
  await o.db.execute(sql`update tenants set settings = jsonb_set(settings, '{correlation}', '{"mode":"campaign"}') where id = ${T.tenantId}`);
  await o.db.execute(sql`update detection_rules set enabled = true where rule_id like 'VGL-BHV-%' and tenant_id = ${T.tenantId}`);
  await o.close();
  await withTenant(getDb(), { tenantId: T.tenantId }, (tx) => storeRawPage(tx, { tenantId: T.tenantId, cloudAccountId: null, logSourceId: null, sourceType: "gcp" }, raw,
    (r: any) => normalizeGcpEntry(r, { projectId: "example-project", sourceType: String(r.logName).includes("cloudaudit") ? "gcp_audit_admin_activity" : "gcp_gae_app" })));
  await runDetection(getDb(), T.tenantId, { start: new Date(h), end: new Date(h + 3_600_000) });
});

describe("demo campaign", () => {
  it("is one campaign incident spanning every IP and the cloud identity", async () => {
    const rows = await withTenant(getDb(), { tenantId: T.tenantId }, (tx) => tx.select().from(incidents));
    const campaigns = rows.filter((r) => r.kind === "campaign");
    expect(campaigns).toHaveLength(1);
    incId = campaigns[0]!.id;
    const s = await (await as("viewer@recon.test", "pw-viewer-123456")).req("GET", `/incidents/${incId}/campaign`);
    expect(s.status).toBe(200);
    expect(s.json.summary.actors).toMatchObject({ ips: 8, principals: 1 });
    expect(s.json.summary.rules).toEqual(expect.arrayContaining(["VGL-BHV-001", "VGL-BHV-005", "VGL-BHV-006"]));
    expect(s.json.summary.events.succeeded).toBeGreaterThan(0);
    expect(s.json.summary.events.failed_or_denied).toBeGreaterThan(0);
  });

  it("reaches the discovery stage, which raises severity to at least high and alerts once", async () => {
    const [inc] = await withTenant(getDb(), { tenantId: T.tenantId }, (tx) => tx.select().from(incidents).where(sql`id = ${incId}`));
    expect(inc!.stage).toBe("discovery");
    expect(inc!.attemptedStage).toBe("discovery");
    expect(["high", "critical"]).toContain(inc!.severity);
    const alerts = await withTenant(getDb(), { tenantId: T.tenantId }, (tx) => tx.select().from(jobs).where(sql`payload->>'event' = 'incident.stage_advanced' and payload->>'incidentId' = ${incId}`));
    expect(alerts.length).toBe(1);
    expect((alerts[0]!.payload as any).dedupe).toBe("discovery");
  });

  it("graph: detections linked to IPs, the identity and endpoints; link reasons marked", async () => {
    const g = (await (await as("viewer@recon.test", "pw-viewer-123456")).req("GET", `/incidents/${incId}/graph`)).json;
    const ents = g.nodes.filter((n: any) => n.kind === "entity");
    expect(ents.filter((n: any) => n.type === "ip").map((n: any) => n.value).sort()).toEqual([...DEMO_CAMPAIGN_IPS].sort());
    expect(ents.some((n: any) => n.type === "principal" && n.value === DEMO_CAMPAIGN_PRINCIPAL)).toBe(true);
    expect(ents.some((n: any) => n.type === "path_template" && n.value === "/api/v1/accounts/{int}")).toBe(true);
    expect(g.edges.some((e: any) => e.linking)).toBe(true);
    expect(g.edges.some((e: any) => e.kind === "in_netblock")).toBe(true);
    const ids = new Set(g.nodes.map((n: any) => n.id));
    expect(g.edges.every((e: any) => ids.has(e.from) && ids.has(e.to))).toBe(true);
    expect(g.truncated).toBe(false);
  });

  it("timeline: lanes per actor in first-seen order, stages and success flags", async () => {
    const t = (await (await as("viewer@recon.test", "pw-viewer-123456")).req("GET", `/incidents/${incId}/timeline`)).json;
    expect(t.lanes[0].actor).toBe(`ip:${DEMO_CAMPAIGN_IPS[0]}`);
    expect(t.lanes.some((l: any) => l.actor === `principal:${DEMO_CAMPAIGN_PRINCIPAL}`)).toBe(true);
    expect(t.stages.map((s: any) => s.stage)).toEqual(expect.arrayContaining(["reconnaissance", "discovery"]));
    expect(t.events.some((e: any) => e.succeeded) && t.events.some((e: any) => !e.succeeded)).toBe(true);
    for (let i = 1; i < t.events.length; i++) expect(t.events[i].ts >= t.events[i - 1].ts).toBe(true);
  });

  it("list shows kind, stage and actor count; kind filter works", async () => {
    const c = await as("viewer@recon.test", "pw-viewer-123456");
    const all = (await c.req("GET", "/incidents?kind=campaign")).json.items;
    expect(all).toHaveLength(1);
    expect(all[0]).toMatchObject({ kind: "campaign", stage: "discovery", actorCount: 9 });
    expect(all[0].campaign).toBeUndefined();
    expect((await c.req("GET", "/incidents?kind=single")).json.items.every((i: any) => i.kind === "single")).toBe(true);
  });

  it("read models 404 for unknown incidents", async () => {
    const c = await as("viewer@recon.test", "pw-viewer-123456");
    for (const p of ["campaign", "graph", "timeline"]) expect((await c.req("GET", `/incidents/00000000-0000-4000-8000-000000000000/${p}`)).status).toBe(404);
  });
});

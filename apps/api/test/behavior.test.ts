/**
 * Campaign intelligence phase 2: behaviour rules through the real detection path — seed sync, lookback to whole
 * windows, findings + incidents, observations, baselines and tenant isolation.
 */
import { describe, it, expect, beforeAll } from "vitest";
import { and, eq, like, sql } from "drizzle-orm";
import { buildBehaviorScenarios, behaviorScope, BEHAVIOR_SEED_RULES, type CanonicalEvent, type DetectableEvent } from "@vigil/core";
import { auditLogs, behaviorBaselines, behaviorObservations, detectionRules, findings, incidents, withTenant } from "@vigil/db";
import { getDb } from "../src/db.js";
import { storeRawPage } from "../src/services/ingestion.js";
import { runDetection } from "../src/services/detection.js";
import { behaviorContext, computeBaselines } from "../src/services/behavior.js";
import { syncAllSeedRules } from "../src/worker.js";
import { ownerDb, resetDb, seedTenant } from "./helpers.js";

const day = new Date(Date.now() - 86_400_000);
const scenarios = buildBehaviorScenarios(day);
const sc = (id: string) => scenarios.find((s) => s.id === id)!;
const toCanonical = ({ id, ...e }: DetectableEvent): CanonicalEvent => ({ ...e, categories: (e.categories ?? []) as CanonicalEvent["categories"], providerEventId: id });
const store = (tenantId: string, evs: DetectableEvent[]) =>
  withTenant(getDb(), { tenantId }, (tx) => storeRawPage(tx, { tenantId, cloudAccountId: null, logSourceId: null, sourceType: "x" }, evs.map(toCanonical), (r) => r as CanonicalEvent));
const tx = <T>(tenantId: string, f: Parameters<typeof withTenant<T>>[2]) => withTenant(getDb(), { tenantId }, f);
const enable = (tenantId: string, ruleId: string) => tx(tenantId, (t) => t.update(detectionRules).set({ enabled: true }).where(eq(detectionRules.ruleId, ruleId)));

let A: string, B: string;
beforeAll(async () => {
  await resetDb();
  A = (await seedTenant("bhv-a")).tenantId;
  B = (await seedTenant("bhv-b")).tenantId;
});

describe("seed content", () => {
  it("new tenants get the behaviour rules, disabled", async () => {
    const rows = await tx(A, (t) => t.select().from(detectionRules).where(like(detectionRules.ruleId, "VGL-BHV-%")));
    expect(rows.map((r) => r.ruleId).sort()).toEqual(BEHAVIOR_SEED_RULES.map((r) => r.ruleId).sort());
    expect(rows.every((r) => !r.enabled)).toBe(true);
  });
  it("sync adds missing seed rules to existing tenants without touching edited ones", async () => {
    const o = await ownerDb();
    await o.db.execute(sql`delete from detection_rules where tenant_id = ${B} and rule_id like 'VGL-BHV-%'`);
    await o.db.execute(sql`update detection_rules set enabled = false where tenant_id = ${B} and rule_id = 'VGL-AUTH-001'`);
    await o.close();
    await syncAllSeedRules(getDb());
    const rows = await tx(B, (t) => t.select().from(detectionRules));
    expect(rows.filter((r) => r.ruleId.startsWith("VGL-BHV-"))).toHaveLength(7);
    expect(rows.find((r) => r.ruleId === "VGL-AUTH-001")!.enabled).toBe(false);
    const log = await tx(B, (t) => t.select().from(auditLogs).where(eq(auditLogs.action, "rules.seed_added")));
    expect((log[0]!.details as any).rule_ids).toHaveLength(7);
    await syncAllSeedRules(getDb()); // idempotent
    expect((await tx(B, (t) => t.select().from(auditLogs).where(eq(auditLogs.action, "rules.seed_added")))).length).toBe(1);
  });
});

describe("behaviour detection end to end", () => {
  const enumEvs = sc("bhv-agent-enumeration").events;
  const last = Date.parse(enumEvs[enumEvs.length - 1]!.eventTimestamp);

  it("disabled behaviour rules produce nothing", async () => {
    await store(A, enumEvs);
    const r = await runDetection(getDb(), A, { start: new Date(last - 60_000), end: new Date(last + 1000) });
    const f = await tx(A, (t) => t.select().from(findings));
    expect(f).toEqual([]);
    expect(r.hits).toBe(0);
  });

  it("enabled: a run starting mid-window still sees the whole actor window (lookback) and opens an incident", async () => {
    await enable(A, "VGL-BHV-001");
    const r = await runDetection(getDb(), A, { start: new Date(last - 60_000), end: new Date(last + 1000) });
    expect(r.events).toBeLessThan(60); // the run's own range
    const [f] = await tx(A, (t) => t.select().from(findings));
    expect(f!.eventCount).toBe(60);
    expect(f!.groupKey).toEqual({ sourceIp: "203.0.113.50" });
    expect(f!.details).toMatchObject({ kind: "behavior", features: { enumeration_score: 1 }, matched: 3 });
    const [inc] = await tx(A, (t) => t.select().from(incidents));
    expect(inc!.correlationKey).toBe("sourceIp:203.0.113.50");
    const [log] = await tx(A, (t) => t.select().from(auditLogs).where(eq(auditLogs.action, "detection.run")).orderBy(sql`id desc`).limit(1));
    expect((log!.details as any).lookback_events).toBeGreaterThan(0);
    expect((log!.details as any).behavior_observations).toBeGreaterThan(0);
  });

  it("re-running is idempotent (same finding, details refreshed)", async () => {
    await runDetection(getDb(), A, { start: new Date(last - 10 * 60_000), end: new Date(last + 1000) });
    const all = await tx(A, (t) => t.select().from(findings));
    // the wider range now also trips the classic 404-burst rule; the behaviour finding is still a single row
    expect(all.filter((f) => (f.details as any).kind === "behavior")).toHaveLength(1);
    expect(new Set(all.map((f) => f.incidentId)).size).toBe(1); // both correlate onto the same source-IP incident
  });

  it("benign trap through the same path: no finding", async () => {
    await enable(A, "VGL-BHV-002");
    const trap = sc("bhv-trap-sdk-backoff").events;
    await store(A, trap);
    const t0 = Date.parse(trap[0]!.eventTimestamp), t1 = Date.parse(trap[trap.length - 1]!.eventTimestamp);
    await runDetection(getDb(), A, { start: new Date(t0), end: new Date(t1 + 1000) });
    const f = await tx(A, (t) => t.select().from(findings));
    expect(f.map((x) => (x.details as any).kind === "behavior" && x.groupKey)).not.toContainEqual({ sourceIp: "198.51.100.30" });
  });
});

describe("observations and baselines", () => {
  it("observations are stored hashed and sampled; baselines computed with median/MAD", async () => {
    const obs = await tx(A, (t) => t.select().from(behaviorObservations));
    expect(obs.length).toBeGreaterThan(0);
    expect(obs.every((o) => /^[0-9a-f]{24}$/.test(o.actorHash) && !o.actorHash.includes("203.0.113"))).toBe(true);
    const scope = behaviorScope({ actor: "sourceIp", windowMinutes: 15, where: { field: "normalizedEventType", op: "eq", value: "http.request" } });
    // synthetic history: 60 windows with rate 2..61
    const base = Date.now() - 3 * 86_400_000;
    await tx(A, (t) => t.insert(behaviorObservations).values(Array.from({ length: 60 }, (_, i) => ({ tenantId: A, scope, feature: "request_rate_per_min", windowStart: new Date(base + i * 900_000), actorHash: `h${i}`, value: i + 2 }))));
    await tx(A, (t) => t.insert(behaviorObservations).values({ tenantId: A, scope, feature: "request_rate_per_min", windowStart: new Date(Date.now() - 30 * 86_400_000), actorHash: "old", value: 1e6 }));
    const r = await tx(A, (t) => computeBaselines(t, A));
    expect(r.pruned).toBe(1);
    const [b] = await tx(A, (t) => t.select().from(behaviorBaselines).where(and(eq(behaviorBaselines.scope, scope), eq(behaviorBaselines.feature, "request_rate_per_min"))));
    expect(b!.samples).toBeGreaterThanOrEqual(60);
    expect(b!.median).toBeGreaterThan(25);
    expect(b!.median).toBeLessThan(40);
    const ctx = await tx(A, (t) => behaviorContext(t, sc("bhv-agent-enumeration").events));
    expect(ctx.baselines!(scope, "request_rate_per_min")).toMatchObject({ samples: b!.samples });
    expect(ctx.templateFirstSeen!("/api/users/{int}")).toBeTypeOf("number");
  });

  it("tenant isolation", async () => {
    expect(await tx(B, (t) => t.select().from(behaviorObservations))).toEqual([]);
    expect(await tx(B, (t) => t.select().from(behaviorBaselines))).toEqual([]);
  });

  it("baselines whose observations aged out are dropped", async () => {
    const o = await ownerDb();
    await o.db.execute(sql`update behavior_observations set window_start = now() - interval '30 days' where tenant_id = ${A}`);
    await o.close();
    await tx(A, (t) => computeBaselines(t, A));
    expect(await tx(A, (t) => t.select().from(behaviorBaselines))).toEqual([]);
  });
});

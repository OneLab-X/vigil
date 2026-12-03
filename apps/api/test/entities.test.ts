/**
 * Campaign intelligence phase 1: entities are derived at ingestion, linked to events, counted once, isolated per
 * tenant, backfillable and scored for prevalence.
 */
import { describe, it, expect, beforeAll } from "vitest";
import { and, eq, sql } from "drizzle-orm";
import { RangeIpIntel, parseIpToAsnTsv, type CanonicalEvent } from "@vigil/core";
import { entities, eventEntities, securityEvents, withTenant } from "@vigil/db";
import { getDb } from "../src/db.js";
import { storeRawPage } from "../src/services/ingestion.js";
import { backfillEntities, computePrevalence, setIpIntel } from "../src/services/entities.js";
import { ownerDb, resetDb, seedTenant } from "./helpers.js";

const now = Date.now();
function ev(i: number, o: Partial<CanonicalEvent> = {}): CanonicalEvent {
  return {
    cloudProvider: "gcp", projectOrAccountReference: "example-project", region: null, sourceType: "gcp_gae_app", sourceName: null,
    eventTimestamp: new Date(now - 3600_000 + i * 1000).toISOString(), resourceType: "gae_app", resourceId: "apps/example", serviceName: null,
    severity: null, principal: null, sourceIp: `203.0.113.${(((i % 8) + 8) % 8) + 1}`, destinationIp: null, action: `GET /api/users/${1000 + i}`,
    status: "failure", httpStatus: 404, httpMethod: "GET", urlPath: `/api/users/${1000 + i}`, userAgent: "python-requests/2.31.0",
    traceId: null, requestId: `req-${i}`, normalizedEventType: "http.request", categories: ["http.request"], providerEventId: `p-${i}`,
    normalized: { i }, ...o,
  };
}
const store = (tenantId: string, evs: CanonicalEvent[]) =>
  withTenant(getDb(), { tenantId }, (tx) => storeRawPage(tx, { tenantId, cloudAccountId: null, logSourceId: null, sourceType: "gcp_gae_app" }, evs, (r) => r as CanonicalEvent));
const entityRows = (tenantId: string) => withTenant(getDb(), { tenantId }, (tx) => tx.select().from(entities));

let A: string, B: string;
beforeAll(async () => {
  await resetDb();
  A = (await seedTenant("ent-a")).tenantId;
  B = (await seedTenant("ent-b")).tenantId;
  setIpIntel(new RangeIpIntel("test-dataset", parseIpToAsnTsv("203.0.113.0\t203.0.113.255\t64500\tZZ\tEXAMPLE-HOSTING")));
});

describe("entity extraction at ingestion", () => {
  it("creates typed entities and links for 40 rotating-IP enumeration requests", async () => {
    const evs = Array.from({ length: 40 }, (_, i) => ev(i));
    const r = await store(A, evs);
    expect(r.inserted).toBe(40);
    const rows = await entityRows(A);
    const of = (t: string) => rows.filter((e) => e.type === t);
    expect(of("ip")).toHaveLength(8);
    expect(of("netblock").map((e) => e.value)).toEqual(["203.0.113.0/24"]);
    expect(of("netblock")[0]!.eventCount).toBe(40);
    expect(of("asn")[0]).toMatchObject({ value: "AS64500", attributes: expect.objectContaining({ org: "EXAMPLE-HOSTING", source: "test-dataset" }) });
    expect(of("path_template").map((e) => e.value)).toEqual(["/api/users/{int}"]);
    expect(of("user_agent_fp")).toHaveLength(1);
    expect((of("user_agent_fp")[0]!.attributes as any).ua_class).toBe("script");
    const links = await withTenant(getDb(), { tenantId: A }, (tx) => tx.select({ n: sql<number>`count(*)::int` }).from(eventEntities));
    // linked per event: ip, user_agent_fp, path_template, resource = 4 (netblock/asn/account are derived)
    expect(links[0]!.n).toBe(40 * 4);
    expect(of("ip")[0]!.attributes).toMatchObject({ netblock: "203.0.113.0/24", asn: "AS64500" });
    expect(of("account")[0]!.eventCount).toBe(40);
  });

  it("re-ingesting the same page does not double count", async () => {
    const r = await store(A, Array.from({ length: 40 }, (_, i) => ev(i)));
    expect(r.inserted).toBe(0);
    const nb = (await entityRows(A)).find((e) => e.type === "netblock")!;
    expect(nb.eventCount).toBe(40);
  });

  it("first/last seen widen with out-of-order events", async () => {
    await store(A, [ev(-500, { providerEventId: "late", requestId: "late" })]);
    const tpl = (await entityRows(A)).find((e) => e.type === "path_template")!;
    expect(tpl.firstSeen.getTime()).toBe(now - 3600_000 - 500_000);
    expect(tpl.eventCount).toBe(41);
  });

  it("tenant isolation: B sees none of A's entities or links", async () => {
    expect(await entityRows(B)).toEqual([]);
    const links = await withTenant(getDb(), { tenantId: B }, (tx) => tx.select().from(eventEntities));
    expect(links).toEqual([]);
    // and the same value in B is a separate row
    await store(B, [ev(1)]);
    const bIp = (await entityRows(B)).filter((e) => e.type === "ip");
    expect(bIp).toHaveLength(1);
    expect(bIp[0]!.eventCount).toBe(1);
  });

  it("app role cannot update event_entities (associations are immutable)", async () => {
    await expect(withTenant(getDb(), { tenantId: A }, (tx) => tx.execute(sql`update event_entities set role = 'context' where tenant_id = ${A}`))).rejects.toMatchObject({ cause: { code: "42501" } });
  });
});

describe("backfill", () => {
  it("re-derives entities for events stored without them, idempotently", async () => {
    const owner = await ownerDb();
    const before = await withTenant(getDb(), { tenantId: A }, (tx) => tx.select({ n: sql<number>`count(*)::int` }).from(eventEntities));
    await owner.db.execute(sql`delete from event_entities where tenant_id = ${A}`);
    await owner.db.execute(sql`delete from entities where tenant_id = ${A}`);
    await owner.close();
    const r1 = await backfillEntities(getDb(), A, { batch: 7 });
    expect(r1.events).toBe(41);
    const after = await withTenant(getDb(), { tenantId: A }, (tx) => tx.select({ n: sql<number>`count(*)::int` }).from(eventEntities));
    expect(after[0]!.n).toBe(before[0]!.n);
    expect((await entityRows(A)).find((e) => e.type === "netblock")!.eventCount).toBe(41);
    const r2 = await backfillEntities(getDb(), A);
    expect(r2.events).toBe(0);
    expect((await entityRows(A)).find((e) => e.type === "netblock")!.eventCount).toBe(41);
  });
});

describe("prevalence", () => {
  it("cold tenant: ratio null", async () => {
    const r = await withTenant(getDb(), { tenantId: A }, (tx) => computePrevalence(tx, A));
    expect(r.totalActors).toBe(8);
    const ua = (await entityRows(A)).find((e) => e.type === "user_agent_fp")!;
    expect((ua.attributes as any).prevalence).toMatchObject({ distinct_actors: 8, total_actors: 8, ratio: null, state: "cold" });
  });

  it("warm tenant: a UA shared by everyone is common, a principal's own IP is rare", async () => {
    const evs: CanonicalEvent[] = [];
    for (let u = 0; u < 30; u++) {
      evs.push(ev(2000 + u, { principal: `user${u}@example.com`, sourceIp: `198.51.100.${u + 1}`, userAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", providerEventId: `w-${u}`, requestId: `w-${u}` }));
    }
    await store(B, evs);
    await withTenant(getDb(), { tenantId: B }, (tx) => computePrevalence(tx, B));
    const rows = await entityRows(B);
    const ff = rows.find((e) => e.type === "user_agent_fp" && (e.attributes as any).family === "firefox")!;
    expect((ff.attributes as any).prevalence).toMatchObject({ state: "ok", distinct_actors: 30 });
    expect((ff.attributes as any).prevalence.ratio).toBeGreaterThan(0.9);
    const ip = rows.find((e) => e.type === "ip" && e.value === "198.51.100.5")!;
    expect((ip.attributes as any).prevalence.ratio).toBeLessThan(0.05);
    // derived netblock shared by all 30 actors gets prevalence through the ip entities
    const nb = rows.find((e) => e.type === "netblock" && e.value === "198.51.100.0/24")!;
    expect((nb.attributes as any).prevalence).toMatchObject({ state: "ok", distinct_actors: 30 });
  });

  it("new ingestion keeps computed prevalence", async () => {
    await store(B, [ev(3000, { principal: "user1@example.com", sourceIp: "198.51.100.2", userAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", providerEventId: "k", requestId: "k" })]);
    const ff = (await entityRows(B)).find((e) => e.type === "user_agent_fp" && (e.attributes as any).family === "firefox")!;
    expect((ff.attributes as any).prevalence).toBeTruthy();
  });
});

describe("retention", () => {
  it("purges orphaned, expired entities with their events", async () => {
    const owner = await ownerDb();
    await owner.db.execute(sql`update security_events set event_timestamp = now() - interval '400 days' where tenant_id = ${B}`);
    await owner.db.execute(sql`update entities set last_seen = now() - interval '400 days' where tenant_id = ${B}`);
    await owner.close();
    await withTenant(getDb(), { tenantId: B }, (tx) => tx.execute(sql`select vigil_purge_expired_events(${B}::uuid, 90)`));
    expect(await entityRows(B)).toEqual([]);
    const evs = await withTenant(getDb(), { tenantId: B }, (tx) => tx.select().from(securityEvents).where(and(eq(securityEvents.tenantId, B))));
    expect(evs).toEqual([]);
    expect((await entityRows(A)).length).toBeGreaterThan(0);
  });
});

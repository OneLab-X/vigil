import { and, asc, gt, gte, or, eq, sql } from "drizzle-orm";
import {
  ENTITY_EXTRACTOR_VERSION, PREVALENCE_MIN_ACTORS, PREVALENCE_WINDOW_DAYS, extractEntities, loadIpToAsnTsv,
  type CanonicalEvent, type EntityRef, type IpIntelProvider,
} from "@vigil/core";
import { securityEvents, withTenant, type Db, type Tx } from "@vigil/db";
import { env } from "../env.js";
import { audit } from "../lib/audit.js";

// ---------- offline IP intelligence (optional, operator-mounted dataset) ----------
let intel: IpIntelProvider | null | undefined;

/** Lazily load the IP→ASN dataset named by VIGIL_IPINTEL_PATH. Missing/broken dataset ⇒ null (ASN fields stay null). */
export function ipIntel(): IpIntelProvider | null {
  if (intel !== undefined) return intel;
  intel = null;
  if (!env.ipIntelPath) return intel;
  try {
    const t0 = Date.now();
    const p = loadIpToAsnTsv(env.ipIntelPath);
    intel = p;
    console.log(JSON.stringify({ level: "info", msg: "ip intel loaded", source: p.source, ranges: p.size, ms: Date.now() - t0 }));
  } catch (e) {
    console.error(JSON.stringify({ level: "warn", msg: "ip intel dataset unavailable; ASN enrichment disabled", err: (e as Error).message }));
  }
  return intel;
}
/** Test hook. */
export function setIpIntel(p: IpIntelProvider | null | undefined) { intel = p; }

// ---------- recording ----------
export interface EventEntities { eventId: string; eventTimestamp: Date; refs: EntityRef[] }

const CHUNK = 2000;

/**
 * Upsert entities and event↔entity links for freshly inserted events. Derived entities (`link: false`: netblock,
 * asn, account) are counted but not linked per event — they are reachable through the ip entity's attributes or the
 * event row, which keeps link volume (the dominant ingestion cost) to the direct observables (same transaction as the event insert, so
 * an event never exists without its entities). Keys are processed in sorted order so concurrent ingestion jobs
 * of one tenant lock entity rows in the same order (no deadlocks).
 */
export async function recordEntities(tx: Tx, tenantId: string, items: EventEntities[]): Promise<{ entities: number; links: number }> {
  if (!items.length) return { entities: 0, links: 0 };
  const agg = new Map<string, { type: string; value: string; first: Date; last: Date; count: number; attributes: Record<string, unknown> }>();
  for (const it of items) {
    const counted = new Set<string>();
    for (const r of it.refs) {
      const k = `${r.type}\u0000${r.value}`;
      const a = agg.get(k);
      const inc = counted.has(k) ? 0 : 1; // same entity in two roles on one event counts once
      counted.add(k);
      if (!a) agg.set(k, { type: r.type, value: r.value, first: it.eventTimestamp, last: it.eventTimestamp, count: inc, attributes: { ...(r.attributes ?? {}) } });
      else {
        if (it.eventTimestamp < a.first) a.first = it.eventTimestamp;
        if (it.eventTimestamp > a.last) { a.last = it.eventTimestamp; Object.assign(a.attributes, r.attributes ?? {}); }
        a.count += inc;
      }
    }
  }
  const keys = [...agg.keys()].sort();
  const ids = new Map<string, string>();
  // One statement per chunk via unnest(): far fewer bind parameters and round trips than multi-row VALUES.
  for (let i = 0; i < keys.length; i += CHUNK) {
    const part = keys.slice(i, i + CHUNK).map((k) => agg.get(k)!);
    const out = (await tx.execute(sql`
      insert into entities as en (tenant_id, type, value, first_seen, last_seen, event_count, attributes, extractor_version)
      select ${tenantId}::uuid, t.type, t.value, t.first_seen, t.last_seen, t.event_count, t.attributes, ${ENTITY_EXTRACTOR_VERSION}::int
      from unnest(${pgArr(part.map((a) => a.type))}::text[], ${pgArr(part.map((a) => a.value))}::text[],
                  ${pgArr(part.map((a) => a.first.toISOString()))}::timestamptz[], ${pgArr(part.map((a) => a.last.toISOString()))}::timestamptz[],
                  ${pgArr(part.map((a) => String(a.count)))}::bigint[], ${pgArr(part.map((a) => JSON.stringify(a.attributes)))}::jsonb[])
        as t(type, value, first_seen, last_seen, event_count, attributes)
      on conflict (tenant_id, type, value) do update set
        first_seen = least(en.first_seen, excluded.first_seen),
        last_seen = greatest(en.last_seen, excluded.last_seen),
        event_count = en.event_count + excluded.event_count,
        -- newer descriptive attributes win, but values computed by jobs (prevalence) are kept
        attributes = en.attributes || (excluded.attributes - 'prevalence'),
        updated_at = now()
      returning id, type, value`)) as unknown as Array<{ id: string; type: string; value: string }>;
    for (const r of out) ids.set(`${r.type}\u0000${r.value}`, r.id);
  }
  const ev: string[] = [], en: string[] = [], ro: string[] = [], ts: string[] = [];
  for (const it of items) {
    const iso = it.eventTimestamp.toISOString();
    for (const r of it.refs) {
      if (r.link === false) continue;
      const entityId = ids.get(`${r.type}\u0000${r.value}`);
      if (entityId) { ev.push(it.eventId); en.push(entityId); ro.push(r.role); ts.push(iso); }
    }
  }
  const LINK_CHUNK = 5000;
  for (let i = 0; i < ev.length; i += LINK_CHUNK) {
    const j = i + LINK_CHUNK;
    await tx.execute(sql`
      insert into event_entities (tenant_id, event_id, entity_id, role, event_timestamp)
      select ${tenantId}::uuid, t.event_id, t.entity_id, t.role, t.ts
      from unnest(${pgArr(ev.slice(i, j))}::uuid[], ${pgArr(en.slice(i, j))}::uuid[], ${pgArr(ro.slice(i, j))}::text[], ${pgArr(ts.slice(i, j))}::timestamptz[])
        as t(event_id, entity_id, role, ts)
      on conflict do nothing`);
  }
  return { entities: ids.size, links: ev.length };
}

/** Postgres array literal for a text-ish array parameter (cast at the call site). */
function pgArr(xs: string[]): string {
  return `{${xs.map((x) => `"${x.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`).join(",")}}`;
}

export const extractForEvent = (ev: CanonicalEvent) => extractEntities(ev, { intel: ipIntel() });

// ---------- backfill ----------
type EventRow = typeof securityEvents.$inferSelect;

function rowToCanonical(e: EventRow): CanonicalEvent {
  return {
    cloudProvider: e.cloudProvider, projectOrAccountReference: e.projectOrAccountReference, region: e.region, sourceType: e.sourceType,
    sourceName: e.sourceName, eventTimestamp: e.eventTimestamp.toISOString(), resourceType: e.resourceType, resourceId: e.resourceId,
    serviceName: e.serviceName, severity: e.severity, principal: e.principal, sourceIp: e.sourceIp, destinationIp: e.destinationIp,
    action: e.action, status: e.status, httpStatus: e.httpStatus, httpMethod: e.httpMethod, urlPath: e.urlPath, userAgent: e.userAgent,
    traceId: e.traceId, requestId: e.requestId, normalizedEventType: e.normalizedEventType, categories: e.categories as CanonicalEvent["categories"],
    providerEventId: null, normalized: e.normalizedPayload as Record<string, unknown>,
  };
}

/**
 * Derive entities for already-stored events that have none (events ingested before migration 0010). Keyset-paged on
 * (event_timestamp, id); each page commits on its own. Idempotent: links use ON CONFLICT DO NOTHING and only events
 * without any link are counted, so re-running never double-counts.
 */
export async function backfillEntities(db: Db, tenantId: string, opts: { since?: Date; batch?: number } = {}) {
  const batch = Math.min(Math.max(opts.batch ?? 1000, 1), 5000);
  let cursor: { ts: Date; id: string } | null = null;
  const totals = { events: 0, entities: 0, links: 0 };
  for (;;) {
    const page: { scanned: number; last: { ts: Date; id: string } | null } = await withTenant(db, { tenantId }, async (tx) => {
      const conds = [sql`not exists (select 1 from event_entities ee where ee.event_id = ${securityEvents.id})`];
      if (opts.since) conds.push(gte(securityEvents.eventTimestamp, opts.since));
      if (cursor) conds.push(or(gt(securityEvents.eventTimestamp, cursor.ts), and(eq(securityEvents.eventTimestamp, cursor.ts), gt(securityEvents.id, cursor.id)))!);
      const rows = await tx.select().from(securityEvents).where(and(...conds)).orderBy(asc(securityEvents.eventTimestamp), asc(securityEvents.id)).limit(batch);
      if (!rows.length) return { scanned: 0, last: null };
      const r = await recordEntities(tx, tenantId, rows.map((e) => ({ eventId: e.id, eventTimestamp: e.eventTimestamp, refs: extractForEvent(rowToCanonical(e)) })));
      totals.events += rows.length; totals.entities += r.entities; totals.links += r.links;
      const last = rows[rows.length - 1]!;
      return { scanned: rows.length, last: { ts: last.eventTimestamp, id: last.id } };
    });
    if (!page.scanned || !page.last) break;
    cursor = page.last;
    if (page.scanned < batch) break;
  }
  await withTenant(db, { tenantId }, (tx) => audit(tx, { tenantId, actorType: "system", actorId: "entity-backfill", action: "entities.backfill", targetType: "tenant", targetId: tenantId, details: { ...totals, since: opts.since?.toISOString() ?? null } }));
  return totals;
}

// ---------- prevalence ----------
/**
 * Share of distinct actors (principal, else source IP) seen with each entity over the last PREVALENCE_WINDOW_DAYS.
 * Stored as entities.attributes.prevalence. Below PREVALENCE_MIN_ACTORS the tenant is "cold" and ratio is null.
 */
export async function computePrevalence(tx: Tx, tenantId: string): Promise<{ entities: number; totalActors: number }> {
  const r = (await tx.execute(sql`
    with win as (
      select ee.event_id, ee.entity_id, ee.role from event_entities ee
      where ee.tenant_id = ${tenantId}::uuid and ee.event_timestamp > now() - make_interval(days => ${PREVALENCE_WINDOW_DAYS}::int)
    ),
    actor as (
      select w.event_id,
        coalesce(max(case when e.type = 'principal' then e.id::text end), max(case when e.type = 'ip' then e.id::text end)) as actor
      from win w join entities e on e.id = w.entity_id
      where w.role = 'actor' and e.type in ('principal', 'ip')
      group by w.event_id
    ),
    total as (select count(distinct actor)::int as n from actor),
    per as (
      select w.entity_id, count(distinct a.actor)::int as d from win w join actor a on a.event_id = w.event_id group by w.entity_id
      union all
      -- derived entities (netblock, asn) are reached through the ip entity of each event
      select d.id, count(distinct a.actor)::int from win w
        join entities ip on ip.id = w.entity_id and ip.type = 'ip' and w.role = 'actor'
        join entities d on d.tenant_id = ip.tenant_id
          and ((d.type = 'netblock' and d.value = ip.attributes->>'netblock') or (d.type = 'asn' and d.value = ip.attributes->>'asn'))
        join actor a on a.event_id = w.event_id
      group by d.id
    ),
    upd as (
      update entities en set attributes = jsonb_set(en.attributes, '{prevalence}', jsonb_build_object(
          'distinct_actors', per.d, 'total_actors', total.n,
          'ratio', case when total.n >= ${PREVALENCE_MIN_ACTORS}::int then round(least(1, per.d::numeric / total.n), 4) else null end,
          'state', case when total.n >= ${PREVALENCE_MIN_ACTORS}::int then 'ok' else 'cold' end,
          'window_days', ${PREVALENCE_WINDOW_DAYS}::int, 'computed_at', now()))
      from per, total where en.id = per.entity_id and en.tenant_id = ${tenantId}::uuid
      returning 1
    )
    select (select count(*)::int from upd) as entities, (select n from total) as total_actors`)) as unknown as Array<{ entities: number; total_actors: number }>;
  return { entities: r[0]?.entities ?? 0, totalActors: r[0]?.total_actors ?? 0 };
}

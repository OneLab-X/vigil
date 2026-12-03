import { createHash } from "node:crypto";
import { and, eq, inArray, sql } from "drizzle-orm";
import {
  BASELINE_WINDOW_DAYS, MAX_OBSERVATIONS_PER_BUCKET, SEED_RULES, derivedOf,
  type Baseline, type BehaviorObservation, type DetectableEvent, type EngineContext, type FeatureName, type RuleDefinition,
} from "@vigil/core";
import { detectionRules, entities, type Tx } from "@vigil/db";

const actorHash = (s: string) => createHash("sha256").update(s).digest("hex").slice(0, 24);

/** Load everything a behaviour-rule evaluation needs for these events: baselines + path-template first-seen times. */
export async function behaviorContext(tx: Tx, events: DetectableEvent[]): Promise<EngineContext & { observations: BehaviorObservation[] }> {
  const rows = (await tx.execute(sql`select scope, feature, median, mad, samples from behavior_baselines`)) as unknown as Array<{ scope: string; feature: string; median: number; mad: number; samples: number }>;
  const baselines = new Map<string, Baseline>(rows.map((r) => [`${r.scope}\u0000${r.feature}`, { median: Number(r.median), mad: Number(r.mad), samples: r.samples }]));
  const templates = [...new Set(events.map((e) => derivedOf(e).pathTemplate).filter((t): t is string => !!t))];
  const firstSeen = new Map<string, number>();
  for (let i = 0; i < templates.length; i += 1000) {
    const part = templates.slice(i, i + 1000);
    const r = await tx.select({ value: entities.value, firstSeen: entities.firstSeen }).from(entities).where(and(eq(entities.type, "path_template"), inArray(entities.value, part)));
    for (const x of r) firstSeen.set(x.value, x.firstSeen.getTime());
  }
  return {
    baselines: (scope, feature) => baselines.get(`${scope}\u0000${feature}`),
    templateFirstSeen: (t) => firstSeen.get(t),
    observations: [],
  };
}

/**
 * Persist a bounded, deterministic sample of observations: per (scope, feature, window) at most
 * MAX_OBSERVATIONS_PER_BUCKET actors, chosen by ascending actor hash. Re-runs over a growing window overwrite values.
 */
export async function recordObservations(tx: Tx, tenantId: string, obs: BehaviorObservation[]): Promise<number> {
  if (!obs.length) return 0;
  const groups = new Map<string, Array<BehaviorObservation & { h: string }>>();
  for (const o of obs) {
    const k = `${o.scope}\u0000${o.feature}\u0000${o.windowStart}`;
    let g = groups.get(k);
    if (!g) groups.set(k, (g = []));
    g.push({ ...o, h: actorHash(o.actor) });
  }
  const sc: string[] = [], fe: string[] = [], ws: string[] = [], ah: string[] = [], va: string[] = [];
  for (const g of groups.values()) {
    const seen = new Set<string>();
    for (const o of g.sort((a, b) => a.h.localeCompare(b.h))) {
      if (seen.has(o.h)) continue;
      seen.add(o.h);
      if (seen.size > MAX_OBSERVATIONS_PER_BUCKET) break;
      sc.push(o.scope); fe.push(o.feature); ws.push(new Date(o.windowStart).toISOString()); ah.push(o.h); va.push(String(o.value));
    }
  }
  for (let i = 0; i < sc.length; i += 5000) {
    const j = i + 5000;
    await tx.execute(sql`
      insert into behavior_observations (tenant_id, scope, feature, window_start, actor_hash, value)
      select ${tenantId}::uuid, t.scope, t.feature, t.ws, t.ah, t.v
      from unnest(${arr(sc.slice(i, j))}::text[], ${arr(fe.slice(i, j))}::text[], ${arr(ws.slice(i, j))}::timestamptz[], ${arr(ah.slice(i, j))}::text[], ${arr(va.slice(i, j))}::float8[])
        as t(scope, feature, ws, ah, v)
      on conflict (tenant_id, scope, feature, window_start, actor_hash) do update set value = excluded.value, updated_at = now()`);
  }
  return sc.length;
}

function arr(xs: string[]): string {
  return `{${xs.map((x) => `"${x.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`).join(",")}}`;
}

/**
 * Recompute baselines (median, MAD) from the last BASELINE_WINDOW_DAYS of observations and prune older ones.
 * Pure SQL; deterministic for a given observation set.
 */
export async function computeBaselines(tx: Tx, tenantId: string): Promise<{ baselines: number; pruned: number }> {
  const pruned = (await tx.execute(sql`delete from behavior_observations where tenant_id = ${tenantId}::uuid
    and window_start < now() - make_interval(days => ${BASELINE_WINDOW_DAYS}::int) returning 1`)) as unknown as unknown[];
  const r = (await tx.execute(sql`
    with obs as (
      select scope, feature, value from behavior_observations where tenant_id = ${tenantId}::uuid
    ),
    med as (
      select scope, feature, percentile_cont(0.5) within group (order by value) as m, count(*)::int as n from obs group by scope, feature
    ),
    mad as (
      select o.scope, o.feature, percentile_cont(0.5) within group (order by abs(o.value - med.m)) as d
      from obs o join med using (scope, feature) group by o.scope, o.feature
    ),
    up as (
      insert into behavior_baselines (tenant_id, scope, feature, median, mad, samples, window_days, computed_at)
      select ${tenantId}::uuid, med.scope, med.feature, med.m, mad.d, med.n, ${BASELINE_WINDOW_DAYS}::int, now()
      from med join mad using (scope, feature)
      on conflict (tenant_id, scope, feature) do update set median = excluded.median, mad = excluded.mad, samples = excluded.samples,
        window_days = excluded.window_days, computed_at = excluded.computed_at
      returning 1
    )
    select count(*)::int as n from up`)) as unknown as Array<{ n: number }>;
  // baselines whose observations all aged out are stale: drop them so rules fall back to static thresholds
  await tx.execute(sql`delete from behavior_baselines b where b.tenant_id = ${tenantId}::uuid and not exists
    (select 1 from behavior_observations o where o.tenant_id = b.tenant_id and o.scope = b.scope and o.feature = b.feature)`);
  return { baselines: r[0]?.n ?? 0, pruned: pruned.length };
}

/** Rows for seed rules, as stored for a tenant. */
export const seedRuleRows = (tenantId: string, rules: RuleDefinition[] = SEED_RULES) => rules.map((r) => ({
  tenantId, ruleId: r.ruleId, name: r.name, description: r.description, provider: r.provider, eventSources: r.eventSources,
  detectionQuery: r.detectionQuery, conditions: { ...r.conditions, confidence: r.confidence }, severity: r.severity, mitre: r.mitre,
  enabled: r.enabled, version: 1, owner: "vigil-content", approvalStatus: "approved" as const,
}));

/**
 * Add seed rules that a tenant has never had (new content shipped after the tenant was created). Never touches an
 * existing rule id, so tenant edits, versions and enable/disable choices are preserved.
 */
export async function syncSeedRules(tx: Tx, tenantId: string): Promise<string[]> {
  const have = new Set((await tx.select({ ruleId: detectionRules.ruleId }).from(detectionRules)).map((r) => r.ruleId));
  const missing = SEED_RULES.filter((r) => !have.has(r.ruleId));
  if (!missing.length) return [];
  await tx.insert(detectionRules).values(seedRuleRows(tenantId, missing)).onConflictDoNothing();
  return missing.map((r) => r.ruleId);
}

export type { FeatureName };

import { and, desc, eq, inArray, sql } from "drizzle-orm";
import {
  findAttackPaths, overlayCampaign, principalKeysForEntity, STAGE_LABEL,
  type AttackPath, type Capability, type Control, type Hop, type InventorySnapshot, type PathWithProgress, type Stage,
} from "@vigil/core";
import { cloudConnections, findings, incidentEntities, entities, inventorySnapshots, withTenant, type Db, type Tx } from "@vigil/db";
import { audit } from "../lib/audit.js";
import { pgQueue } from "../lib/queue.js";
import { sanitizeError } from "../lib/sanitize.js";
import { connectorFor } from "./connectors.js";
import { verifyAfterInventory } from "./response.js";

const KEEP_SNAPSHOTS = 10;

/** `inventory` job: collect a read-only snapshot for one connection. Failures are recorded, never thrown past the job. */
export async function runInventory(db: Db, tenantId: string, connectionId: string): Promise<{ status: "succeeded" | "failed" | "skipped" }> {
  const conn = await withTenant(db, { tenantId }, async (tx) => (await tx.select().from(cloudConnections).where(eq(cloudConnections.id, connectionId)))[0]);
  if (!conn || !conn.inventoryEnabled) return { status: "skipped" };
  let snap: InventorySnapshot | null = null;
  let error: string | null = null;
  try {
    const c = await connectorFor(conn);
    if (!c.collectInventory) throw new Error(`connector ${conn.provider} does not support inventory`);
    snap = await c.collectInventory();
  } catch (e) {
    error = (sanitizeError(e, 1000) ?? "inventory failed");
  }
  await withTenant(db, { tenantId }, async (tx) => {
    const counts = snap ? { assets: snap.assets.length, grants: snap.grants.length, trusts: snap.trusts.length, memberships: snap.memberships.length, exposures: snap.exposures.length } : {};
    const [row] = await tx.insert(inventorySnapshots).values({
      tenantId, connectionId, provider: conn.provider, account: snap?.account ?? "", source: snap?.source ?? "", status: snap ? "succeeded" : "failed",
      error, counts, warnings: snap?.warnings ?? [], snapshot: snap,
    }).returning({ id: inventorySnapshots.id });
    // prune: keep the newest KEEP_SNAPSHOTS per connection
    await tx.execute(sql`delete from inventory_snapshots where connection_id = ${connectionId} and id not in (
      select id from inventory_snapshots where connection_id = ${connectionId} order by collected_at desc limit ${KEEP_SNAPSHOTS})`);
    if (snap) await verifyAfterInventory(tx, tenantId, conn.provider, row!.id);
    await audit(tx, { tenantId, actorType: "system", actorId: "inventory", action: snap ? "inventory.collected" : "inventory.failed", targetType: "cloud_connection", targetId: connectionId, details: { snapshot_id: row!.id, ...counts, error } });
  });
  return { status: snap ? "succeeded" : "failed" };
}

/** Daily inventory per opted-in connection (idempotency key per UTC day). */
export async function scheduleInventory(db: Db, now = new Date()) {
  const day = now.toISOString().slice(0, 10);
  const ids = (await db.execute(sql`select vigil_tenant_ids() as id`)) as unknown as Array<{ id: string }>;
  for (const { id } of ids) {
    await withTenant(db, { tenantId: id }, async (tx) => {
      const conns = await tx.select({ id: cloudConnections.id }).from(cloudConnections).where(eq(cloudConnections.inventoryEnabled, true));
      for (const c of conns) await pgQueue.enqueue(tx, id, "inventory", { connectionId: c.id }, { idempotencyKey: `inventory:${c.id}:${day}`, maxAttempts: 2 });
    });
  }
}

export interface LatestSnapshot { id: string; connectionId: string; provider: string; account: string; collectedAt: Date; snapshot: InventorySnapshot; warnings: string[] }

/** Most recent successful snapshot per connection. */
export async function latestSnapshots(tx: Tx): Promise<LatestSnapshot[]> {
  const rows = (await tx.execute(sql`select distinct on (connection_id) id, connection_id, provider, account, collected_at, snapshot, warnings
    from inventory_snapshots where status = 'succeeded' order by connection_id, collected_at desc`)) as unknown as Array<Record<string, any>>;
  return rows.map((r) => ({ id: r.id, connectionId: r.connection_id, provider: r.provider, account: r.account, collectedAt: new Date(r.collected_at), snapshot: r.snapshot as InventorySnapshot, warnings: r.warnings as string[] }));
}

const view = (p: PathWithProgress | AttackPath, snap: LatestSnapshot) => ({
  ...p,
  provider: snap.provider, account: snap.account, snapshotId: snap.id, asOf: snap.collectedAt.toISOString(),
  basis: `reachable per ${snap.provider} configuration as of ${snap.collectedAt.toISOString()}`,
  ...("next" in p && p.next ? { next: { ...p.next, stageLabel: STAGE_LABEL[p.next.stage] } } : {}),
});

/** Capabilities the campaign has already exercised, from its behavioural evidence. */
function observedCapabilities(details: Array<Record<string, any>>): Set<Capability> {
  const caps = new Set<Capability>();
  for (const d of details) {
    const f = d?.features ?? {};
    if ((f.credential_discovery_count ?? 0) > 0) caps.add("secret_read");
  }
  return caps;
}

/**
 * Attack paths for an incident: from every identity the campaign used to crown-jewel assets, per the latest snapshot of
 * each connection, with the hops already observed and the next plausible stage + the control that cuts it.
 */
export async function incidentExposure(tx: Tx, incidentId: string) {
  const ents = await tx.select({ type: entities.type, value: entities.value }).from(incidentEntities).innerJoin(entities, eq(entities.id, incidentEntities.entityId))
    .where(and(eq(incidentEntities.incidentId, incidentId), inArray(entities.type, ["principal", "resource"])));
  const principals = ents.filter((e) => e.type === "principal").map((e) => e.value);
  const startKeys = [...new Set(principals.flatMap(principalKeysForEntity))];
  const resources = new Set(ents.filter((e) => e.type === "resource").map((e) => e.value));
  const det = await tx.select({ details: findings.details }).from(findings).where(eq(findings.incidentId, incidentId));
  const achieved = { principals: new Set(startKeys), assets: resources, capabilities: observedCapabilities(det.map((d) => d.details as Record<string, any>)) };
  const snaps = await latestSnapshots(tx);
  const paths = snaps.flatMap((s) => overlayCampaign(findAttackPaths(s.snapshot, startKeys, { maxPaths: 25 }), achieved, s.provider).map((p) => view(p, s)));
  paths.sort((a, b) => Number(a.uncertain) - Number(b.uncertain) || b.score - a.score);
  // de-duplicated next steps with their controls, most severe first
  const next = new Map<string, { stage: Stage; stageLabel: string; control: Control; hop: Hop; provider: string; paths: number; certain: boolean }>();
  for (const p of paths) if (p.next) {
    const k = `${p.next.control.action}`;
    const cur = next.get(k);
    next.set(k, { stage: p.next.stage, stageLabel: STAGE_LABEL[p.next.stage], control: p.next.control, hop: p.hops[p.next.hopIndex]!, provider: p.provider, paths: (cur?.paths ?? 0) + 1, certain: (cur?.certain ?? false) || !p.uncertain });
  }
  return {
    identities: principals, matchedIdentities: startKeys.filter((k) => snaps.some((s) => s.snapshot.assets.some((a) => a.key === k) || s.snapshot.grants.some((g) => g.principal === k))),
    snapshots: snaps.map((s) => ({ id: s.id, provider: s.provider, account: s.account, asOf: s.collectedAt.toISOString(), warnings: s.warnings })),
    paths: paths.slice(0, 50), nextSteps: [...next.values()].sort((a, b) => Number(b.certain) - Number(a.certain) || b.paths - a.paths).slice(0, 20),
  };
}

/** Posture view: public exposures and the identities that can reach the most sensitive goals (no incident needed). */
export async function tenantExposure(tx: Tx) {
  const snaps = await latestSnapshots(tx);
  const conns = await tx.select({ id: cloudConnections.id, name: cloudConnections.displayName, provider: cloudConnections.provider, inventoryEnabled: cloudConnections.inventoryEnabled }).from(cloudConnections);
  const lastRuns = (await tx.execute(sql`select distinct on (connection_id) connection_id, status, error, collected_at, counts from inventory_snapshots order by connection_id, collected_at desc`)) as unknown as Array<Record<string, any>>;
  const accounts = snaps.map((s) => {
    const snap = s.snapshot;
    const principals = [...new Set([...snap.grants.map((g) => g.principal), ...snap.trusts.map((t) => t.from)])].slice(0, 500);
    const paths = findAttackPaths(snap, principals, { maxPaths: 200 }).filter((p) => p.goal === "iam_admin" || p.goal === "secret_read" || (p.target.kind !== "account" && p.goal === "read_data"));
    // who can take over the account / read crown jewels, and through how many hops
    const byGoal = (goal: Capability) => paths.filter((p) => p.goal === goal).map((p) => ({ start: p.start, target: p.target, hops: p.hops.length, uncertain: p.uncertain, via: p.hops.map((h) => h.via) }));
    const indirect = paths.filter((p) => p.hops.length > 1).slice(0, 30).map((p) => view(p, s));
    return {
      connectionId: s.connectionId, provider: s.provider, account: s.account, asOf: s.collectedAt.toISOString(), warnings: s.warnings,
      counts: { assets: snap.assets.length, grants: snap.grants.length, trusts: snap.trusts.length, exposures: snap.exposures.length },
      publicExposures: snap.exposures.map((e) => ({ ...e, name: snap.assets.find((a) => a.key === e.asset)?.name ?? e.asset })),
      accountAdmins: byGoal("iam_admin").slice(0, 50), secretReaders: byGoal("secret_read").slice(0, 50), indirectPaths: indirect,
    };
  });
  return {
    connections: conns.map((c) => ({ ...c, lastRun: lastRuns.find((r) => r.connection_id === c.id) ?? null })),
    accounts,
  };
}

/**
 * Campaign intelligence phase 6: opt-in inventory, snapshots, incident attack paths with next stage and control,
 * posture view, broker tool (masked), failures and permissions.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { eq, sql } from "drizzle-orm";
import { buildDemoCampaign, gcpSnapshot, normalizeGcpEntry, GCP_INVENTORY_FIXTURE as G, type CloudConnector } from "@vigil/core";
import { incidents, inventorySnapshots, investigationRuns, withTenant } from "@vigil/db";
import { getDb } from "../src/db.js";
import { drainOnce } from "../src/worker.js";
import { setConnectorOverride } from "../src/services/connectors.js";
import { storeRawPage } from "../src/services/ingestion.js";
import { runDetection } from "../src/services/detection.js";
import { as, internal, ownerDb, resetDb, seedTenant, startAgentStub } from "./helpers.js";

let failInventory = false;
const fake = (provider: string): CloudConnector => ({
  provider, async connect() {},
  async testConnection() { return { ok: true, provider, accountRef: "example-project", principal: "reader", credentialType: "fixture", checks: [], readOnly: true, warnings: [], errors: [], sampleReadOk: true, testedAt: new Date().toISOString() }; },
  async discoverSources() { return []; }, async listEvents() { return { raw: [], nextPageToken: null }; },
  normalize(raw) { return normalizeGcpEntry(raw as any, { projectId: "example-project", sourceType: "gcp_gae_app" }); },
  async collectInventory() { if (failInventory) throw new Error("PERMISSION_DENIED: cloudasset.assets.searchAllIamPolicies"); return gcpSnapshot("example-project", G.resources, G.policies, G.customRoles); },
  async getCheckpoint() { return null; }, async saveCheckpoint() {}, async disconnect() {},
});

const base = new Date(Date.now() - 3 * 3_600_000);
const h = Math.floor(base.getTime() / 3_600_000) * 3_600_000;
let T: Awaited<ReturnType<typeof seedTenant>>;
let stub: Awaited<ReturnType<typeof startAgentStub>>;
let connId: string, incId: string;
const tx = <R>(f: Parameters<typeof withTenant<R>>[2]) => withTenant(getDb(), { tenantId: T.tenantId }, f);

beforeAll(async () => {
  await resetDb();
  T = await seedTenant("expo");
  stub = await startAgentStub();
  setConnectorOverride((row) => fake(row.provider));
  const o = await ownerDb();
  await o.db.execute(sql`update tenants set settings = jsonb_set(settings, '{correlation}', '{"mode":"campaign"}') where id = ${T.tenantId}`);
  await o.db.execute(sql`update detection_rules set enabled = true where rule_id like 'VGL-BHV-%' and tenant_id = ${T.tenantId}`);
  await o.close();
  await tx((t) => storeRawPage(t, { tenantId: T.tenantId, cloudAccountId: null, logSourceId: null, sourceType: "gcp" }, buildDemoCampaign(base),
    (r: any) => normalizeGcpEntry(r, { projectId: "example-project", sourceType: String(r.logName).includes("cloudaudit") ? "gcp_audit_admin_activity" : "gcp_gae_app" })));
  await runDetection(getDb(), T.tenantId, { start: new Date(h), end: new Date(h + 3_600_000) });
  incId = (await tx((t) => t.select().from(incidents).where(eq(incidents.kind, "campaign"))))[0]!.id;
  const owner = await as("owner@expo.test", "pw-owner-123456");
  const r = await owner.req("POST", "/cloud-connections", { provider: "gcp", displayName: "example-project", projectId: "example-project", authMode: "adc" });
  expect(r.status).toBe(200);
  connId = r.json.connection.id;
});
afterAll(async () => { setConnectorOverride(null); await stub.close(); });

describe("inventory", () => {
  it("is opt-in: analysts and viewers cannot enable it; owners can, which queues a snapshot", async () => {
    expect((await (await as("analyst@expo.test", "pw-analyst-123456")).req("PATCH", `/cloud-connections/${connId}/inventory`, { enabled: true })).status).toBe(403);
    const owner = await as("owner@expo.test", "pw-owner-123456");
    expect((await owner.req("POST", `/cloud-connections/${connId}/inventory/run`)).status).toBe(400);
    const r = await owner.req("PATCH", `/cloud-connections/${connId}/inventory`, { enabled: true });
    expect(r.status).toBe(200);
    expect(r.json.inventory.roles).toMatch(/cloudasset\.viewer/);
    await drainOnce(getDb(), 50);
    const snaps = await tx((t) => t.select().from(inventorySnapshots));
    expect(snaps).toHaveLength(1);
    expect(snaps[0]).toMatchObject({ status: "succeeded", provider: "gcp", counts: expect.objectContaining({ exposures: 1 }) });
  });

  it("incident attack paths: secret already read; next step is impersonating the deployer, with the control", async () => {
    const r = await (await as("viewer@expo.test", "pw-viewer-123456")).req("GET", `/incidents/${incId}/exposure`);
    expect(r.status).toBe(200);
    expect(r.json.matchedIdentities).toContain("svc-reporting@example-project.iam.gserviceaccount.com");
    const secret = r.json.paths.find((p: any) => p.target.key.endsWith("db-admin-password"));
    expect(secret).toMatchObject({ goal: "secret_read", achievedHops: 1, next: null });
    const takeover = r.json.paths.find((p: any) => p.goal === "iam_admin" && p.target.kind === "account");
    expect(takeover.next).toMatchObject({ stage: "privilege_escalation", stageLabel: "Privilege escalation", control: { title: "Block impersonation" } });
    expect(takeover.basis).toMatch(/reachable per gcp configuration as of/);
    expect(r.json.nextSteps[0].control.action).toMatch(/serviceAccountTokenCreator/);
  });

  it("posture: public bucket and account admins (direct and indirect)", async () => {
    const r = await (await as("viewer@expo.test", "pw-viewer-123456")).req("GET", "/exposure");
    expect(r.status).toBe(200);
    const acct = r.json.accounts[0];
    expect(acct.publicExposures).toEqual([expect.objectContaining({ asset: "//storage.googleapis.com/public-assets", name: "public-assets" })]);
    const admins = acct.accountAdmins.map((a: any) => a.start);
    expect(admins).toEqual(expect.arrayContaining(["deployer@example-project.iam.gserviceaccount.com", "olivia@example.com", "svc-reporting@example-project.iam.gserviceaccount.com"]));
    expect(acct.indirectPaths.some((p: any) => p.start.startsWith("svc-reporting"))).toBe(true);
    expect(r.json.connections[0]).toMatchObject({ inventoryEnabled: true, lastRun: expect.objectContaining({ status: "succeeded" }) });
  });

  it("broker tool on a masked run returns paths without real identities", async () => {
    await tx((t) => t.update(investigationRuns).set({ status: "failed" }).where(sql`status in ('queued', 'running')`));
    const owner = await as("owner@expo.test", "pw-owner-123456");
    expect((await owner.req("POST", `/incidents/${incId}/investigate`, { role: "investigation_analyst", masking: "on" })).status).toBe(200);
    const r = await internal("/broker/tools/get_exposure_paths", stub.runs[stub.runs.length - 1].run_token, {});
    expect(r.json.ok).toBe(true);
    const text = r.json.result_json as string;
    expect(JSON.parse(text).paths.length).toBeGreaterThan(0);
    expect(text).not.toContain("svc-reporting@example-project");
    expect(text).not.toContain("deployer@example-project");
  });

  it("a failing collection is recorded and does not replace the last good snapshot", async () => {
    failInventory = true;
    const owner = await as("owner@expo.test", "pw-owner-123456");
    expect((await owner.req("POST", `/cloud-connections/${connId}/inventory/run`)).status).toBe(200);
    await drainOnce(getDb(), 50);
    failInventory = false;
    const snaps = await tx((t) => t.select().from(inventorySnapshots).orderBy(inventorySnapshots.collectedAt));
    expect(snaps.map((s) => s.status)).toEqual(["succeeded", "failed"]);
    expect(snaps[1]!.error).toMatch(/PERMISSION_DENIED/);
    const r = await (await as("viewer@expo.test", "pw-viewer-123456")).req("GET", `/incidents/${incId}/exposure`);
    expect(r.json.paths.length).toBeGreaterThan(0);
  });

  it("snapshots are immutable to the app role", async () => {
    await expect(tx((t) => t.execute(sql`update inventory_snapshots set status = 'failed'`))).rejects.toMatchObject({ cause: { code: "42501" } });
  });
});

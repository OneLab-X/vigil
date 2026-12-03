/**
 * Campaign intelligence phase 7: human-controlled response — plan generation, editing, approval (incl. two-person
 * rule), done → verification from inventory and logs, completion, overdue alerts. Vigil executes nothing.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { and, eq, sql } from "drizzle-orm";
import { buildDemoCampaign, gcpSnapshot, normalizeGcpEntry, GCP_INVENTORY_FIXTURE as G, type CanonicalEvent, type CloudConnector } from "@vigil/core";
import { auditLogs, incidents, jobs, responsePlanSteps, responsePlans, securityKnowledge, withTenant } from "@vigil/db";
import { getDb } from "../src/db.js";
import { drainOnce } from "../src/worker.js";
import { setConnectorOverride } from "../src/services/connectors.js";
import { storeRawPage } from "../src/services/ingestion.js";
import { runDetection } from "../src/services/detection.js";
import { scheduleResponseChecks, verifyStep } from "../src/services/response.js";
import { addMember, upsertUser } from "../src/services/tenancy.js";
import { as, ownerDb, resetDb, seedTenant } from "./helpers.js";

let trustRemoved = false;
const fake = (provider: string): CloudConnector => ({
  provider, async connect() {},
  async testConnection() { return { ok: true, provider, accountRef: "example-project", principal: "reader", credentialType: "fixture", checks: [], readOnly: true, warnings: [], errors: [], sampleReadOk: true, testedAt: new Date().toISOString() }; },
  async discoverSources() { return []; }, async listEvents() { return { raw: [], nextPageToken: null }; },
  normalize(raw) { return normalizeGcpEntry(raw as any, { projectId: "example-project", sourceType: "gcp_gae_app" }); },
  async collectInventory() {
    const policies = trustRemoved ? G.policies.filter((p) => !p.resource.includes("deployer@")) : G.policies;
    return gcpSnapshot("example-project", G.resources, policies, G.customRoles);
  },
  async getCheckpoint() { return null; }, async saveCheckpoint() {}, async disconnect() {},
});

const base = new Date(Date.now() - 3 * 3_600_000);
const h = Math.floor(base.getTime() / 3_600_000) * 3_600_000;
const tx = <R>(tenantId: string, f: Parameters<typeof withTenant<R>>[2]) => withTenant(getDb(), { tenantId }, f);

async function setupTenant(slug: string, severity?: string) {
  const T = await seedTenant(slug);
  const adminId = await upsertUser(getDb(), `admin@${slug}.test`, `Admin ${slug}`, "pw-admin-123456");
  await addMember(getDb(), T.tenantId, adminId, "admin");
  const o = await ownerDb();
  await o.db.execute(sql`update tenants set settings = jsonb_set(settings, '{correlation}', '{"mode":"campaign"}') where id = ${T.tenantId}`);
  await o.db.execute(sql`update detection_rules set enabled = true where rule_id like 'VGL-BHV-%' and tenant_id = ${T.tenantId}`);
  await o.close();
  await tx(T.tenantId, (t) => storeRawPage(t, { tenantId: T.tenantId, cloudAccountId: null, logSourceId: null, sourceType: "gcp" }, buildDemoCampaign(base),
    (r: any) => normalizeGcpEntry(r, { projectId: "example-project", sourceType: String(r.logName).includes("cloudaudit") ? "gcp_audit_admin_activity" : "gcp_gae_app" })));
  await runDetection(getDb(), T.tenantId, { start: new Date(h), end: new Date(h + 3_600_000) });
  const owner = await as(`owner@${slug}.test`, "pw-owner-123456");
  const conn = (await owner.req("POST", "/cloud-connections", { provider: "gcp", displayName: "example-project", projectId: "example-project", authMode: "adc" })).json.connection;
  await owner.req("PATCH", `/cloud-connections/${conn.id}/inventory`, { enabled: true });
  await drainOnce(getDb(), 100);
  const [inc] = await tx(T.tenantId, (t) => t.select().from(incidents).where(eq(incidents.kind, "campaign")));
  if (severity) { const o2 = await ownerDb(); await o2.db.execute(sql`update incidents set severity = ${severity}::severity where id = ${inc!.id}`); await o2.close(); }
  return { ...T, incidentId: inc!.id, slug };
}

let A: Awaited<ReturnType<typeof setupTenant>>;
let planId: string;
let steps: any[] = [];
beforeAll(async () => {
  await resetDb();
  setConnectorOverride((row) => fake(row.provider));
  A = await setupTenant("resp-a");
});
afterAll(() => setConnectorOverride(null));

const c = (slug: string, who: string) => as(`${who}@${slug}.test`, `pw-${who}-123456`);

describe("plan generation and review", () => {
  it("viewers cannot generate; analysts get a deterministic plan from playbooks and attack paths", async () => {
    expect((await (await c("resp-a", "viewer")).req("POST", `/incidents/${A.incidentId}/response-plan`)).status).toBe(403);
    const r = await (await c("resp-a", "analyst")).req("POST", `/incidents/${A.incidentId}/response-plan`);
    expect(r.status).toBe(200);
    planId = r.json.plan.id;
    steps = r.json.steps;
    expect(r.json.plan).toMatchObject({ status: "draft", requiredApprovals: 1, version: 1 });
    const keys = steps.map((s) => `${s.playbookId}/${s.stepKey}`);
    expect(keys).toEqual(expect.arrayContaining(["PB-PATH-CUT/cut", "PB-CRED-COMPROMISE/disable-keys", "PB-CRED-COMPROMISE/rotate-secrets", "PB-API-ENUM/block-sources", "PB-PERMISSION-PROBING/least-privilege", "PB-PUBLIC-EXPOSURE/remove-public"]));
    const cut = steps.find((s) => s.stepKey === "cut");
    expect(cut.commands[0].command).toMatch(/^gcloud iam service-accounts remove-iam-policy-binding 'deployer@/);
    expect(steps.find((s) => s.stepKey === "block-sources").targets).toHaveLength(8);
    const again = await (await c("resp-a", "analyst")).req("POST", `/incidents/${A.incidentId}/response-plan`);
    expect(again.json.steps.map((s: any) => s.dedupKey)).toEqual(steps.map((s) => s.dedupKey));
    expect(again.json.history.find((p: any) => p.id === planId).status).toBe("superseded");
    planId = again.json.plan.id; steps = again.json.steps;
  });

  it("draft steps can be edited, rejected and added; submit needs an accepted step", async () => {
    const an = await c("resp-a", "analyst");
    const rate = steps.find((s) => s.stepKey === "rate-limit");
    expect((await an.req("PATCH", `/response-steps/${rate.id}`, { status: "rejected" })).status).toBe(200);
    expect((await an.req("PATCH", `/response-steps/${steps[0].id}`, { title: "Remove token creator from svc-reporting on deployer" })).status).toBe(200);
    expect((await an.req("POST", `/response-plans/${planId}/steps`, { title: "Notify the data owner", why: "Secrets were read", instructions: "Email the owner" })).status).toBe(200);
    const plan = (await an.req("GET", `/incidents/${A.incidentId}/response-plan`)).json;
    expect(plan.steps[0]).toMatchObject({ edited: true, title: "Remove token creator from svc-reporting on deployer" });
    expect(plan.steps.at(-1)).toMatchObject({ source: "analyst", status: "accepted" });
    expect((await an.req("POST", `/response-plans/${planId}/submit`)).status).toBe(200);
    expect((await an.req("PATCH", `/response-steps/${steps[0].id}`, { status: "rejected" })).status).toBe(409); // no edits after submit
    const notify = await tx(A.tenantId, (t) => t.select().from(jobs).where(sql`payload->>'event' = 'response.plan_awaiting_approval'`));
    expect(notify).toHaveLength(1);
  });

  it("analysts cannot approve; an admin can; approval sets due times and proposes a lesson", async () => {
    expect((await (await c("resp-a", "analyst")).req("POST", `/response-plans/${planId}/decision`, { decision: "approved" })).status).toBe(403);
    const r = await (await c("resp-a", "admin")).req("POST", `/response-plans/${planId}/decision`, { decision: "approved", comment: "go" });
    expect(r.json).toMatchObject({ status: "approved", approvals: 1, required: 1 });
    const accepted = await tx(A.tenantId, (t) => t.select().from(responsePlanSteps).where(and(eq(responsePlanSteps.planId, planId), eq(responsePlanSteps.status, "accepted"))));
    expect(accepted.every((s) => s.dueAt !== null)).toBe(true);
    const [k] = await tx(A.tenantId, (t) => t.select().from(securityKnowledge).where(eq(securityKnowledge.kind, "lesson")));
    expect(k).toMatchObject({ status: "pending" });
    expect((await (await c("resp-a", "analyst")).req("POST", `/incidents/${A.incidentId}/response-plan`)).status).toBe(409); // approved plan in progress
  });
});

describe("execution is human; verification is Vigil's", () => {
  it("path cut verified from a fresh inventory snapshot once the trust is gone", async () => {
    const an = await c("resp-a", "analyst");
    const cut = steps[0];
    expect((await an.req("POST", `/response-steps/${cut.id}/done`, { note: "removed binding in console" })).status).toBe(200);
    trustRemoved = true;
    await drainOnce(getDb(), 100); // inventory run + verify job
    const [s] = await tx(A.tenantId, (t) => t.select().from(responsePlanSteps).where(eq(responsePlanSteps.id, cut.id)));
    expect(s!.status).toBe("verified");
    expect((s!.verification as any).confirmed_by.length).toBe(1);
  });

  it("public exposure still present → verification fails, step can be redone", async () => {
    const an = await c("resp-a", "analyst");
    const pub = steps.find((s) => s.stepKey === "remove-public");
    await an.req("POST", `/response-steps/${pub.id}/done`, { note: "done (not really)" });
    await drainOnce(getDb(), 100);
    const [s] = await tx(A.tenantId, (t) => t.select().from(responsePlanSteps).where(eq(responsePlanSteps.id, pub.id)));
    expect(s!.status).toBe("verification_failed");
    expect((await an.req("POST", `/response-steps/${pub.id}/done`, { note: "retry" })).status).toBe(200);
  });

  it("blocking sources: quiet window → verified; new event from a blocked IP → fails", async () => {
    const an = await c("resp-a", "analyst");
    const block = steps.find((s) => s.stepKey === "block-sources");
    await an.req("POST", `/response-steps/${block.id}/done`, { note: "added Cloud Armor rule" });
    expect(await tx(A.tenantId, (t) => verifyStep(t, A.tenantId, block.id))).toBe("pending");
    const o = await ownerDb();
    await o.db.execute(sql`update response_plan_steps set done_at = now() - interval '2 hours' where id = ${block.id}`);
    await o.close();
    const ev: CanonicalEvent = { cloudProvider: "gcp", projectOrAccountReference: "example-project", region: null, sourceType: "gcp_gae_app", sourceName: null, eventTimestamp: new Date(Date.now() - 60_000).toISOString(),
      resourceType: null, resourceId: null, serviceName: null, severity: null, principal: null, sourceIp: "203.0.113.20", destinationIp: null, action: null, status: "failure", httpStatus: 403, httpMethod: "GET",
      urlPath: "/api/v1/accounts/1", userAgent: "python-httpx/0.27.0", traceId: null, requestId: "after-block", normalizedEventType: "http.request", categories: ["http.request"], providerEventId: "after-block", normalized: {} };
    await tx(A.tenantId, (t) => storeRawPage(t, { tenantId: A.tenantId, cloudAccountId: null, logSourceId: null, sourceType: "x" }, [ev], (r) => r as CanonicalEvent));
    expect(await tx(A.tenantId, (t) => verifyStep(t, A.tenantId, block.id))).toBe("verification_failed");
  });

  it("manual steps verify on the person's note", async () => {
    const an = await c("resp-a", "analyst");
    const manual = (await an.req("GET", `/incidents/${A.incidentId}/response-plan`)).json.steps.find((s: any) => s.source === "analyst");
    await an.req("POST", `/response-steps/${manual.id}/done`, { note: "emailed owner" });
    const [s] = await tx(A.tenantId, (t) => t.select().from(responsePlanSteps).where(eq(responsePlanSteps.id, manual.id)));
    expect(s).toMatchObject({ status: "verified", doneNote: "emailed owner" });
  });

  it("overdue steps raise one alert each", async () => {
    const o = await ownerDb();
    await o.db.execute(sql`update response_plan_steps set due_at = now() - interval '1 hour' where plan_id = ${planId} and status = 'accepted'`);
    await o.close();
    await scheduleResponseChecks(getDb());
    await scheduleResponseChecks(getDb());
    const n = await tx(A.tenantId, (t) => t.select().from(jobs).where(sql`payload->>'event' = 'response.step_overdue'`));
    const open = await tx(A.tenantId, (t) => t.select().from(responsePlanSteps).where(and(eq(responsePlanSteps.planId, planId), eq(responsePlanSteps.status, "accepted"))));
    expect(n.length).toBe(open.length);
    expect(n.length).toBeGreaterThan(0);
  });

  it("decisions are append-only and everything is audited", async () => {
    await expect(tx(A.tenantId, (t) => t.execute(sql`update response_plan_approvals set decision = 'rejected'`))).rejects.toMatchObject({ cause: { code: "42501" } });
    const actions = (await tx(A.tenantId, (t) => t.select({ a: auditLogs.action }).from(auditLogs).where(sql`${auditLogs.action} like 'response.%'`))).map((r) => r.a);
    expect(actions).toEqual(expect.arrayContaining(["response.plan_generated", "response.step_updated", "response.step_added", "response.plan_submitted", "response.plan_approved", "response.step_done", "response.step_verified", "response.step_verification_failed"]));
  });
});

describe("two-person rule (critical incidents)", () => {
  it("needs two different approvers, neither the submitter; then completes when all steps verify", async () => {
    const B = await setupTenant("resp-b", "critical");
    const admin = await c("resp-b", "admin");
    const r = (await admin.req("POST", `/incidents/${B.incidentId}/response-plan`)).json;
    expect(r.plan.requiredApprovals).toBe(2);
    for (const s of r.steps) if (s.stepKey !== "least-privilege") await admin.req("PATCH", `/response-steps/${s.id}`, { status: "rejected" });
    expect((await admin.req("POST", `/response-plans/${r.plan.id}/submit`)).status).toBe(200);
    expect((await admin.req("POST", `/response-plans/${r.plan.id}/decision`, { decision: "approved" })).status).toBe(403);
    const owner = await c("resp-b", "owner");
    expect((await owner.req("POST", `/response-plans/${r.plan.id}/decision`, { decision: "approved" })).json).toMatchObject({ status: "pending_approval", approvals: 1, required: 2 });
    expect((await owner.req("POST", `/response-plans/${r.plan.id}/decision`, { decision: "approved" })).status).toBe(409);
    const admin2Id = await upsertUser(getDb(), "admin2@resp-b.test", "Admin2", "pw-admin2-123456");
    await addMember(getDb(), B.tenantId, admin2Id, "admin");
    expect((await (await c("resp-b", "admin2")).req("POST", `/response-plans/${r.plan.id}/decision`, { decision: "approved" })).json.status).toBe("approved");
    const lp = r.steps.find((s: any) => s.stepKey === "least-privilege");
    await admin.req("POST", `/response-steps/${lp.id}/done`, { note: "reduced roles" });
    const [plan] = await tx(B.tenantId, (t) => t.select().from(responsePlans).where(eq(responsePlans.id, r.plan.id)));
    expect(plan!.status).toBe("completed");
  });
});

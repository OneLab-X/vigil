import { z } from "zod";
import { desc, eq } from "drizzle-orm";
import { incidents, responsePlaybooks } from "@vigil/db";
import { IdParam, newApp, route, tenantTx } from "../lib/context.js";
import { ApiError, notFound } from "../lib/errors.js";
import {
  ResponseError, activePlaybooks, addAnalystStep, decidePlan, generateResponsePlan, getPlan, markStepDone, submitPlan, updateStep, verifyStep,
} from "../services/response.js";

export const responseRoutes = newApp();

const http = (e: unknown): never => {
  if (e instanceof ResponseError) throw new ApiError(e.status, e.status === 404 ? "not_found" : e.status === 403 ? "forbidden" : e.status === 409 ? "conflict" : "bad_request", e.message);
  throw e;
};

route(responseRoutes, "get", "/incidents/{id}/response-plan", { summary: "Current response plan of an incident with steps, approvals and plan history", tags: ["response"], params: IdParam }, async (c, { params }) =>
  tenantTx(c, "read", async (tx) => {
    const [inc] = await tx.select({ id: incidents.id }).from(incidents).where(eq(incidents.id, params.id));
    if (!inc) throw notFound("incident");
    return c.json(await getPlan(tx, params.id));
  }));

route(responseRoutes, "post", "/incidents/{id}/response-plan", { summary: "Generate a new draft response plan from playbooks, attack-path cut points and AI recommendations (supersedes an open plan). Vigil never executes it.", tags: ["response"], params: IdParam }, async (c, { params }) =>
  tenantTx(c, "response:write", async (tx, a) => {
    const plan = await generateResponsePlan(tx, a.tenantId, params.id, a.user.id).catch(http);
    return c.json(await getPlan(tx, plan.incidentId));
  }));

route(responseRoutes, "patch", "/response-steps/{id}", {
  summary: "Accept, reject or edit a step of a draft plan", tags: ["response"], params: IdParam,
  body: z.object({ status: z.enum(["accepted", "rejected", "proposed"]).optional(), title: z.string().trim().min(3).max(500).optional(), why: z.string().trim().min(3).max(4000).optional(), instructions: z.string().trim().min(3).max(8000).optional() }),
}, async (c, { params, body }) =>
  tenantTx(c, "response:write", async (tx, a) => { await updateStep(tx, a.tenantId, params.id, a.user.id, body).catch(http); return c.json({ ok: true }); }));

route(responseRoutes, "post", "/response-plans/{id}/steps", {
  summary: "Add an analyst-written step to a draft plan", tags: ["response"], params: IdParam,
  body: z.object({ title: z.string().trim().min(3).max(500), why: z.string().trim().min(3).max(4000), instructions: z.string().trim().min(3).max(8000) }),
}, async (c, { params, body }) =>
  tenantTx(c, "response:write", async (tx, a) => c.json({ step: await addAnalystStep(tx, a.tenantId, params.id, a.user.id, body).catch(http) })));

route(responseRoutes, "post", "/response-plans/{id}/submit", { summary: "Submit a draft plan for approval", tags: ["response"], params: IdParam }, async (c, { params }) =>
  tenantTx(c, "response:write", async (tx, a) => { await submitPlan(tx, a.tenantId, params.id, a.user.id).catch(http); return c.json({ ok: true }); }));

route(responseRoutes, "post", "/response-plans/{id}/decision", {
  summary: "Approve or reject a submitted plan (admin/owner; two different approvers, not the submitter, for critical incidents)", tags: ["response"], params: IdParam,
  body: z.object({ decision: z.enum(["approved", "rejected"]), comment: z.string().trim().max(2000).optional() }),
}, async (c, { params, body }) =>
  tenantTx(c, "response:approve", async (tx, a) => c.json(await decidePlan(tx, a.tenantId, params.id, { id: a.user.id, email: a.user.email }, body.decision, body.comment ?? null).catch(http))));

route(responseRoutes, "post", "/response-steps/{id}/done", {
  summary: "Record that a person carried out a step; Vigil then verifies it from logs or inventory", tags: ["response"], params: IdParam,
  body: z.object({ note: z.string().trim().min(3).max(4000) }),
}, async (c, { params, body }) =>
  tenantTx(c, "response:write", async (tx, a) => { await markStepDone(tx, a.tenantId, params.id, a.user.id, body.note).catch(http); return c.json({ ok: true }); }));

route(responseRoutes, "post", "/response-steps/{id}/verify", { summary: "Re-run verification of a done step now", tags: ["response"], params: IdParam }, async (c, { params }) =>
  tenantTx(c, "response:write", async (tx, a) => c.json({ state: await verifyStep(tx, a.tenantId, params.id).catch(http) })));

route(responseRoutes, "get", "/response-playbooks", { summary: "Response playbooks (latest version of each)", tags: ["response"] }, async (c) =>
  tenantTx(c, "read", async (tx) => c.json({ items: await activePlaybooks(tx) })));

const PlaybookBody = z.object({
  playbookId: z.string().regex(/^[A-Z0-9][A-Z0-9-]{2,63}$/), name: z.string().min(3).max(200), description: z.string().min(3).max(2000), order: z.number().int().min(0).max(1000),
  triggers: z.object({ rules: z.array(z.string().max(64)).max(50).optional(), techniques: z.array(z.string().regex(/^T\d{4}(\.\d{3})?$/)).max(50).optional(),
    stages: z.array(z.string().max(40)).max(14).optional(), signals: z.array(z.enum(["path_cut", "public_exposure", "credential_seen"])).optional() }),
  steps: z.array(z.object({
    key: z.string().regex(/^[a-z0-9-]{2,40}$/), title: z.string().min(3).max(300), why: z.string().min(3).max(2000),
    target: z.enum(["principals", "source_ips", "access_keys", "resources", "secrets_read", "path_cut", "public_exposure", "none"]),
    risk: z.string().min(3).max(1000), rollback: z.string().min(3).max(1000), owner_role: z.enum(["analyst", "admin", "owner"]),
    verify: z.enum(["no_activity", "inventory_absent", "public_absent", "manual"]), instructions: z.string().min(3).max(4000),
  })).min(1).max(20),
  enabled: z.boolean().default(true),
});
route(responseRoutes, "post", "/response-playbooks", { summary: "Create a playbook or a new version of an existing one", tags: ["response"], body: PlaybookBody }, async (c, { body }) =>
  tenantTx(c, "rules:write", async (tx, a) => {
    const { enabled, ...definition } = body;
    const [prev] = await tx.select({ v: responsePlaybooks.version }).from(responsePlaybooks).where(eq(responsePlaybooks.playbookId, body.playbookId)).orderBy(desc(responsePlaybooks.version)).limit(1);
    const [row] = await tx.insert(responsePlaybooks).values({ tenantId: a.tenantId, playbookId: body.playbookId, version: (prev?.v ?? 0) + 1, definition, enabled, owner: a.user.email, createdBy: a.user.id }).returning();
    await a.audit({ action: "playbook.saved", targetType: "response_playbook", targetId: row!.id, details: { playbook_id: body.playbookId, version: row!.version, enabled } });
    return c.json({ playbook: row });
  }));

import { createHash } from "node:crypto";
import { and, asc, desc, eq, inArray, isNull, lt, sql } from "drizzle-orm";
import {
  SEED_PLAYBOOKS, generatePlan, inventoryStillPresent,
  type Playbook, type PlanContext, type Severity, type Stage, type VerifySpec,
} from "@vigil/core";
import {
  cloudConnections, detectionRules, entities, findings, incidentEntities, incidents, investigationEvidence, investigationVerdicts, recommendations,
  responsePlanApprovals, responsePlans, responsePlanSteps, responsePlaybooks, securityKnowledge, tenants, users, withTenant, type Db, type Tx,
} from "@vigil/db";
import { audit } from "../lib/audit.js";
import { pgQueue } from "../lib/queue.js";
import { incidentExposure, latestSnapshots } from "./exposure.js";
import { enqueueIncidentAlert } from "./notifications.js";

export class ResponseError extends Error { constructor(readonly status: number, message: string) { super(message); } }
const OPEN = ["draft", "pending_approval", "rejected"];

// ---------- playbooks ----------
export async function syncSeedPlaybooks(tx: Tx, tenantId: string): Promise<string[]> {
  const have = new Set((await tx.select({ id: responsePlaybooks.playbookId }).from(responsePlaybooks)).map((r) => r.id));
  const missing = SEED_PLAYBOOKS.filter((p) => !have.has(p.playbookId));
  if (missing.length) await tx.insert(responsePlaybooks).values(missing.map((p) => ({ tenantId, playbookId: p.playbookId, version: 1, definition: p, enabled: true, owner: "vigil-content" }))).onConflictDoNothing();
  return missing.map((p) => p.playbookId);
}

/** Latest version of each playbook, enabled ones only. */
export async function activePlaybooks(tx: Tx): Promise<Array<Playbook & { version: number }>> {
  const rows = (await tx.execute(sql`select distinct on (playbook_id) playbook_id, version, definition, enabled from response_playbooks order by playbook_id, version desc`)) as unknown as Array<{ playbook_id: string; version: number; definition: Playbook; enabled: boolean }>;
  return rows.filter((r) => r.enabled).map((r) => ({ ...r.definition, playbookId: r.playbook_id, version: r.version }));
}

// ---------- plan context ----------
export async function planContext(tx: Tx, incidentId: string): Promise<PlanContext> {
  const [inc] = await tx.select().from(incidents).where(eq(incidents.id, incidentId));
  if (!inc) throw new ResponseError(404, "incident not found");
  const ents = await tx.select({ type: entities.type, value: entities.value, attributes: entities.attributes }).from(incidentEntities)
    .innerJoin(entities, eq(entities.id, incidentEntities.entityId)).where(eq(incidentEntities.incidentId, incidentId));
  const of = (t: string) => ents.filter((e) => e.type === t);
  // account entities are derived (not linked per event), so read accounts from the incident's events
  const accounts = ((await tx.execute(sql`select distinct se.cloud_provider as provider, se.project_or_account_reference as account
    from incident_events ie join security_events se on se.id = ie.event_id where ie.incident_id = ${incidentId}::uuid and se.project_or_account_reference is not null`)) as unknown as Array<{ provider: string; account: string }>)
    .sort((a, b) => `${a.provider}:${a.account}`.localeCompare(`${b.provider}:${b.account}`));
  const rules = await tx.select({ ruleId: detectionRules.ruleId, mitre: detectionRules.mitre }).from(findings).innerJoin(detectionRules, eq(detectionRules.id, findings.ruleId)).where(eq(findings.incidentId, incidentId));
  const techniques = new Set(rules.flatMap((r) => (r.mitre as Array<{ technique?: string }>).map((m) => m.technique).filter((t): t is string => !!t)));
  let ai: PlanContext["ai"] = [];
  if (inc.currentVerdictId) {
    const [v] = await tx.select().from(investigationVerdicts).where(eq(investigationVerdicts.id, inc.currentVerdictId));
    for (const t of ((v?.contract as any)?.techniques ?? []) as Array<{ mitre_id: string }>) techniques.add(t.mitre_id);
    const ev = v ? (await tx.select({ e: investigationEvidence.eventId }).from(investigationEvidence).where(eq(investigationEvidence.runId, v.runId))).map((r) => r.e) : [];
    const recs = await tx.select().from(recommendations).where(and(eq(recommendations.verdictId, inc.currentVerdictId), sql`${recommendations.status} <> 'rejected'`));
    ai = recs.map((r) => ({ id: r.id, action: r.action, rationale: r.rationale, priority: r.priority, evidenceEventIds: [...new Set(ev.filter((x): x is string => !!x))].slice(0, 10) }));
  }
  const exp = await incidentExposure(tx, incidentId);
  const snaps = await latestSnapshots(tx);
  const secrets = new Map<string, PlanContext["secretsRead"][number]>();
  for (const p of exp.paths) if (p.goal === "secret_read" && (p.target.kind === "secret" || p.target.kind === "secret_store")) secrets.set(p.target.key, { provider: p.provider, key: p.target.key, name: p.target.name });
  const providers = [...new Set([...accounts.map((a) => a.provider), ...exp.snapshots.map((s) => s.provider)])].sort();
  const publicExposures = snaps.filter((s) => accounts.some((a) => a.provider === s.provider && a.account === s.account))
    .flatMap((s) => s.snapshot.exposures.map((e) => ({ provider: s.provider, asset: e.asset, name: s.snapshot.assets.find((a) => a.key === e.asset)?.name ?? e.asset, detail: e.detail })));
  return {
    severity: inc.severity as Severity, stage: inc.stage as Stage | null, attemptedStage: inc.attemptedStage as Stage | null,
    providers, accounts,
    principals: of("principal").map((e) => e.value).sort(),
    sourceIps: of("ip").filter((e) => ["public", "documentation"].includes(String((e.attributes as any)?.ip_class))).map((e) => e.value).sort(),
    accessKeys: of("access_key").map((e) => ({ kind: String((e.attributes as any)?.kind ?? "key"), hint: ((e.attributes as any)?.hint as string) ?? null })),
    resources: [...of("path_template"), ...of("resource")].map((e) => e.value).sort().slice(0, 20),
    ruleIds: [...new Set(rules.map((r) => r.ruleId))].sort(), techniques: [...techniques].sort(),
    secretsRead: [...secrets.values()].sort((a, b) => a.key.localeCompare(b.key)),
    pathCuts: exp.nextSteps.map((n) => ({ provider: n.provider, stage: n.stage, title: n.control.title, action: n.control.action, hop: n.hop as any, certain: n.certain })),
    publicExposures, ai,
  };
}

async function twoPersonForCritical(tx: Tx, tenantId: string) {
  const [t] = await tx.select({ s: tenants.settings }).from(tenants).where(eq(tenants.id, tenantId));
  return ((t?.s as any)?.response?.twoPersonForCritical ?? true) !== false;
}

// ---------- lifecycle ----------
/** Generate a new draft plan (supersedes any open plan) from playbooks, exposure cut-points and AI recommendations. */
export async function generateResponsePlan(tx: Tx, tenantId: string, incidentId: string, userId: string | null) {
  const ctx = await planContext(tx, incidentId);
  const steps = generatePlan(ctx, await activePlaybooks(tx));
  const prior = await tx.select().from(responsePlans).where(eq(responsePlans.incidentId, incidentId)).orderBy(desc(responsePlans.version));
  if (prior[0]?.status === "approved") throw new ResponseError(409, "an approved plan is in progress; complete it (or reject the incident's plan by re-opening) before generating a new one");
  await tx.update(responsePlans).set({ status: "superseded", updatedAt: new Date() }).where(and(eq(responsePlans.incidentId, incidentId), inArray(responsePlans.status, OPEN)));
  const required = ctx.severity === "critical" && (await twoPersonForCritical(tx, tenantId)) ? 2 : 1;
  const inputs = { hash: createHash("sha256").update(JSON.stringify(ctx)).digest("hex").slice(0, 16), rules: ctx.ruleIds, techniques: ctx.techniques, stage: ctx.stage, severity: ctx.severity, path_cuts: ctx.pathCuts.length, public_exposures: ctx.publicExposures.length, ai: ctx.ai.length };
  const [plan] = await tx.insert(responsePlans).values({ tenantId, incidentId, version: (prior[0]?.version ?? 0) + 1, status: "draft", requiredApprovals: required, inputs, createdBy: userId }).returning();
  if (steps.length) await tx.insert(responsePlanSteps).values(steps.map((s, i) => ({
    tenantId, planId: plan!.id, seq: i + 1, dedupKey: s.dedupKey, source: s.source, playbookId: s.playbookId, stepKey: s.stepKey, title: s.title.slice(0, 500), why: s.why,
    targets: s.targets, risk: s.risk, rollback: s.rollback, ownerRole: s.ownerRole, instructions: s.instructions, commands: s.commands, verify: s.verify,
    evidenceEventIds: s.evidenceEventIds, dueMinutes: s.dueMinutes,
    // AI-proposed steps start unaccepted; playbook / exposure steps are pre-accepted for the analyst to review
    status: s.source === "ai" ? "proposed" : "accepted",
  })));
  await audit(tx, { tenantId, actorType: userId ? "user" : "system", actorId: userId ?? "response", action: "response.plan_generated", targetType: "incident", targetId: incidentId, details: { plan_id: plan!.id, version: plan!.version, steps: steps.length, required_approvals: required, ...inputs } });
  return plan!;
}

export async function getPlan(tx: Tx, incidentId: string) {
  const plans = await tx.select().from(responsePlans).where(eq(responsePlans.incidentId, incidentId)).orderBy(desc(responsePlans.version));
  const plan = plans.find((p) => p.status !== "superseded") ?? plans[0];
  if (!plan) return { plan: null, steps: [], approvals: [], history: [] };
  const steps = await tx.select().from(responsePlanSteps).where(eq(responsePlanSteps.planId, plan.id)).orderBy(asc(responsePlanSteps.seq));
  const approvals = await tx.select({ a: responsePlanApprovals, name: users.displayName }).from(responsePlanApprovals).innerJoin(users, eq(users.id, responsePlanApprovals.userId)).where(eq(responsePlanApprovals.planId, plan.id)).orderBy(asc(responsePlanApprovals.createdAt));
  return { plan, steps, approvals: approvals.map((r) => ({ ...r.a, name: r.name })), history: plans.map((p) => ({ id: p.id, version: p.version, status: p.status, createdAt: p.createdAt })) };
}

async function loadPlan(tx: Tx, planId: string) {
  const [p] = await tx.select().from(responsePlans).where(eq(responsePlans.id, planId));
  if (!p) throw new ResponseError(404, "plan not found");
  return p;
}
async function loadStep(tx: Tx, stepId: string) {
  const [s] = await tx.select().from(responsePlanSteps).where(eq(responsePlanSteps.id, stepId));
  if (!s) throw new ResponseError(404, "step not found");
  return { step: s, plan: await loadPlan(tx, s.planId) };
}

export async function updateStep(tx: Tx, tenantId: string, stepId: string, userId: string, patch: { status?: "accepted" | "rejected" | "proposed"; title?: string; why?: string; instructions?: string }) {
  const { step, plan } = await loadStep(tx, stepId);
  if (plan.status !== "draft") throw new ResponseError(409, "steps can only be changed while the plan is a draft");
  const edited = patch.title !== undefined || patch.why !== undefined || patch.instructions !== undefined;
  await tx.update(responsePlanSteps).set({ ...patch, ...(edited ? { edited: true } : {}), updatedAt: new Date() }).where(eq(responsePlanSteps.id, step.id));
  await audit(tx, { tenantId, actorType: "user", actorId: userId, action: "response.step_updated", targetType: "response_plan", targetId: plan.id, details: { step_id: step.id, ...patch } });
}

export async function addAnalystStep(tx: Tx, tenantId: string, planId: string, userId: string, s: { title: string; why: string; instructions: string }) {
  const plan = await loadPlan(tx, planId);
  if (plan.status !== "draft") throw new ResponseError(409, "steps can only be added while the plan is a draft");
  const [{ n }] = (await tx.execute(sql`select coalesce(max(seq), 0) + 1 as n from response_plan_steps where plan_id = ${planId}`)) as unknown as Array<{ n: number }>;
  const [inc] = await tx.select({ severity: incidents.severity }).from(incidents).where(eq(incidents.id, plan.incidentId));
  const due = { critical: 240, high: 1440, medium: 4320, low: 10080, info: 20160 }[inc!.severity as Severity];
  const [row] = await tx.insert(responsePlanSteps).values({ tenantId, planId, seq: n, dedupKey: `analyst:${n}`, source: "analyst", stepKey: "analyst", title: s.title, why: s.why, instructions: s.instructions,
    risk: "Assessed by the analyst.", rollback: "Assessed by the analyst.", ownerRole: "analyst", verify: { kind: "manual", instructions: s.instructions }, dueMinutes: due, status: "accepted" }).returning();
  await audit(tx, { tenantId, actorType: "user", actorId: userId, action: "response.step_added", targetType: "response_plan", targetId: planId, details: { step_id: row!.id, title: s.title } });
  return row!;
}

export async function submitPlan(tx: Tx, tenantId: string, planId: string, userId: string) {
  const plan = await loadPlan(tx, planId);
  if (plan.status !== "draft") throw new ResponseError(409, `plan is ${plan.status}`);
  const accepted = await tx.select({ id: responsePlanSteps.id }).from(responsePlanSteps).where(and(eq(responsePlanSteps.planId, planId), eq(responsePlanSteps.status, "accepted")));
  if (!accepted.length) throw new ResponseError(400, "accept at least one step before submitting");
  await tx.update(responsePlans).set({ status: "pending_approval", submittedBy: userId, submittedAt: new Date(), updatedAt: new Date() }).where(eq(responsePlans.id, planId));
  // proposed (never accepted) steps are dropped from the plan under review
  await tx.update(responsePlanSteps).set({ status: "rejected", updatedAt: new Date() }).where(and(eq(responsePlanSteps.planId, planId), eq(responsePlanSteps.status, "proposed")));
  const [inc] = await tx.select({ severity: incidents.severity }).from(incidents).where(eq(incidents.id, plan.incidentId));
  await enqueueIncidentAlert(tx, tenantId, plan.incidentId, "response.plan_awaiting_approval", inc!.severity as Severity, plan.id);
  await audit(tx, { tenantId, actorType: "user", actorId: userId, action: "response.plan_submitted", targetType: "response_plan", targetId: planId, details: { accepted_steps: accepted.length, required_approvals: plan.requiredApprovals } });
}

/**
 * Approve or reject a submitted plan. Approvers need response:approve; with the two-person rule (critical incidents,
 * required_approvals = 2) the submitter cannot approve and two different people must. Any rejection rejects the plan.
 */
export async function decidePlan(tx: Tx, tenantId: string, planId: string, user: { id: string; email: string }, decision: "approved" | "rejected", comment: string | null) {
  const plan = await loadPlan(tx, planId);
  if (plan.status !== "pending_approval") throw new ResponseError(409, `plan is ${plan.status}`);
  if (plan.requiredApprovals >= 2 && plan.submittedBy === user.id && decision === "approved") throw new ResponseError(403, "two-person rule: the person who submitted the plan cannot approve it");
  const prev = await tx.select().from(responsePlanApprovals).where(eq(responsePlanApprovals.planId, planId));
  if (prev.some((p) => p.userId === user.id)) throw new ResponseError(409, "you already decided on this plan");
  await tx.insert(responsePlanApprovals).values({ tenantId, planId, userId: user.id, decision, comment });
  await audit(tx, { tenantId, actorType: "user", actorId: user.id, action: `response.plan_${decision}`, targetType: "response_plan", targetId: planId, details: { comment, approvals: prev.filter((p) => p.decision === "approved").length + (decision === "approved" ? 1 : 0), required: plan.requiredApprovals } });
  if (decision === "rejected") { await tx.update(responsePlans).set({ status: "rejected", updatedAt: new Date() }).where(eq(responsePlans.id, planId)); return { status: "rejected" }; }
  const approvals = prev.filter((p) => p.decision === "approved").length + 1;
  if (approvals < plan.requiredApprovals) return { status: "pending_approval", approvals, required: plan.requiredApprovals };
  const now = new Date();
  await tx.update(responsePlans).set({ status: "approved", approvedAt: now, updatedAt: now }).where(eq(responsePlans.id, planId));
  await tx.execute(sql`update response_plan_steps set due_at = ${now.toISOString()}::timestamptz + make_interval(mins => due_minutes), updated_at = now() where plan_id = ${planId} and status = 'accepted'`);
  // containment lesson for future investigations (pending human approval like any knowledge)
  const steps = await tx.select({ title: responsePlanSteps.title }).from(responsePlanSteps).where(and(eq(responsePlanSteps.planId, planId), eq(responsePlanSteps.status, "accepted")));
  const [inc] = await tx.select().from(incidents).where(eq(incidents.id, plan.incidentId));
  await tx.insert(securityKnowledge).values({ tenantId, kind: "lesson", key: inc!.correlationKey, title: `Response approved for CASE-${String(inc!.caseNumber).padStart(4, "0")}`.slice(0, 300),
    body: `Approved containment steps:\n${steps.map((s) => `- ${s.title}`).join("\n")}`.slice(0, 10_000), owner: user.email, status: "pending", sourceIncidentId: inc!.id, proposedByUserId: user.id });
  return { status: "approved", approvals, required: plan.requiredApprovals };
}

/** A person reports they carried out a step. Verification follows (logs / inventory / manual note). */
export async function markStepDone(tx: Tx, tenantId: string, stepId: string, userId: string, note: string) {
  const { step, plan } = await loadStep(tx, stepId);
  if (plan.status !== "approved") throw new ResponseError(409, "only steps of an approved plan can be marked done");
  if (!["accepted", "verification_failed"].includes(step.status)) throw new ResponseError(409, `step is ${step.status}`);
  const now = new Date();
  const v = step.verify as VerifySpec;
  if (v.kind === "manual") {
    await tx.update(responsePlanSteps).set({ status: "verified", doneBy: userId, doneAt: now, doneNote: note, verifiedAt: now, verification: { kind: "manual", by: userId, note }, updatedAt: now }).where(eq(responsePlanSteps.id, step.id));
  } else {
    await tx.update(responsePlanSteps).set({ status: "done", doneBy: userId, doneAt: now, doneNote: note, verification: { kind: v.kind, state: "pending" }, updatedAt: now }).where(eq(responsePlanSteps.id, step.id));
    const runAfter = v.kind === "no_activity" ? new Date(now.getTime() + v.window_minutes * 60_000) : now;
    await pgQueue.enqueue(tx, tenantId, "response_verify", { stepId: step.id }, { idempotencyKey: `verify:${step.id}:${now.getTime()}`, runAfter });
    if (v.kind !== "no_activity") {
      // ask the matching connection(s) for a fresh inventory so the change can be confirmed
      const conns = await tx.select({ id: cloudConnections.id }).from(cloudConnections).where(and(eq(cloudConnections.provider, v.provider), eq(cloudConnections.inventoryEnabled, true)));
      for (const c of conns) await pgQueue.enqueue(tx, tenantId, "inventory", { connectionId: c.id }, { idempotencyKey: `inventory:${c.id}:verify:${step.id}:${now.getTime()}` });
    }
  }
  await audit(tx, { tenantId, actorType: "user", actorId: userId, action: "response.step_done", targetType: "response_plan", targetId: plan.id, details: { step_id: step.id, note, verify: v.kind } });
  await maybeComplete(tx, tenantId, plan.id);
}

/**
 * Verify a done step. no_activity: no events from the step's IPs / identities since it was done, for the whole window.
 * inventory_absent / public_absent: a snapshot newer than the step no longer contains the trust, grant or public binding.
 * Returns the state; "pending" means re-check later.
 */
export async function verifyStep(tx: Tx, tenantId: string, stepId: string): Promise<"verified" | "verification_failed" | "pending" | "skipped"> {
  const { step, plan } = await loadStep(tx, stepId);
  if (step.status !== "done" || !step.doneAt) return "skipped";
  const v = step.verify as VerifySpec;
  const now = new Date();
  let state: "verified" | "verification_failed" | "pending" = "pending";
  let detail: Record<string, unknown> = {};
  if (v.kind === "no_activity") {
    const rows = (await tx.execute(sql`select ee.event_id from event_entities ee join entities e on e.id = ee.entity_id
      where e.type = ${v.entity} and e.value = any(${`{${v.values.map((x) => `"${x.replace(/"/g, '\\"')}"`).join(",")}}`}::text[]) and ee.event_timestamp > ${step.doneAt.toISOString()}::timestamptz limit 20`)) as unknown as Array<{ event_id: string }>;
    if (rows.length) { state = "verification_failed"; detail = { events_since: rows.map((r) => r.event_id) }; }
    else if (now.getTime() - step.doneAt.getTime() >= v.window_minutes * 60_000) { state = "verified"; detail = { quiet_minutes: Math.round((now.getTime() - step.doneAt.getTime()) / 60_000) }; }
    else detail = { waiting_minutes: v.window_minutes };
  } else if (v.kind === "inventory_absent" || v.kind === "public_absent") {
    const snaps = (await latestSnapshots(tx)).filter((s) => s.provider === v.provider && s.collectedAt > step.doneAt!);
    const answers = snaps.map((s) => ({ s, present: inventoryStillPresent(s.snapshot, v) })).filter((x) => x.present !== null);
    if (answers.some((a) => a.present)) { state = "verification_failed"; detail = { still_present_in: answers.filter((a) => a.present).map((a) => ({ snapshot: a.s.id, as_of: a.s.collectedAt })) }; }
    else if (answers.length) { state = "verified"; detail = { confirmed_by: answers.map((a) => ({ snapshot: a.s.id, as_of: a.s.collectedAt })) }; }
    else detail = { waiting_for: `an inventory snapshot of ${v.provider} newer than ${step.doneAt.toISOString()}` };
  } else return "skipped";
  await tx.update(responsePlanSteps).set({
    ...(state === "pending" ? {} : { status: state, verifiedAt: state === "verified" ? now : null }),
    verification: { kind: v.kind, state, checked_at: now.toISOString(), ...detail }, updatedAt: now,
  }).where(eq(responsePlanSteps.id, step.id));
  if (state !== "pending") await audit(tx, { tenantId, actorType: "system", actorId: "response-verifier", action: `response.step_${state}`, targetType: "response_plan", targetId: plan.id, details: { step_id: step.id, ...detail } });
  await maybeComplete(tx, tenantId, plan.id);
  return state;
}

async function maybeComplete(tx: Tx, tenantId: string, planId: string) {
  const steps = await tx.select({ status: responsePlanSteps.status }).from(responsePlanSteps).where(and(eq(responsePlanSteps.planId, planId), sql`${responsePlanSteps.status} <> 'rejected'`));
  if (steps.length && steps.every((s) => s.status === "verified")) {
    const r = await tx.update(responsePlans).set({ status: "completed", completedAt: new Date(), updatedAt: new Date() }).where(and(eq(responsePlans.id, planId), eq(responsePlans.status, "approved"))).returning({ id: responsePlans.id });
    if (r.length) await audit(tx, { tenantId, actorType: "system", actorId: "response-verifier", action: "response.plan_completed", targetType: "response_plan", targetId: planId });
  }
}

/** `response_verify` job: verify, and re-check in 15 minutes while pending (max ~2 days). */
export async function handleVerifyJob(db: Db, tenantId: string, stepId: string) {
  await withTenant(db, { tenantId }, async (tx) => {
    const state = await verifyStep(tx, tenantId, stepId);
    const [s] = await tx.select({ doneAt: responsePlanSteps.doneAt }).from(responsePlanSteps).where(eq(responsePlanSteps.id, stepId));
    if (state === "pending" && s?.doneAt && Date.now() - s.doneAt.getTime() < 2 * 86_400_000) {
      await pgQueue.enqueue(tx, tenantId, "response_verify", { stepId }, { idempotencyKey: `verify:${stepId}:${Math.floor(Date.now() / 900_000)}`, runAfter: new Date(Date.now() + 15 * 60_000) });
    }
  });
}

/** Overdue accepted steps of approved plans → one alert per step. */
export async function scheduleResponseChecks(db: Db) {
  const ids = (await db.execute(sql`select vigil_tenant_ids() as id`)) as unknown as Array<{ id: string }>;
  for (const { id } of ids) {
    await withTenant(db, { tenantId: id }, async (tx) => {
      const overdue = await tx.select({ step: responsePlanSteps.id, incidentId: responsePlans.incidentId, severity: incidents.severity }).from(responsePlanSteps)
        .innerJoin(responsePlans, eq(responsePlans.id, responsePlanSteps.planId)).innerJoin(incidents, eq(incidents.id, responsePlans.incidentId))
        .where(and(eq(responsePlans.status, "approved"), eq(responsePlanSteps.status, "accepted"), lt(responsePlanSteps.dueAt, new Date()), isNull(responsePlanSteps.doneAt))).limit(200);
      for (const o of overdue) await enqueueIncidentAlert(tx, id, o.incidentId, "response.step_overdue", o.severity as Severity, o.step);
    });
  }
}


/** After a new inventory snapshot: re-verify done steps that wait for one (same provider). */
export async function verifyAfterInventory(tx: Tx, tenantId: string, provider: string, snapshotId: string) {
  const waiting = await tx.select({ id: responsePlanSteps.id }).from(responsePlanSteps)
    .where(and(eq(responsePlanSteps.status, "done"), sql`${responsePlanSteps.verify}->>'kind' in ('inventory_absent', 'public_absent')`, sql`${responsePlanSteps.verify}->>'provider' = ${provider}`)).limit(200);
  for (const w of waiting) await pgQueue.enqueue(tx, tenantId, "response_verify", { stepId: w.id }, { idempotencyKey: `verify:${w.id}:snap:${snapshotId}` });
}

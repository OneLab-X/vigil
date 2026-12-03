/**
 * Campaign intelligence phase 5: campaign tools through the broker and contract v2 grounding at the control plane.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { and, eq, sql } from "drizzle-orm";
import { buildDemoCampaign, normalizeGcpEntry } from "@vigil/core";
import { agentDefinitions, incidents, investigationRuns, investigationVerdicts, withTenant } from "@vigil/db";
import { getDb } from "../src/db.js";
import { storeRawPage } from "../src/services/ingestion.js";
import { runDetection } from "../src/services/detection.js";
import { ensureAgentDefinitions, PROMPT_VERSION } from "../src/services/investigation.js";
import { as, internal, ownerDb, resetDb, seedTenant, startAgentStub } from "./helpers.js";

const base = new Date(Date.now() - 3 * 3_600_000);
const h = Math.floor(base.getTime() / 3_600_000) * 3_600_000;
let T: Awaited<ReturnType<typeof seedTenant>>;
let stub: Awaited<ReturnType<typeof startAgentStub>>;
let incId: string, caseId: string;
const tx = <R>(f: Parameters<typeof withTenant<R>>[2]) => withTenant(getDb(), { tenantId: T.tenantId }, f);

beforeAll(async () => {
  await resetDb();
  T = await seedTenant("inv2");
  stub = await startAgentStub();
  const o = await ownerDb();
  await o.db.execute(sql`update tenants set settings = jsonb_set(settings, '{correlation}', '{"mode":"campaign"}') where id = ${T.tenantId}`);
  await o.db.execute(sql`update detection_rules set enabled = true where rule_id like 'VGL-BHV-%' and tenant_id = ${T.tenantId}`);
  await o.close();
  await tx((t) => storeRawPage(t, { tenantId: T.tenantId, cloudAccountId: null, logSourceId: null, sourceType: "gcp" }, buildDemoCampaign(base),
    (r: any) => normalizeGcpEntry(r, { projectId: "example-project", sourceType: String(r.logName).includes("cloudaudit") ? "gcp_audit_admin_activity" : "gcp_gae_app" })));
  await runDetection(getDb(), T.tenantId, { start: new Date(h), end: new Date(h + 3_600_000) });
  const [inc] = await tx((t) => t.select().from(incidents).where(eq(incidents.kind, "campaign")));
  incId = inc!.id; caseId = `CASE-${String(inc!.caseNumber).padStart(4, "0")}`;
});
afterAll(async () => { await stub.close(); });

const last = () => stub.runs[stub.runs.length - 1];
const tool = async (name: string, args: unknown = {}) => {
  const r = await internal(`/broker/tools/${name}`, last().run_token, args);
  expect(r.status).toBe(200);
  return { ...r.json, result: r.json.result_json ? JSON.parse(r.json.result_json) : undefined };
};
async function startRun(role = "investigation_analyst") {
  // finish any run left open so a new one can start
  await tx((t) => t.update(investigationRuns).set({ status: "failed" }).where(eq(investigationRuns.status, "running")));
  const owner = await as("owner@inv2.test", "pw-owner-123456");
  const r = await owner.req("POST", `/incidents/${incId}/investigate`, { role, masking: "off" });
  expect(r.status).toBe(200);
  return last();
}
const submit = (output: unknown) => internal(`/runs/${last().run_id}/result`, last().run_token, { status: "succeeded", usage: { steps: 5, input_tokens: 1000, output_tokens: 200, cost_usd: 0.01, model_provider: "test", model_name: "test" }, output });
const runRow = async () => (await tx((t) => t.select().from(investigationRuns).where(eq(investigationRuns.id, last().run_id))))[0]!;

describe("agent definitions", () => {
  it("existing tenants are upgraded to the new prompt with the campaign tools, keeping their model", async () => {
    await tx(async (t) => {
      await t.delete(agentDefinitions);
      await t.insert(agentDefinitions).values({ tenantId: T.tenantId, role: "investigation_analyst", version: 3, promptVersion: "2026-11-12.1", modelProvider: "anthropic", modelName: "tenant-choice",
        allowedTools: ["get_case_context", "search_events", "get_event_details"], maxSteps: 9, timeoutSeconds: 200, tokenBudget: 1000, costBudgetUsd: "1.0" });
      await ensureAgentDefinitions(t, T.tenantId);
    });
    const defs = await tx((t) => t.select().from(agentDefinitions).where(eq(agentDefinitions.role, "investigation_analyst")));
    const v4 = defs.find((d) => d.version === 4)!;
    expect(v4).toMatchObject({ promptVersion: PROMPT_VERSION, modelName: "tenant-choice", maxSteps: 9 });
    expect((v4.allowedTools as string[]).sort()).toEqual(["get_behavior_profile", "get_campaign_graph", "get_campaign_timeline", "get_case_context", "get_entity_links", "get_event_details", "get_exposure_paths", "search_events"].sort());
    // restore defaults for the rest of the suite
    await tx(async (t) => { await t.delete(agentDefinitions); await ensureAgentDefinitions(t, T.tenantId); });
  });
});

describe("campaign broker tools", () => {
  let links: any[] = [];
  let timelineIds: string[] = [];
  it("triage may read the graph and behaviour, not the links", async () => {
    await startRun("detection_analyst");
    expect((await tool("get_campaign_graph")).ok).toBe(true);
    expect((await tool("get_behavior_profile")).ok).toBe(true);
    expect((await tool("get_entity_links")).ok).toBe(false);
  });
  it("investigation analyst reads graph, links, timeline and behaviour", async () => {
    await startRun();
    const g = (await tool("get_campaign_graph")).result;
    expect(g.summary.actors.ips).toBe(8);
    expect(g.entities.some((e: any) => e.field === "source_ip")).toBe(true);
    const l = (await tool("get_entity_links")).result;
    links = l;
    expect(l.length).toBeGreaterThan(5);
    expect(l.find((x: any) => x.decision === "attach").reasons.some((r: any) => r.kind === "shared_entity")).toBe(true);
    expect(l[0].sample_events.length).toBeGreaterThan(0);
    const t = (await tool("get_campaign_timeline", { limit: 50 })).result;
    expect(t.events.length).toBeLessThanOrEqual(50);
    timelineIds = t.events.map((e: any) => e.event_id);
    const b = (await tool("get_behavior_profile")).result;
    expect(b.profiles.some((p: any) => p.features?.enumeration_score === 1)).toBe(true);
  });
  it("rejects arguments outside the schema", async () => {
    expect((await tool("get_campaign_timeline", { limit: 5000 })).ok).toBe(false);
  });

  const v2 = (o: Record<string, unknown> = {}) => {
    const attach = links.filter((l) => l.decision === "attach").map((l) => l.link_id);
    const ev = links[0].sample_events[0];
    return {
      case_id: caseId, verdict: "likely", severity: "high", confidence: 0.7, summary: "Rotating source addresses enumerated account ids with one client; a service account then explored IAM and read secrets.",
      timeline: [], entities: { ips: [], principals: [], resources: [] },
      evidence: [{ event_id: ev.event_id, claim: "Enumeration request returned by the correlation sample", cited_fields: { source_ip: ev.source_ip } }],
      contradictory_evidence: [], impact_assessment: { outcome: "unknown", scope: "account API and project IAM", data_exposure: "possible" },
      recommended_actions: [{ action: "Rotate the service account's keys", rationale: "Secrets were read", priority: "high" }], requires_human_approval: true,
      contract_version: 2,
      observations: [{ statement: "Several source addresses requested sequential account ids with one client", event_ids: [ev.event_id, timelineIds[1]] }],
      hypotheses: [{ statement: "One operator rotated source addresses", confidence: 0.7, supporting_event_ids: [ev.event_id], supporting_link_ids: attach.slice(0, 3), would_confirm: "a shared credential", would_refute: "unrelated clients behind NAT" }],
      unknowns: [{ question: "Were secrets exfiltrated?", why_unknown: "no egress logs", data_needed: "VPC flow logs" }],
      techniques: [{ mitre_id: "T1595.003", name: "Wordlist Scanning", evidence_event_ids: [ev.event_id] }],
      objective_assessment: { likely_objectives: ["obtain credentials"], basis_hypotheses: [0], stage: "discovery", confidence: 0.5 },
      campaign_assessment: { coordinated: "likely", actor_count: 9, basis_link_ids: attach.slice(0, 3) },
      automation_assessment: { assessment: "machine_like", basis: "requests 2 s apart with near-zero timing variation", cited_features: { interarrival_cv: 0 } },
      ...o,
    };
  };

  it("fabricated link id → rejected with the problem recorded", async () => {
    const r = await submit(v2({ campaign_assessment: { coordinated: "likely", actor_count: 9, basis_link_ids: ["00000000-0000-4000-9000-00000000dead"] } }));
    expect(r.status).toBe(200);
    const row = await runRow();
    expect(row.status).toBe("rejected");
    expect(JSON.stringify(row.validationErrors)).toMatch(/does not belong to this incident/);
  });
  it("model / vendor attribution → rejected", async () => {
    await startRun(); const t = (await tool("get_entity_links")).result; links = t; timelineIds = (await tool("get_campaign_timeline", { limit: 50 })).result.events.map((e: any) => e.event_id);
    await submit(v2({ automation_assessment: { assessment: "machine_like", basis: "This is clearly a GPT-4 agent", cited_features: { interarrival_cv: 0 } } }));
    expect(JSON.stringify((await runRow()).validationErrors)).toMatch(/attribution/);
  });
  it("speculation as observation → rejected", async () => {
    await startRun(); links = (await tool("get_entity_links")).result; timelineIds = (await tool("get_campaign_timeline", { limit: 50 })).result.events.map((e: any) => e.event_id);
    await submit(v2({ observations: [{ statement: "The operator probably wanted credentials", event_ids: [links[0].sample_events[0].event_id] }] }));
    expect(JSON.stringify((await runRow()).validationErrors)).toMatch(/speculation/);
  });
  it("valid v2 contract → accepted; verdict stores the full contract", async () => {
    await startRun(); links = (await tool("get_entity_links")).result; timelineIds = (await tool("get_campaign_timeline", { limit: 50 })).result.events.map((e: any) => e.event_id);
    await submit(v2());
    const row = await runRow();
    expect(row.validationErrors ?? null).toBeNull();
    expect(row.status).toBe("succeeded");
    const [v] = await tx((t) => t.select().from(investigationVerdicts).where(and(eq(investigationVerdicts.runId, row.id))));
    expect((v!.contract as any).contract_version).toBe(2);
    expect((v!.contract as any).hypotheses[0].supporting_link_ids.length).toBeGreaterThan(0);
  });
});

describe("masking", () => {
  it("campaign tools return tokens, not real IPs or identities, on masked runs", async () => {
    await tx((t) => t.update(investigationRuns).set({ status: "failed" }).where(eq(investigationRuns.status, "running")));
    const owner = await as("owner@inv2.test", "pw-owner-123456");
    expect((await owner.req("POST", `/incidents/${incId}/investigate`, { role: "investigation_analyst", masking: "on" })).status).toBe(200);
    for (const name of ["get_campaign_graph", "get_entity_links", "get_campaign_timeline", "get_behavior_profile"]) {
      const r = await internal(`/broker/tools/${name}`, stub.runs[stub.runs.length - 1].run_token, {});
      expect(r.json.ok, name).toBe(true);
      const text = r.json.result_json as string;
      expect(text, name).not.toMatch(/203\.0\.113\.2\d/);
      expect(text, name).not.toContain("svc-reporting@example-project");
    }
  });
});

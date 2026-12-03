import { describe, it, expect } from "vitest";
import { InvestigationContractSchema, InvestigationContractV2Schema, validateGrounding, isV2, isKnownTechnique, type GroundingEvent } from "../src/index.js";

const E1 = "00000000-0000-4000-8000-000000000001", E2 = "00000000-0000-4000-8000-000000000002", L1 = "00000000-0000-4000-9000-000000000001";
const ev = (id: string, o: Partial<GroundingEvent> = {}): GroundingEvent => ({ id, eventTimestamp: "2026-11-30T10:00:00.000Z", sourceIp: "203.0.113.20", destinationIp: null, principal: null, resourceId: null, action: "GET /api/v1/accounts/4100", status: "failure", httpStatus: 404, urlPath: "/api/v1/accounts/4100", userAgent: "python-httpx/0.27.0", ...o });
const seen = new Map([[E1, ev(E1)], [E2, ev(E2, { sourceIp: "203.0.113.21" })]]);
const ctx = { linkIds: new Set([L1]) };
const base = {
  case_id: "CASE-0006", verdict: "likely", severity: "high", confidence: 0.7, summary: "Eight rotating IPs enumerated account ids with one client, then a service account explored IAM.",
  timeline: [], entities: { ips: ["203.0.113.20"], principals: [], resources: [] },
  evidence: [{ event_id: E1, claim: "203.0.113.20 requested an account id that returned 404", cited_fields: { source_ip: "203.0.113.20", http_status: 404 } }],
  contradictory_evidence: [], impact_assessment: { outcome: "unknown", scope: "account API", data_exposure: "possible" }, recommended_actions: [], requires_human_approval: true,
  contract_version: 2,
  observations: [{ statement: "203.0.113.20 and 203.0.113.21 requested sequential account ids with the same client", event_ids: [E1, E2] }],
  hypotheses: [{ statement: "One operator rotated source addresses to avoid per-IP limits", confidence: 0.7, supporting_event_ids: [E1], supporting_link_ids: [L1], would_confirm: "same key or session across IPs", would_refute: "independent clients behind a shared NAT" }],
  unknowns: [],
  techniques: [{ mitre_id: "T1595.003", name: "Wordlist Scanning", evidence_event_ids: [E1] }],
  objective_assessment: { likely_objectives: ["map valid account ids"], basis_hypotheses: [0], stage: "reconnaissance", confidence: 0.6 },
  campaign_assessment: { coordinated: "likely", actor_count: 8, basis_link_ids: [L1] },
  automation_assessment: { assessment: "machine_like", basis: "requests every 2 s with near-zero timing variation", cited_features: { interarrival_cv: 0.02, request_rate_per_min: 30 } },
};
const parse = (o: unknown) => InvestigationContractSchema.parse(o);
const problems = (o: unknown) => validateGrounding(parse(o), seen, ctx).map((i) => `${i.path}: ${i.problem}`);

describe("contract v2", () => {
  it("a well-grounded v2 contract passes", () => {
    const c = parse(base);
    expect(isV2(c)).toBe(true);
    expect(validateGrounding(c, seen, ctx)).toEqual([]);
  });
  it("v1 contracts are still accepted", () => {
    const { contract_version, observations, hypotheses, unknowns, techniques, objective_assessment, campaign_assessment, automation_assessment, ...v1 } = base;
    const c = parse(v1);
    expect(isV2(c)).toBe(false);
    expect(validateGrounding(c, seen)).toEqual([]);
  });
  it("rejects a fabricated correlation link", () => {
    expect(problems({ ...base, campaign_assessment: { ...base.campaign_assessment, basis_link_ids: ["00000000-0000-4000-9000-00000000dead"] } })[0]).toMatch(/does not belong to this incident/);
  });
  it("rejects an event the run never retrieved, in any v2 section", () => {
    const ghost = "00000000-0000-4000-8000-0000000000ff";
    expect(problems({ ...base, observations: [{ statement: "x happened at the edge", event_ids: [ghost] }] }).join()).toMatch(/not returned by any tool/);
    expect(problems({ ...base, techniques: [{ ...base.techniques[0], evidence_event_ids: [ghost] }] }).join()).toMatch(/not returned by any tool/);
    expect(problems({ ...base, hypotheses: [{ ...base.hypotheses[0], supporting_event_ids: [ghost] }] }).join()).toMatch(/not returned by any tool/);
  });
  it("rejects speculation stated as an observation", () => {
    expect(problems({ ...base, observations: [{ statement: "The actor probably used stolen credentials", event_ids: [E1] }] }).join()).toMatch(/speculation/);
  });
  it("rejects attribution to a model, vendor or framework unless the client declared it", () => {
    expect(problems({ ...base, automation_assessment: { ...base.automation_assessment, basis: "Looks like a Claude-driven agent built with LangChain" } }).join()).toMatch(/attribution/);
    expect(problems({ ...base, hypotheses: [{ ...base.hypotheses[0], statement: "An AutoGPT instance rotated addresses" }] }).join()).toMatch(/attribution/);
    const declared = new Map([[E1, ev(E1, { userAgent: "Mozilla/5.0 (compatible; GPTBot/1.2)" })], [E2, seen.get(E2)!]]);
    const c = parse({ ...base, automation_assessment: { ...base.automation_assessment, basis: "The client declared itself as GPTBot in its user agent" } });
    expect(validateGrounding(c, declared, ctx)).toEqual([]);
  });
  it("unknown ATT&CK ids, missing basis and missing unknowns are rejected", () => {
    expect(problems({ ...base, techniques: [{ ...base.techniques[0], mitre_id: "T9999" }] }).join()).toMatch(/bundled ATT&CK/);
    expect(problems({ ...base, objective_assessment: { ...base.objective_assessment, basis_hypotheses: [3] } }).join()).toMatch(/no hypothesis #3/);
    expect(problems({ ...base, automation_assessment: { ...base.automation_assessment, cited_features: {} } }).join()).toMatch(/cite the behavioural feature/);
    expect(problems({ ...base, verdict: "inconclusive" }).join()).toMatch(/must list what is unknown/);
    expect(problems({ ...base, hypotheses: [{ ...base.hypotheses[0], supporting_event_ids: [], supporting_link_ids: [] }] }).join()).toMatch(/at least one supporting/);
  });
  it("feature names are validated by the schema", () => {
    expect(() => InvestigationContractV2Schema.parse({ ...base, automation_assessment: { ...base.automation_assessment, cited_features: { vibes: 1 } } })).toThrow();
  });
  it("technique list", () => {
    expect(isKnownTechnique("T1595.003")).toBe(true);
    expect(isKnownTechnique("T1595")).toBe(true);
    expect(isKnownTechnique("T1595.3")).toBe(false);
    expect(isKnownTechnique("T0001")).toBe(false);
  });
});

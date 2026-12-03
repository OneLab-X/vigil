import { describe, it, expect } from "vitest";
import { stageOfTactic, ruleStage, campaignStage, stageSeverityFloor, summarizeCampaign, SEED_RULES, STAGES } from "../src/index.js";

describe("kill-chain stages", () => {
  it("maps tactic names, slugs and ids", () => {
    expect(stageOfTactic("Credential Access")).toBe("credential_access");
    expect(stageOfTactic("privilege-escalation")).toBe("privilege_escalation");
    expect(stageOfTactic("TA0043")).toBe("reconnaissance");
    expect(stageOfTactic("Something else")).toBeNull();
    expect(stageOfTactic(null)).toBeNull();
  });
  it("every seed rule with MITRE maps to a stage", () => {
    for (const r of SEED_RULES) if (r.mitre.length) expect(ruleStage(r.mitre), r.ruleId).not.toBeNull();
  });
  it("attempted vs achieved", () => {
    expect(campaignStage([{ stage: "reconnaissance", succeeded: true }, { stage: "credential_access", succeeded: false }, { stage: "discovery", succeeded: false }]))
      .toEqual({ attempted: "discovery", achieved: "reconnaissance" });
    expect(campaignStage([])).toEqual({ attempted: null, achieved: null });
  });
  it("severity floor only from achieved stages", () => {
    expect(stageSeverityFloor("reconnaissance")).toBeNull();
    expect(stageSeverityFloor("credential_access")).toBe("high");
    expect(stageSeverityFloor("exfiltration")).toBe("critical");
    expect(STAGES.indexOf("lateral_movement")).toBeGreaterThan(STAGES.indexOf("discovery"));
  });
});

describe("campaign summary", () => {
  it("counts and tops deterministically", () => {
    const s = summarizeCampaign({
      entities: [
        { type: "ip", value: "203.0.113.2", events: 5 }, { type: "ip", value: "203.0.113.1", events: 5 }, { type: "principal", value: "p@x", events: 3 },
        { type: "asn", value: "AS64500", events: 10, attributes: { org: "EXAMPLE" } }, { type: "path_template", value: "/api/{int}", events: 9 }, { type: "user_agent_fp", value: "f", events: 10 },
      ],
      firstSeen: new Date("2026-11-30T10:00:00Z"), lastSeen: new Date("2026-11-30T11:30:00Z"), stage: { attempted: "discovery", achieved: "reconnaissance" },
      events: { total: 10, succeeded: 2 }, findings: [{ ruleId: "VGL-BHV-001", details: { features: { enumeration_score: 0.9 } } }, { ruleId: "VGL-BHV-001", details: { features: { enumeration_score: 1 } } }],
    });
    expect(s.actors).toEqual({ total: 3, ips: 2, principals: 1, access_keys: 0, netblocks: 0, asns: 1, user_agents: 1 });
    expect(s.top.ips.map((x) => x.value)).toEqual(["203.0.113.1", "203.0.113.2"]);
    expect(s.top.asns[0]).toEqual({ value: "AS64500", org: "EXAMPLE", events: 10 });
    expect(s.duration_minutes).toBe(90);
    expect(s.events.failed_or_denied).toBe(8);
    expect(s.rules).toEqual(["VGL-BHV-001"]);
    expect(s.behavior.enumeration_score).toBe(1);
  });
});

import type { Stage } from "./stages.js";

/** Deterministic campaign summary (no AI): counts and top values computed from stored data. */
export interface CampaignSummary {
  actors: { total: number; ips: number; principals: number; access_keys: number; netblocks: number; asns: number; user_agents: number };
  top: { ips: Array<{ value: string; events: number }>; asns: Array<{ value: string; org: string | null; events: number }>; principals: Array<{ value: string; events: number }>; targets: Array<{ value: string; events: number }> };
  first_seen: string; last_seen: string; duration_minutes: number;
  stage: { attempted: Stage | null; achieved: Stage | null };
  events: { total: number; succeeded: number; failed_or_denied: number };
  findings: number; rules: string[];
  behavior: Record<string, number>;
}

export interface SummaryEntity { type: string; value: string; events: number; attributes?: Record<string, unknown> }

export function summarizeCampaign(input: {
  entities: SummaryEntity[]; firstSeen: Date; lastSeen: Date; stage: { attempted: Stage | null; achieved: Stage | null };
  events: { total: number; succeeded: number }; findings: Array<{ ruleId: string; details: unknown }>;
}): CampaignSummary {
  const of = (t: string) => input.entities.filter((e) => e.type === t).sort((a, b) => b.events - a.events || a.value.localeCompare(b.value));
  const top = (t: string, n = 5) => of(t).slice(0, n).map((e) => ({ value: e.value, events: e.events }));
  // strongest behavioural signals across findings: max per feature
  const behavior: Record<string, number> = {};
  for (const f of input.findings) {
    const feats = (f.details as any)?.features;
    if (!feats || typeof feats !== "object") continue;
    for (const [k, v] of Object.entries(feats)) if (typeof v === "number" && Number.isFinite(v)) behavior[k] = Math.max(behavior[k] ?? -Infinity, v);
  }
  const ips = of("ip").length, principals = of("principal").length, keys = of("access_key").length;
  return {
    actors: { total: ips + principals + keys, ips, principals, access_keys: keys, netblocks: of("netblock").length, asns: of("asn").length, user_agents: of("user_agent_fp").length },
    top: {
      ips: top("ip"), principals: top("principal"), targets: [...of("path_template"), ...of("resource")].sort((a, b) => b.events - a.events).slice(0, 8).map((e) => ({ value: e.value, events: e.events })),
      asns: of("asn").slice(0, 5).map((e) => ({ value: e.value, org: (e.attributes?.org as string) ?? null, events: e.events })),
    },
    first_seen: input.firstSeen.toISOString(), last_seen: input.lastSeen.toISOString(),
    duration_minutes: Math.round((input.lastSeen.getTime() - input.firstSeen.getTime()) / 60_000),
    stage: input.stage,
    events: { total: input.events.total, succeeded: input.events.succeeded, failed_or_denied: input.events.total - input.events.succeeded },
    findings: input.findings.length, rules: [...new Set(input.findings.map((f) => f.ruleId))].sort(),
    behavior,
  };
}

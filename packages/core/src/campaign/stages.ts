import type { Severity } from "../types.js";

/**
 * Kill-chain stages (MITRE ATT&CK enterprise tactics in attack order). A campaign's *attempted* stage is the furthest
 * stage any of its detections maps to; its *achieved* stage is the furthest one backed by at least one successful
 * event (2xx/3xx or status "success"). Attempts never raise severity; achievements can.
 */
export const STAGES = [
  "reconnaissance", "resource_development", "initial_access", "execution", "persistence", "privilege_escalation",
  "defense_evasion", "credential_access", "discovery", "lateral_movement", "collection", "command_and_control",
  "exfiltration", "impact",
] as const;
export type Stage = (typeof STAGES)[number];

export const STAGE_LABEL: Record<Stage, string> = {
  reconnaissance: "Reconnaissance", resource_development: "Resource development", initial_access: "Initial access", execution: "Execution",
  persistence: "Persistence", privilege_escalation: "Privilege escalation", defense_evasion: "Defense evasion", credential_access: "Credential access",
  discovery: "Discovery", lateral_movement: "Lateral movement", collection: "Collection", command_and_control: "Command and control",
  exfiltration: "Exfiltration", impact: "Impact",
};

export const stageIndex = (s: Stage | null | undefined) => (s ? STAGES.indexOf(s) : -1);

/** "Credential Access", "credential-access", "TA0006" → "credential_access". Unknown → null. */
const TA: Record<string, Stage> = {
  TA0043: "reconnaissance", TA0042: "resource_development", TA0001: "initial_access", TA0002: "execution", TA0003: "persistence",
  TA0004: "privilege_escalation", TA0005: "defense_evasion", TA0006: "credential_access", TA0007: "discovery", TA0008: "lateral_movement",
  TA0009: "collection", TA0011: "command_and_control", TA0010: "exfiltration", TA0040: "impact",
};
export function stageOfTactic(tactic: string | null | undefined): Stage | null {
  if (!tactic) return null;
  const t = tactic.trim();
  if (TA[t.toUpperCase()]) return TA[t.toUpperCase()]!;
  const k = t.toLowerCase().replace(/[^a-z]+/g, "_").replace(/^_|_$/g, "");
  return (STAGES as readonly string[]).includes(k) ? (k as Stage) : null;
}

export function furthest(stages: Iterable<Stage | null | undefined>): Stage | null {
  let best: Stage | null = null;
  for (const s of stages) if (s && stageIndex(s) > stageIndex(best)) best = s;
  return best;
}

/** Furthest stage among a rule's MITRE mappings. */
export const ruleStage = (mitre: Array<{ tactic?: string | null }> | null | undefined) => furthest((mitre ?? []).map((m) => stageOfTactic(m.tactic)));

export interface StageInput { stage: Stage | null; succeeded: boolean }
export interface CampaignStage { attempted: Stage | null; achieved: Stage | null }

export function campaignStage(findings: StageInput[]): CampaignStage {
  return { attempted: furthest(findings.map((f) => f.stage)), achieved: furthest(findings.filter((f) => f.succeeded).map((f) => f.stage)) };
}

/**
 * Minimum severity implied by an *achieved* stage (documented escalation table):
 *   credential access, discovery            → high
 *   lateral movement and beyond             → critical
 * Earlier stages imply no minimum. Attempted-only stages never raise severity.
 */
export function stageSeverityFloor(achieved: Stage | null): Severity | null {
  const i = stageIndex(achieved);
  if (i >= stageIndex("lateral_movement")) return "critical";
  if (i >= stageIndex("credential_access")) return "high";
  return null;
}

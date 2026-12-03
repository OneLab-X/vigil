import type { Stage } from "../campaign/stages.js";

/** What a step acts on. `path_cut` / `public_exposure` expand per item; the others group all values into one step. */
export type TargetSelector = "principals" | "source_ips" | "access_keys" | "resources" | "secrets_read" | "path_cut" | "public_exposure" | "none";

export type VerifySpec =
  | { kind: "no_activity"; entity: "ip" | "principal"; values: string[]; window_minutes: number }
  | { kind: "inventory_absent"; provider: string; edge: { type: "trust" | "grant"; from: string; to: string; via: string } }
  | { kind: "public_absent"; provider: string; asset: string }
  | { kind: "manual"; instructions: string };

export interface StepTemplate {
  key: string;
  title: string;
  why: string;
  target: TargetSelector;
  risk: string;
  rollback: string;
  owner_role: "analyst" | "admin" | "owner";
  /** how to verify: no_activity uses the step's targets; inventory/public use the path / exposure item */
  verify: "no_activity" | "inventory_absent" | "public_absent" | "manual";
  /** manual instructions (always shown) */
  instructions: string;
}

export interface Playbook {
  playbookId: string;
  name: string;
  description: string;
  /** lower runs first */
  order: number;
  triggers: { rules?: string[]; techniques?: string[]; stages?: Stage[]; signals?: Array<"path_cut" | "public_exposure" | "credential_seen"> };
  steps: StepTemplate[];
}

export interface PlanContext {
  severity: "info" | "low" | "medium" | "high" | "critical";
  stage: Stage | null;
  attemptedStage: Stage | null;
  providers: string[];
  accounts: Array<{ provider: string; account: string }>;
  principals: string[];
  sourceIps: string[];
  accessKeys: Array<{ kind: string; hint: string | null }>;
  resources: string[];
  ruleIds: string[];
  techniques: string[];
  /** secrets the campaign's identities could read (from exposure) — rotation candidates */
  secretsRead: Array<{ provider: string; key: string; name: string }>;
  pathCuts: Array<{ provider: string; stage: Stage; title: string; action: string; hop: { edge: string; from: string; to: string; via: string; capability?: string }; certain: boolean }>;
  publicExposures: Array<{ provider: string; asset: string; name: string; detail: string }>;
  ai: Array<{ id: string; action: string; rationale: string | null; priority: string; evidenceEventIds: string[] }>;
}

export interface PlannedStep {
  dedupKey: string;
  source: "playbook" | "exposure" | "ai";
  playbookId: string | null;
  stepKey: string;
  title: string;
  why: string;
  targets: string[];
  risk: string;
  rollback: string;
  ownerRole: StepTemplate["owner_role"];
  instructions: string;
  commands: Array<{ provider: string; label: string; command: string }>;
  verify: VerifySpec;
  evidenceEventIds: string[];
  dueMinutes: number;
}
